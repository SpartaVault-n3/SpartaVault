using System.Globalization;
using System.Security.Cryptography;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>What synchronization should do with the two copies: nothing, take one side, merge, or stop for review.</summary>
internal enum DatabaseAction { Equivalent, Review, PublishLocal, AdoptRemote, Merge }
/// <summary>The comparison of two KDBX models and the action it calls for.</summary>
internal sealed record DatabaseAssessment(DatabaseAction Action, string Changes);

/// <summary>
/// Compares and merges KDBX models by UUID: whole-entry revisions, placement, history and evidenced deletions. Decides
/// when changes conflict and need the user's review. Used by synchronization, recovery comparison and restore.
/// </summary>
internal static partial class Reconciler
{
    internal sealed record Item(XElement Node, Guid? Parent, KdbxDocument Source);
    private sealed record Choice(Item Item, Guid? Parent, Item Location);
    private static readonly HashSet<string> MetaUi = ["Generator", "LastSelectedGroup", "LastTopVisibleGroup", "HeaderHash"];
    private static readonly string[] LocationFields = ["PreviousParentGroup", "LocationChanged"];

    /// <summary>
    /// Three-way merge with known ancestors: a side that did not change yields to the side that did, separately for an
    /// object's content and its group. Both sides changed, a deletion without a tombstone, a clock that ran backwards
    /// or a server that returned to an older version stop the merge for review.
    /// </summary>
    internal static KdbxDocument Merge(KdbxDocument local, KdbxDocument remote,
        KdbxDocument? localBase, KdbxDocument? remoteBase, KdbxDocument? lastVerified)
    {
        if (local.Identity != remote.Identity || localBase is null || remoteBase is null ||
            localBase.Identity != local.Identity || remoteBase.Identity != local.Identity)
            throw Review("common_ancestry_unavailable");
        if (!local.CanWrite || !remote.CanWrite || !localBase.CanWrite || !remoteBase.CanWrite ||
            !SecurityMatches(local, remote) || !SecurityMatches(local, localBase) || !SecurityMatches(remote, remoteBase))
            throw Review("metadata_or_security_requires_review");

        var left = Index(local);
        var right = Index(remote);
        var baseLeft = Index(localBase);
        var baseRight = Index(remoteBase);
        var verified = lastVerified is null ? null : Index(lastVerified);
        var leftDeleted = Tombstones(local);
        var rightDeleted = Tombstones(remote);
        var expected = new Dictionary<Guid, Choice>();
        foreach (var id in left.Keys.Union(right.Keys).Union(baseLeft.Keys).Union(baseRight.Keys))
        {
            var x = left.GetValueOrDefault(id);
            var y = right.GetValueOrDefault(id);
            var a = baseLeft.GetValueOrDefault(id);
            var b = baseRight.GetValueOrDefault(id);
            CheckAbsence(x, a, leftDeleted.GetValueOrDefault(id));
            CheckAbsence(y, b, rightDeleted.GetValueOrDefault(id));
            CheckClock(x, a);
            CheckClock(y, b);
            RejectDeleteVersusMove(x, y, a, b);
            if (verified?.GetValueOrDefault(id) is { } before && y is not null && b is not null &&
                !ValueEqual(b, before) && ValueEqual(y, before))
                throw Review("remote_rollback");
            var selected = Select(x, y, a, b, ValueEqual);
            if (selected is null)
                continue;
            Guid? parent;
            Item location;
            if (x is null || y is null)
            {
                parent = selected.Parent;
                location = selected;
            }
            else
            {
                parent = Select(x.Parent, y.Parent, a?.Parent, b?.Parent, static (one, two) => one == two);
                location = x.Parent == parent ? x : y;
            }
            if (selected.Node.Name == "Entry" && !HistoryFits(selected))
                throw Review("history_retention_requires_review");
            expected.Add(id, new Choice(selected, parent, location));
        }

        var result = local.Clone();
        try
        {
            var meta = MergeMetadata(local, remote, localBase, remoteBase);
            result.Metadata.ReplaceWith(meta);
            var rebuilt = expected.ToDictionary(pair => pair.Key, pair =>
                CopyWithLocation(pair.Value, result));
            if (!rebuilt.TryGetValue(local.Identity, out var top) || expected[local.Identity].Parent is not null)
                throw Review("root_group_changed");
            foreach (var (id, selected) in expected)
            {
                if (id == local.Identity)
                    continue;
                if (selected.Parent is not { } parent || !rebuilt.TryGetValue(parent, out var destination) ||
                    destination.Name != "Group" || !Rooted(id, expected, local.Identity))
                    throw Review("invalid_group_move");
                destination.Add(rebuilt[id]);
            }
            result.RootGroup.ReplaceWith(top);
            var deleted = new XElement("DeletedObjects");
            foreach (var id in leftDeleted.Keys.Union(rightDeleted.Keys))
            {
                if (expected.ContainsKey(id))
                    continue;
                var one = leftDeleted.GetValueOrDefault(id);
                var two = rightDeleted.GetValueOrDefault(id);
                var selected = DeletionTime(one) >= DeletionTime(two) ? one : two;
                if (selected is not null)
                    deleted.Add(new XElement(selected));
            }
            result.DatabaseRoot.SetElementValue("DeletedObjects", null);
            result.DatabaseRoot.Add(deleted);
            if (!KdbxXml.Validate(result) || expected.Count != Index(result).Count)
                throw Review("merged_model_incomplete");

            VerifyInputs(local, remote, result, localBase, remoteBase);
            return result;
        }
        catch { result.Dispose(); throw; }
    }

    /// <summary>
    /// Proves that a three-way merge lost nothing: each object equals one of its inputs, every side's change is
    /// present, and nothing was invented.
    /// </summary>
    internal static void VerifyInputs(KdbxDocument local, KdbxDocument remote, KdbxDocument candidate,
        KdbxDocument localBase, KdbxDocument remoteBase)
    {
        if (!candidate.CanWrite || !SecurityMatches(local, candidate) || !SecurityMatches(remote, candidate) ||
            local.Identity != remote.Identity || local.Identity != candidate.Identity)
            throw Review("candidate_identity_or_security");
        var result = Index(candidate);
        var inputs = new[] { Index(local), Index(remote) };
        var ancestry = new[] { Index(localBase), Index(remoteBase) };
        var leftRevisions = inputs[0];
        var rightRevisions = inputs[1];
        var leftAncestor = ancestry[0];
        var rightAncestor = ancestry[1];
        if (result.Keys.Any(id => !leftRevisions.ContainsKey(id) && !rightRevisions.ContainsKey(id)))
            throw Review("invented_candidate_object");
        foreach (var id in leftRevisions.Keys.Union(rightRevisions.Keys).Union(leftAncestor.Keys).Union(rightAncestor.Keys))
        {
            var current = result.GetValueOrDefault(id);
            var localValue = leftRevisions.GetValueOrDefault(id);
            var remoteValue = rightRevisions.GetValueOrDefault(id);
            var priorLocal = leftAncestor.GetValueOrDefault(id);
            var priorRemote = rightAncestor.GetValueOrDefault(id);
            RejectDeleteVersusMove(localValue, remoteValue, priorLocal, priorRemote);
            var localChanged = !ValueEqual(localValue, priorLocal) || !ValueEqual(priorLocal, priorRemote);
            var remoteChanged = !ValueEqual(remoteValue, priorRemote);
            if (!ValueEqual(current, localValue) && !ValueEqual(current, remoteValue) ||
                localChanged && !ValueEqual(current, localValue) ||
                remoteChanged && !ValueEqual(current, remoteValue) ||
                !localChanged && !remoteChanged && !ValueEqual(current, localValue))
                throw Review("candidate_lost_current_value_or_history");

            if (current is not null)
            {
                var leftMove = localValue is not null && (localValue.Parent != priorLocal?.Parent || priorLocal?.Parent != priorRemote?.Parent);
                var rightMove = remoteValue is not null && remoteValue.Parent != priorRemote?.Parent;
                if (current.Parent != localValue?.Parent && current.Parent != remoteValue?.Parent ||
                    leftMove && current.Parent != localValue!.Parent ||
                    rightMove && current.Parent != remoteValue!.Parent)
                    throw Review("candidate_lost_group_movement");
            }
        }
    }

    // This proof applies only to the last verified baseline, never to a pending local checkpoint.
    // Preserve the peer's exact bytes after verifying all substantive current objects and ancestry.
    internal static bool CanAdoptRemote(KdbxDocument local, KdbxDocument remote, KdbxDocument ancestor)
    {
        if (!SyncEquivalent(local, ancestor) || !remote.CanWrite || !SecurityMatches(ancestor, remote) ||
            remote.Identity != ancestor.Identity)
            return false;
        var before = Index(ancestor);
        var after = Index(remote);
        var deletions = Tombstones(remote);
        foreach (var id in before.Keys.Union(after.Keys))
        {
            var prior = before.GetValueOrDefault(id);
            var current = after.GetValueOrDefault(id);
            CheckAbsence(current, prior, deletions.GetValueOrDefault(id));
            CheckClock(current, prior);
            if (current?.Node.Name == "Entry" && !HistoryFits(current))
                throw Review("history_retention_requires_review");
        }
        VerifyInputs(local, remote, remote, ancestor, ancestor);
        return true;
    }

    private static void RejectDeleteVersusMove(Item? local, Item? remote, Item? beforeLocal, Item? beforeRemote)
    {
        if (beforeLocal is null || beforeRemote is null)
            return;
        if (local is null && remote is not null && remote.Parent != beforeRemote.Parent ||
            remote is null && local is not null && (local.Parent != beforeLocal.Parent || beforeLocal.Parent != beforeRemote.Parent))
            throw Review("delete_versus_move");
    }

    internal static Dictionary<Guid, Item> Index(KdbxDocument vault) => vault.RootGroup.DescendantsAndSelf()
        .Where(node => node.Name == "Group" && node.Parent?.Name is { LocalName: "Root" or "Group" } ||
            node.Name == "Entry" && node.Parent?.Name == "Group")
        .ToDictionary(KdbxDocument.Id, node => new Item(node,
            node.Parent?.Name == "Group" ? KdbxDocument.Id(node.Parent) : null, vault));

    private static bool Rooted(Guid start, Dictionary<Guid, Choice> all, Guid root)
    {
        var seen = new HashSet<Guid>();
        var id = start;
        while (seen.Add(id) && all.TryGetValue(id, out var current))
        {
            if (id == root)
                return true;
            if (current.Parent is not { } parent)
                return false;
            id = parent;
        }
        return false;
    }

    private static T Select<T>(T local, T remote, T localBase, T remoteBase, Func<T, T, bool> equal)
    {
        if (equal(local, remote))
            return local;
        var leftChanged = !equal(local, localBase) || !equal(localBase, remoteBase);
        var rightChanged = !equal(remote, remoteBase);
        if (leftChanged && !rightChanged) return local;
        if (!leftChanged && rightChanged) return remote;
        throw Review("competing_substantive_changes");
    }

    private static void CheckClock(Item? value, Item? prior)
    {
        if (value is null || ValueEqual(value, prior))
            return;
        var clock = KdbxDocument.ReadTime(value.Node.Element("Times")?.Element("LastModificationTime"));
        if (clock > DateTimeOffset.UtcNow.AddMinutes(5))
            throw Review("future_dated_edit");
    }

    private static void CheckAbsence(Item? current, Item? previous, XElement? deletion)
    {
        if (current is not null || previous is null)
            return;
        var modification = KdbxDocument.ReadTime(previous.Node.Element("Times")?.Element("LastModificationTime"));
        var gone = KdbxDocument.ReadTime(deletion?.Element("DeletionTime"));
        if (gone is null || modification is not null && gone <= modification || gone > DateTimeOffset.UtcNow.AddMinutes(5))
            throw Review("missing_object_without_trustworthy_tombstone");
    }

    private static bool HistoryFits(Item item)
    {
        if (!int.TryParse(item.Source.Metadata.Element("HistoryMaxItems")?.Value, out var maximum) || maximum < 0)
            return true;
        return (item.Node.Element("History")?.Elements("Entry").Count() ?? 0) <= maximum;
    }

    private static Dictionary<Guid, XElement> Tombstones(KdbxDocument source) =>
        source.DatabaseRoot.Element("DeletedObjects")?.Elements("DeletedObject").ToDictionary(KdbxDocument.Id) ?? [];

    private static DateTimeOffset DeletionTime(XElement? record) =>
        KdbxDocument.ReadTime(record?.Element("DeletionTime")) ?? DateTimeOffset.MinValue;

    private static XElement MergeMetadata(KdbxDocument local, KdbxDocument remote, KdbxDocument oldLocal, KdbxDocument oldRemote)
    {
        var meta = new XElement("Meta");
        var docs = new[] { local.Metadata, remote.Metadata, oldLocal.Metadata, oldRemote.Metadata };
        foreach (var name in docs.SelectMany(d => d.Elements()).Select(e => e.Name).Distinct())
        {
            var items = docs.Select(d => d.Element(name)).ToArray();
            var optional = name.LocalName switch
            {
                "CustomData" => ChooseMap("CustomData", "Item", "Key", items),
                "CustomIcons" => ChooseMap("CustomIcons", "Icon", "UUID", items),
                _ when MetaUi.Contains(name.LocalName) => items[0],
                _ => Select(items[0], items[1], items[2], items[3], XmlEqual)
            };
            if (optional is not null)
                meta.Add(new XElement(optional));
        }
        return meta;
    }

    private static XElement? ChooseMap(string root, string child, string id, XElement?[] sources)
    {
        if (sources.All(item => item is null))
            return null;
        var maps = sources.Select(set => set?.Elements(child).ToDictionary(item => item.Element(id)!.Value,
            StringComparer.Ordinal) ?? new Dictionary<string, XElement>(StringComparer.Ordinal)).ToArray();
        var merged = new XElement(root);
        foreach (var key in maps.SelectMany(m => m.Keys).Distinct(StringComparer.Ordinal))
        {
            var value = Select(maps[0].GetValueOrDefault(key), maps[1].GetValueOrDefault(key),
                maps[2].GetValueOrDefault(key), maps[3].GetValueOrDefault(key), XmlEqual);
            if (value is not null)
                merged.Add(new XElement(value));
        }
        return merged;
    }

    internal static XElement ImportEntry(Item item, KdbxDocument target) => CopyWithLocation(new Choice(item, item.Parent, item), target);

    private static XElement CopyWithLocation(Choice choice, KdbxDocument target)
    {
        var copy = CopyItem(choice.Item.Node);
        if (choice.Item != choice.Location)
        {
            CopyLocation(LocationFields[0], copy, choice.Location.Node);
            var times = copy.Element("Times");
            if (times is not null)
                CopyLocation(LocationFields[1], times, choice.Location.Node.Element("Times"));
        }
        foreach (var field in copy.Descendants("Binary").Select(item => item.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
        {
            var data = choice.Item.Source.Binaries[int.Parse(field.Value, CultureInfo.InvariantCulture)];
            var index = target.Binaries.FindIndex(bytes => bytes.AsSpan().SequenceEqual(data));
            if (index < 0)
            {
                index = target.Binaries.Count;
                target.Binaries.Add(data.ToArray());
            }
            field.Value = index.ToString(CultureInfo.InvariantCulture);
        }
        return copy;
    }

    private static void CopyLocation(string name, XElement target, XElement? source)
    {
        var next = source?.Element(name);
        var previous = target.Element(name);
        if (previous is not null)
        {
            if (next is null) previous.Remove();
            else previous.ReplaceWith(new XElement(next));
        }
        else if (next is not null)
            target.Add(new XElement(next));
    }

    private static XElement CopyItem(XElement item)
    {
        if (item.Name != "Group")
            return new XElement(item);
        return new XElement(item.Name, item.Attributes(), item.Nodes().Where(node =>
            node is not XElement child || child.Name != "Group" && child.Name != "Entry"));
    }

    internal static IReadOnlyList<string> DifferingFields(Item? one, Item? two)
    {
        if (one is null || two is null)
            return ["Presence"];
        var left = ForIntent(one);
        var right = ForIntent(two);
        var a = left.Elements("String").ToDictionary(field => field.Element("Key")!.Value, StringComparer.Ordinal);
        var b = right.Elements("String").ToDictionary(field => field.Element("Key")!.Value, StringComparer.Ordinal);
        var names = a.Keys.Union(b.Keys).Where(name => !XmlEqual(a.GetValueOrDefault(name), b.GetValueOrDefault(name)))
            .Select(name => name is "Title" or "UserName" or "Password" or "URL" or "Notes" ? name : "Custom fields")
            .Distinct().ToList();
        left.Elements("String").Remove();
        right.Elements("String").Remove();
        if (!XmlEqual(left, right)) names.Add("History, attachments or metadata");
        if (one.Parent != two.Parent) names.Add("Group");
        return names;
    }

    internal static bool ValueEqual(Item? one, Item? two) => one is null || two is null
        ? one is null && two is null
        : XmlEqual(ForIntent(one), ForIntent(two));

    private static XElement ForIntent(Item item)
    {
        var copy = CopyItem(item.Node);
        copy.Element("PreviousParentGroup")?.Remove();
        if (copy.Element("Times") is { } times)
        {
            times.Elements().Where(e => e.Name.LocalName is "LastAccessTime" or "UsageCount" or "LastModificationTime" or "LocationChanged").Remove();
            if (string.Equals(times.Element("Expires")?.Value, "False", StringComparison.OrdinalIgnoreCase))
                times.Element("ExpiryTime")?.Remove();
        }
        foreach (var reference in copy.Descendants("Binary").Select(e => e.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
        {
            var binary = item.Source.Binaries[int.Parse(reference.Value, CultureInfo.InvariantCulture)];
            reference.Value = Convert.ToHexString(SHA256.HashData(binary));
        }
        // 1.1.8: tags compare as a set everywhere (another client re-saves them in its own order and separator).
        VaultTags.Normalize(copy);
        return copy;
    }

    internal static bool SyncEquivalent(KdbxDocument one, KdbxDocument two) =>
        one.CanWrite && two.CanWrite && SecurityMatches(one, two) && SameBinaries(one, two) &&
        XmlEqual(SyncProjection(one), SyncProjection(two));

    private static XElement SyncProjection(KdbxDocument document)
    {
        var root = new XElement(document.Xml.Root!);
        root.Element("Meta")!.Elements().Where(item => MetaUi.Contains(item.Name.LocalName)).Remove();
        foreach (var item in root.Descendants().Where(node => node.Name == "Group" || node.Name == "Entry" && node.Parent?.Name == "Group"))
        {
            if (item.Name == "Group")
                item.Elements().Where(e => e.Name.LocalName is "IsExpanded" or "LastTopVisibleEntry").Remove();
            if (item.Element("Times") is not { } times)
                continue;
            times.Elements().Where(e => e.Name.LocalName is "LastAccessTime" or "UsageCount").Remove();
            if (string.Equals(times.Element("Expires")?.Value, "False", StringComparison.OrdinalIgnoreCase))
                times.Element("ExpiryTime")?.Remove();
        }
        return root;
    }

    private static bool SameBinaries(KdbxDocument one, KdbxDocument two) =>
        one.Binaries.Count == two.Binaries.Count &&
        one.Binaries.Zip(two.Binaries).All(pair => pair.First.AsSpan().SequenceEqual(pair.Second));

    internal static bool Equivalent(KdbxDocument one, KdbxDocument two) =>
        one.CanWrite && two.CanWrite && SecurityMatches(one, two) && SameBinaries(one, two) &&
        XmlEqual(one.Xml.Root, two.Xml.Root);

    // Historical operations and encrypted round-trip checks keep the original serialization contract.
    internal static bool SecurityMatches(KdbxDocument one, KdbxDocument two) =>
        CryptographicProtectionMatches(one, two) && one.Settings.Compressed == two.Settings.Compressed &&
        one.FormatVersion == two.FormatVersion && one.ProtectedAlgorithm == two.ProtectedAlgorithm && PublicMetadataMatches(one, two);

    private static bool CryptographicProtectionMatches(KdbxDocument one, KdbxDocument two) =>
        (one.Settings with { Compressed = two.Settings.Compressed }) == two.Settings;

    private static bool PublicMetadataMatches(KdbxDocument one, KdbxDocument two) =>
        (one.PublicCustomData ?? []).AsSpan().SequenceEqual(two.PublicCustomData ?? []);

    private static bool XmlEqual(XElement? one, XElement? two) => one is null || two is null
        ? one is null && two is null : XNode.DeepEquals(WithoutFormat(one), WithoutFormat(two));

    private static XElement WithoutFormat(XElement input) => new(input.Name,
        input.Attributes().OrderBy(attr => attr.Name.ToString(), StringComparer.Ordinal),
        input.HasElements ? input.Nodes().Where(node => node is not XText text || !string.IsNullOrWhiteSpace(text.Value))
            .Select(node => node is XElement child ? WithoutFormat(child) : node) : KdbxDocument.IsProtected(input) ? MemorySecret.EqualityToken(input.Value) : input.Nodes());

    private static PilotFailure Review(string stage) => new("semantic_integrity", "Vault changes require review. Encrypted evidence was kept.", stage);
}
