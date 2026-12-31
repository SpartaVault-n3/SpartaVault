using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// 1.1.9: what copying a group to a new vault, or a vault into a group, adds and leaves out. Counts only, no names or
/// values. <see cref="Fingerprint"/> identifies exactly this content and these choices: the copy is made only while it
/// still matches, so what was confirmed is what is copied.
/// </summary>
public sealed record GroupCopySummary(string Fingerprint, int Groups, int Entries, int Attachments, int HistoryVersions)
{
    /// <summary>Older versions of entries the receiving vault's history limits do not keep.</summary>
    public int HistoryLeftOut { get; init; }
    public int HistoryLimit { get; init; }
    /// <summary>The receiving vault's size limit for the older versions of one entry, in bytes; null when it has none.</summary>
    public long? HistorySizeLimit { get; init; }
    /// <summary>Archived entries in the selection, whether or not they are included.</summary>
    public int Archived { get; init; }
    public bool ArchivedIncluded { get; init; }
    public int RecycledLeftOut { get; init; }
    public int TemplatesLeftOut { get; init; }
    /// <summary>References ({REF:…}) to an entry in the copy, which are changed to its new identifier.</summary>
    public int ReferencesUpdated { get; init; }
    /// <summary>Entries with a reference that points outside the copy or cannot be tied to one entry. It is kept as written.</summary>
    public int EntriesWithOtherReferences { get; init; }
    public int EntriesWithPasskeys { get; init; }
    /// <summary>Import only: entries with the same title, username and website as an entry of the open vault.</summary>
    public int PossibleDuplicates { get; init; }
    /// <summary>Import only: the file is a copy of the open vault (same vault identity).</summary>
    public bool SameVault { get; init; }
    /// <summary>Import only: the name of the vault in the file, and of the group it becomes.</summary>
    public string SourceName { get; init; } = "";
    public string GroupName { get; init; } = "";
}

/// <summary>
/// 1.1.9 (approved by Lead-DEV, December 22, 2026; docs/DESIGN-GROUP-VAULT-COPY-120.md): a complete copy of a group tree,
/// prepared for another KDBX model. Every group and entry gets a new UUID, in both directions, and everything that refers
/// to one inside the copy follows: history, previous parents, icons, attachments and {REF:…@I:…} references. Preparing
/// changes neither model; <see cref="AddTo"/> adds the result to the receiving one.
/// </summary>
internal sealed class GroupCopy : IDisposable
{
    internal const string ScopeChangedCode = "copy_scope_changed";
    private static readonly string ZeroUuid = KdbxDocument.Pack(Guid.Empty);

    private readonly KdbxDocument source;
    private readonly KdbxDocument target;
    private readonly bool includeArchived;
    private readonly HistoryRetention retention;
    private readonly XElement? recycleBin;
    private readonly XElement? templates;
    private readonly Dictionary<Guid, Guid> groups = [];
    private readonly Dictionary<Guid, Guid> entries = [];
    private readonly Dictionary<string, string> icons = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> attachments = [];
    private readonly List<XElement> newIcons = [];
    private readonly List<byte[]> newBinaries = [];
    private readonly List<ImportedDuplicate> duplicates = [];
    private int attachmentCount, historyKept, historyLeftOut, referencesUpdated, otherReferences, passkeys, archived, recycled, templated;

    /// <summary>The copied group. In a new vault its content becomes the top level.</summary>
    internal XElement Group { get; private set; } = null!;
    internal GroupCopySummary Summary { get; private set; } = null!;
    internal IReadOnlyList<ImportedDuplicate> Duplicates => duplicates;

    private GroupCopy(KdbxDocument source, KdbxDocument target, bool includeArchived)
    {
        (this.source, this.target, this.includeArchived) = (source, target, includeArchived);
        retention = HistoryRetention.From(target.Metadata);
        recycleBin = Configured("RecycleBinUUID");
        templates = Configured("EntryTemplatesGroup");
    }

    /// <summary>
    /// Copies <paramref name="from"/> and everything below it for <paramref name="target"/>. The recycle bin, the entry
    /// templates group and, unless asked for, archived entries stay behind.
    /// </summary>
    /// <param name="into">The group that will receive the copy, or null when it becomes the top level of a new vault.</param>
    /// <param name="existing">Duplicate keys of the receiving vault's entries (<see cref="ImportMapping.DuplicateKey"/>).</param>
    internal static GroupCopy Prepare(KdbxDocument source, XElement from, KdbxDocument target, XElement? into, bool includeArchived,
        CancellationToken token, IReadOnlyDictionary<string, Guid>? existing = null, string? name = null)
    {
        if (!source.CanWrite)
            throw new PilotFailure("copy_unsupported_content",
                "This vault holds data from another app that Sparta cannot copy completely, so nothing was copied.");
        var copy = new GroupCopy(source, target, includeArchived);
        try
        {
            copy.Select(from, inArchive: false);
            copy.Group = copy.CopyGroup(from, existing, token);
            copy.Group.Element("PreviousParentGroup")?.Remove();
            if (name is not null) copy.Group.SetElementValue("Name", name);
            copy.CheckFormat();
            copy.CheckLimits(into);
            copy.Summary = copy.Describe(from, name, token);
            return copy;
        }
        catch { copy.Dispose(); throw; }
    }

    private XElement? Configured(string field) =>
        (string?)source.Metadata.Element(field) is { Length: > 0 } id ? source.FindGroup(KdbxDocument.ParseId(id)) : null;

    // First pass: which groups and entries are copied, and their new identifiers. References can then point forward.
    private void Select(XElement group, bool inArchive)
    {
        groups.Add(KdbxDocument.Id(group), Guid.NewGuid());
        foreach (var entry in group.Elements("Entry"))
        {
            if (inArchive) archived++;
            entries.Add(KdbxDocument.Id(entry), Guid.NewGuid());
        }
        foreach (var child in group.Elements("Group"))
        {
            var count = child.Descendants("Entry").Count(entry => entry.Parent?.Name == "Group");
            var archive = inArchive || Vault.IsArchiveGroup(child);
            if (child == recycleBin) recycled += count;
            else if (child == templates) templated += count;
            else if (archive && !includeArchived) archived += ArchivedBelow(child);
            else Select(child, archive);
        }
    }

    private int ArchivedBelow(XElement archive) => archive.Elements("Entry").Count() +
        archive.Elements("Group").Where(child => child != recycleBin && child != templates).Sum(ArchivedBelow);

    private XElement CopyGroup(XElement group, IReadOnlyDictionary<string, Guid>? existing, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var copy = new XElement(group.Name, group.Attributes());
        foreach (var child in group.Elements())
        {
            switch (child.Name.LocalName)
            {
                case "Group":
                    if (groups.ContainsKey(KdbxDocument.Id(child))) copy.Add(CopyGroup(child, existing, token));
                    break;
                case "Entry":
                    copy.Add(CopyEntry(child, existing, token));
                    break;
                // The entry last scrolled to in another app: a view position, not content.
                case "LastTopVisibleEntry":
                    break;
                default:
                    copy.Add(new XElement(child));
                    break;
            }
        }
        copy.SetElementValue("UUID", KdbxDocument.Pack(groups[KdbxDocument.Id(group)]));
        MapPreviousParent(copy);
        MapIcon(copy);
        if (copy.Element("DefaultAutoTypeSequence") is { } sequence && MapReferences(sequence)) otherReferences++;
        return copy;
    }

    private XElement CopyEntry(XElement entry, IReadOnlyDictionary<string, Guid>? existing, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var copy = new XElement(entry);
        var id = entries[KdbxDocument.Id(entry)];
        // The receiving vault trims history on every save. Trimming here first is what lets the summary say so beforehand.
        var versions = entry.Element("History")?.Elements("Entry").ToArray() ?? [];
        var kept = retention.Retain(versions, item => item, _ => source);
        historyKept += kept.Length;
        historyLeftOut += versions.Length - kept.Length;
        copy.Element("History")?.Remove();
        if (kept.Length > 0) copy.Add(new XElement("History", kept.Select(version => new XElement(version))));

        // An entry's older versions carry its identifier, or the file is refused when it is opened.
        var other = false;
        foreach (var version in copy.DescendantsAndSelf("Entry"))
        {
            version.SetElementValue("UUID", KdbxDocument.Pack(id));
            MapPreviousParent(version);
            MapIcon(version);
            foreach (var reference in version.Elements("Binary").Select(item => item.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
                reference.Value = MapAttachment(int.Parse(reference.Value, CultureInfo.InvariantCulture)).ToString(CultureInfo.InvariantCulture);
            foreach (var value in version.Elements("String").Select(item => item.Element("Value")!)
                .Concat(version.Elements("OverrideURL"))
                .Concat(version.Element("AutoType")?.Descendants().Where(node => node.Name.LocalName is "DefaultSequence" or "KeystrokeSequence") ?? []))
                other |= MapReferences(value);
        }
        if (other) otherReferences++;
        attachmentCount += copy.Elements("Binary").Count();
        if (copy.Elements("String").Any(item => ((string?)item.Element("Key"))?.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal) == true)) passkeys++;
        if (existing is not null)
        {
            var title = KdbxDocument.Field(entry, "Title");
            if (existing.TryGetValue(ImportMapping.DuplicateKey(title, KdbxDocument.Field(entry, "UserName"), KdbxDocument.Field(entry, "URL")), out var match))
                duplicates.Add(new(id, match, title));
        }
        return copy;
    }

    // Lead-DEV requirement 3: kept where that group is copied too, with its new identifier; otherwise it points nowhere.
    private void MapPreviousParent(XElement item)
    {
        if (item.Element("PreviousParentGroup") is not { Value: { Length: > 0 } value } previous || value == ZeroUuid) return;
        if (groups.TryGetValue(KdbxDocument.ParseId(value), out var parent)) previous.Value = KdbxDocument.Pack(parent);
        else previous.Remove();
    }

    // The image goes with the entry or group. One the receiving vault already has is used instead of a second copy.
    private void MapIcon(XElement item)
    {
        if (item.Element("CustomIconUUID") is not { Value: { Length: > 0 } value } icon || value == ZeroUuid) return;
        if (!icons.TryGetValue(value, out var mapped))
        {
            var image = source.Metadata.Element("CustomIcons")?.Elements("Icon").FirstOrDefault(node => (string?)node.Element("UUID") == value);
            if (image is null) mapped = "";
            else if (target.Metadata.Element("CustomIcons")?.Elements("Icon").Concat(newIcons)
                .FirstOrDefault(node => (string?)node.Element("Data") == (string?)image.Element("Data")) is { } same)
                mapped = (string)same.Element("UUID")!;
            else
            {
                var added = new XElement(image);
                added.SetElementValue("UUID", mapped = KdbxDocument.Pack(Guid.NewGuid()));
                newIcons.Add(added);
            }
            icons.Add(value, mapped);
        }
        // An identifier without an image shows nothing in any app.
        if (mapped.Length == 0) { icon.Remove(); return; }
        icon.Value = mapped;
        // "host iconUUID": which website the icon came from (Vault.WebsiteIconKey).
        if (item.Element("CustomData")?.Elements("Item").FirstOrDefault(data => (string?)data.Element("Key") == Vault.WebsiteIconKey)?.Element("Value")
                is { } record && record.Value.Split(' ') is [{ Length: > 0 } host, var recorded] && recorded == value)
            record.Value = host + " " + mapped;
    }

    private int MapAttachment(int index)
    {
        if (attachments.TryGetValue(index, out var mapped)) return mapped;
        var data = source.Binaries[index];
        mapped = target.Binaries.FindIndex(bytes => bytes.AsSpan().SequenceEqual(data));
        if (mapped < 0)
        {
            var added = newBinaries.FindIndex(bytes => bytes.AsSpan().SequenceEqual(data));
            if (added < 0)
            {
                added = newBinaries.Count;
                newBinaries.Add(data.ToArray());
            }
            mapped = target.Binaries.Count + added;
        }
        attachments.Add(index, mapped);
        return mapped;
    }

    /// <summary>
    /// {REF:P@I:UUID} reads a field of the entry with that identifier in other KeePass apps. One to an entry in this copy
    /// gets its new identifier (same length, changed in place). Any other reference is kept as written: it points outside
    /// the copy, or searches by title or another field and could match several entries.
    /// </summary>
    /// <returns>True when the value holds a reference that was kept as written.</returns>
    private bool MapReferences(XElement value)
    {
        var sealedValue = KdbxDocument.IsProtected(value);
        // Protected values are opened into one buffer, which is cleared; no text is made from them.
        var bytes = sealedValue ? MemorySecret.Open(value.Value) : Encoding.UTF8.GetBytes(value.Value);
        try
        {
            var (changed, other) = (false, false);
            Span<byte> uuid = stackalloc byte[16];
            for (var at = 0; Find(bytes, at) is >= 0 and var start; at = start + 5)
            {
                // {REF:<field>@I:<32 hexadecimal digits>}
                const int identifier = 9, length = identifier + 32 + 1;
                if (start + length <= bytes.Length && bytes[start + 6] == '@' && (bytes[start + 7] | 0x20) == 'i' && bytes[start + 8] == ':' &&
                    "TUPANI"u8.Contains((byte)(bytes[start + 5] & ~0x20)) && bytes[start + length - 1] == '}' &&
                    Convert.FromHexString(bytes.AsSpan(start + identifier, 32), uuid, out _, out _) == System.Buffers.OperationStatus.Done &&
                    entries.TryGetValue(new Guid(uuid), out var mapped))
                {
                    Convert.TryToHexString(mapped.ToByteArray(), bytes.AsSpan(start + identifier, 32), out _);
                    changed = true;
                    referencesUpdated++;
                }
                else other = true;
            }
            if (changed) value.Value = sealedValue ? MemorySecret.Seal(bytes) : Encoding.UTF8.GetString(bytes);
            return other;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }

        static int Find(ReadOnlySpan<byte> text, int from)
        {
            for (var at = from; at + 5 <= text.Length; at++)
            {
                var next = text[at..].IndexOf((byte)'{');
                if (next < 0) return -1;
                at += next;
                if (at + 5 <= text.Length && Ascii.EqualsIgnoreCase(text.Slice(at, 5), "{REF:"u8)) return at;
            }
            return -1;
        }
    }

    // Lead-DEV decision: the receiving vault's format is never raised, and nothing 4.0 has no place for is dropped silently.
    private void CheckFormat()
    {
        if (target.FormatVersion < Reconciler.Kdbx41 && source.FormatVersion >= Reconciler.Kdbx41 &&
            newIcons.Append(Group).Any(Reconciler.Requires41))
            throw new PilotFailure("copy_requires_kdbx41",
                "The open vault uses the older KDBX 4.0 format, which has no place for some of the data in this file. " +
                "Nothing was imported. Import it into a KDBX 4.1 vault instead.");
    }

    private void CheckLimits(XElement? into)
    {
        var level = into is null ? target.RootGroup.Ancestors().Count() : into.Ancestors().Count() + 1;
        // Ancestors() counts from the copied group, which has no parent yet.
        if (level + Group.DescendantsAndSelf().Max(node => node.Ancestors().Count()) >= KdbxLimits.MaxDepth - 2)
            throw new PilotFailure("group_depth", "The groups would be nested deeper than a vault supports. Choose a destination nearer the top level.");
        if (target.RootGroup.DescendantsAndSelf().Count(node => node.Name.LocalName is "Group" or "Entry") +
                (target.Metadata.Element("CustomIcons")?.Elements("Icon").Count() ?? 0) + groups.Count + entries.Count + newIcons.Count > KdbxLimits.MaxObjects ||
            target.Xml.Descendants().Count() + Group.DescendantsAndSelf().Count() + newIcons.Sum(icon => icon.DescendantsAndSelf().Count()) > KdbxLimits.MaxXmlElements)
            throw new PilotFailure("copy_too_large", "The vault would hold more groups and entries than Sparta supports.");
        if (target.Binaries.Concat(newBinaries).Sum(data => (long)data.Length) > KdbxLimits.PayloadBytes)
            throw new PilotFailure("copy_too_large", "The attachments would make the vault larger than Sparta supports.");
    }

    private GroupCopySummary Describe(XElement from, string? name, CancellationToken token)
    {
        var summary = new GroupCopySummary("", groups.Count - 1, entries.Count, attachmentCount, historyKept)
        {
            HistoryLeftOut = historyLeftOut, HistoryLimit = retention.Count, HistorySizeLimit = retention.Bytes == long.MaxValue ? null : retention.Bytes, Archived = archived, ArchivedIncluded = includeArchived,
            RecycledLeftOut = recycled, TemplatesLeftOut = templated, ReferencesUpdated = referencesUpdated,
            EntriesWithOtherReferences = otherReferences, EntriesWithPasskeys = passkeys, PossibleDuplicates = duplicates.Count,
            GroupName = name ?? "", SourceName = source.Name
        };
        return summary with { Fingerprint = Fingerprint(from, summary, token) };
    }

    // The selected content of the source (never the new identifiers, which differ every time) and what the summary says.
    private string Fingerprint(XElement from, GroupCopySummary summary, CancellationToken token)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(XElement node)
        {
            token.ThrowIfCancellationRequested();
            var plain = new XElement(node);
            foreach (var value in plain.Descendants("Value"))
            {
                // Protected values stay sealed: their keyed equality token stands for them.
                if (KdbxDocument.IsProtected(value)) value.Value = MemorySecret.EqualityToken(value.Value);
                else if (value.Attribute("Ref") is { } reference && value.Parent?.Name == "Binary")
                    reference.Value = Convert.ToHexString(SHA256.HashData(source.Binaries[int.Parse(reference.Value, CultureInfo.InvariantCulture)]));
            }
            var bytes = Encoding.UTF8.GetBytes(plain.ToString(SaveOptions.DisableFormatting));
            hash.AppendData(bytes);
            CryptographicOperations.ZeroMemory(bytes);
        }
        void Walk(XElement group)
        {
            Add(new XElement(group.Name, group.Elements().Where(child => child.Name.LocalName is not ("Group" or "Entry"))));
            foreach (var entry in group.Elements("Entry")) Add(entry);
            foreach (var child in group.Elements("Group").Where(child => groups.ContainsKey(KdbxDocument.Id(child)))) Walk(child);
        }
        Walk(from);
        foreach (var icon in source.Metadata.Element("CustomIcons")?.Elements("Icon").Where(icon => icons.ContainsKey((string?)icon.Element("UUID") ?? "")) ?? [])
            Add(icon);
        hash.AppendData(Encoding.UTF8.GetBytes(summary.ToString()));
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    /// <summary>Lead-DEV requirement 4: refuses unless the content is still what <paramref name="confirmed"/> described.</summary>
    internal void RequireConfirmed(string confirmed)
    {
        if (!string.Equals(Summary.Fingerprint, confirmed, StringComparison.Ordinal))
            throw new PilotFailure(ScopeChangedCode, "The content changed since the summary was shown. Nothing was copied. Check the new summary.");
        if (Summary.Entries == 0)
            throw new PilotFailure("copy_empty", "There is no entry to copy.");
    }

    /// <summary>Adds the copy to the model it was prepared for: into a group, or as the top level of a new vault.</summary>
    internal void AddTo(XElement? into)
    {
        target.Binaries.AddRange(newBinaries);
        newBinaries.Clear();
        if (newIcons.Count > 0)
        {
            var list = target.Metadata.Element("CustomIcons");
            if (list is null) target.Metadata.Add(list = new XElement("CustomIcons"));
            list.Add(newIcons);
        }
        if (into is not null)
        {
            into.Add(Group);
            return;
        }
        // The top level keeps its own identifier and the vault's name; what pointed to the copied group now points to it.
        var top = target.RootGroup;
        var copied = (string)Group.Element("UUID")!;
        foreach (var previous in Group.Descendants("PreviousParentGroup").Where(node => node.Value == copied))
            previous.Value = (string)top.Element("UUID")!;
        var content = Group.Elements().Where(child => child.Name.LocalName is not ("UUID" or "Name")).ToArray();
        foreach (var child in content)
        {
            if (child.Name.LocalName is not ("Group" or "Entry")) top.Element(child.Name)?.Remove();
            child.Remove();
            top.Add(child);
        }
    }

    public void Dispose()
    {
        foreach (var data in newBinaries) KdbxKey.Clear(data);
        newBinaries.Clear();
    }
}

// Vault, part (1.1.9): the rules for copying a group out of, and a vault into, the open vault.
internal sealed partial class Vault
{
    /// <summary>Whether <paramref name="group"/> can be exported to a new vault (also in a read-only session).</summary>
    private bool CanExportGroup(XElement group) => group != document.RootGroup && group != RecycleBin && !InRecycleBin(group) &&
        !InTemplates(group) && !InArchiveHierarchy(group) && group.Descendants("Entry").Any();

    private bool CanImportVaultInto(XElement group) => group != RecycleBin && !InRecycleBin(group) &&
        !InTemplates(group) && !InArchiveHierarchy(group);

    /// <summary>The entry templates group or a group at any depth below it. When another app chose the top level as the templates
    /// group, only the top level itself counts, or no group of that vault could be copied.</summary>
    private bool InTemplates(XElement group) => ConfiguredGroup("EntryTemplatesGroup") is { } templates &&
        (group == templates || templates != document.RootGroup && group.Ancestors().Contains(templates));

    /// <summary>Prepares a copy of a group as the content of the new vault <paramref name="target"/>. Changes nothing.</summary>
    internal GroupCopy PrepareGroupExport(Guid id, KdbxDocument target, bool includeArchived, CancellationToken token)
    {
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes first.");
        var group = RequireGroup(id);
        if (!CanExportGroup(group))
            throw new PilotFailure("invalid_group_source", "Choose a group with entries, outside the archive, the recycle bin and the templates group.");
        // The new vault keeps as much history as this one, and treats the same standard fields as protected.
        foreach (var name in new[] { "HistoryMaxItems", "HistoryMaxSize", "MaintenanceHistoryDays", "MemoryProtection" })
        {
            target.Metadata.Element(name)?.Remove();
            if (document.Metadata.Element(name) is { } value) target.Metadata.Add(new XElement(value));
        }
        return GroupCopy.Prepare(document, group, target, null, includeArchived, token);
    }

    /// <summary>Prepares a copy of the vault <paramref name="source"/> as a new subgroup of <paramref name="destination"/>. Changes nothing.</summary>
    internal GroupCopy PrepareVaultImport(KdbxDocument source, Guid destination, bool includeArchived, CancellationToken token)
    {
        document.RequireWritable();
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes first.");
        var into = RequireGroup(destination);
        if (!CanImportVaultInto(into))
            throw new PilotFailure("invalid_group_target", "Choose a destination outside the archive, the recycle bin and the templates group.");
        var recycledGroups = RecycledGroupIds();
        var existing = new Dictionary<string, Guid>();
        foreach (var item in document.Entries().Where(item => !recycledGroups.Contains(item.GroupId)))
            existing.TryAdd(ImportMapping.DuplicateKey(item.Title, item.UserName, item.Website), item.Id);
        return GroupCopy.Prepare(source, source.RootGroup, document, into, includeArchived, token, existing, ImportedGroupName(source, into));
    }

    // Named after the vault. A group called Archive would archive everything in it, and two of one name are hard to tell apart.
    private static string ImportedGroupName(KdbxDocument source, XElement into)
    {
        var name = source.Name.Trim();
        if (name.Length == 0) name = ((string?)source.RootGroup.Element("Name") ?? "").Trim();
        if (name.Length == 0) name = "Imported vault";
        if (name.Length > 130) name = name[..130].TrimEnd();
        if (ArchiveName(name)) name += " (imported)";
        var taken = into.Elements("Group").Select(group => ((string?)group.Element("Name") ?? "").Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var unique = name;
        for (var number = 2; taken.Contains(unique); number++) unique = $"{name} ({number})";
        return unique;
    }

    internal void ApplyVaultImport(GroupCopy copy, Guid destination)
    {
        var into = RequireGroup(destination);
        // Marked before the first change, so every path that discards changes knows the model was touched.
        dirty = true;
        copy.AddTo(into);
    }
}
