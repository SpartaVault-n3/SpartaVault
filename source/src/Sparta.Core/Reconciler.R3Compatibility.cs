using System.Globalization;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

// Reconciler, part: compatibility rules so models written by other KeePass clients compare equal when only formatting
// or defaults differ.
internal static partial class Reconciler
{
    private const uint Kdbx40 = 0x00040000;
    internal const uint Kdbx41 = 0x00040001;
    private const string XcModified = "_LAST_MODIFIED";
    private const string XcSlug = "KPXC_RANDOM_SLUG";

    private static string? R3CompatibilityIssue(KdbxDocument local, KdbxDocument peer)
    {
        if (local.Identity != peer.Identity) return "incompatible_database_identity";
        if (local.FormatVersion is not (Kdbx40 or Kdbx41) || peer.FormatVersion is not (Kdbx40 or Kdbx41))
            return "unsupported_kdbx_format";
        if (local.ProtectedAlgorithm is not (2 or 3) || peer.ProtectedAlgorithm is not (2 or 3))
            return "unsupported_protected_stream";
        if (!local.CanWrite || !peer.CanWrite) return "unsupported_kdbx_feature";
        if (!CryptographicProtectionMatches(local, peer)) return "cryptographic_security_mismatch";
        if (!PublicMetadataMatches(local, peer)) return "unknown_public_custom_metadata";
        return null;
    }

    internal static void LogR3Compatibility(KdbxDocument local, KdbxDocument remote, PilotOperation? log)
    {
        if (log is null) return;
        log.Write("two_input_compatibility", ("local_format", local.FormatVersion.ToString("X8", CultureInfo.InvariantCulture)),
            ("remote_format", remote.FormatVersion.ToString("X8", CultureInfo.InvariantCulture)),
            ("local_stream", local.ProtectedAlgorithm), ("remote_stream", remote.ProtectedAlgorithm),
            ("features_supported", local.CanWrite && remote.CanWrite), ("reason", R3CompatibilityIssue(local, remote) ?? "compatible"));
    }

    internal static uint R3OutputVersion(KdbxDocument local, KdbxDocument remote) =>
        local.FormatVersion == Kdbx41 || Requires41(local) || Requires41(remote) ? Kdbx41 : Kdbx40;

    private static bool Requires41(KdbxDocument document) => Requires41(document.Xml.Root!);

    internal static bool Requires41(XElement content) => content.Descendants().Any(node =>
        (node.Name.LocalName, node.Parent?.Name.LocalName) switch
        {
            ("Tags", "Group") or ("Name", "Icon") => node.Value.Length != 0,
            ("QualityCheck", "Entry") => Is(node, "False"),
            ("LastModificationTime", "Icon" or "Item") => true,
            // Keep parent evidence when saving across clients that omit it in 4.0.
            ("PreviousParentGroup", "Entry" or "Group") => node.Value != ZeroUuid && node.Value.Length != 0,
            _ => false
        });

    private static readonly string ZeroUuid = KdbxDocument.Pack(Guid.Empty);

    private static bool Is(XElement? node, string value) =>
        node is { HasElements: false, HasAttributes: false } && node.Value.Equals(value,
            value is "True" or "False" or "Null" ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static bool StandardOptionalField(string name) => name is "UserName" or "URL" or "Notes";

    /// <summary>
    /// Brings an entry or group to one form for comparison. Other KeePass apps leave default values out or write them
    /// explicitly, and write dates in two ways; those differences are not changes. Works on a copy: the vault keeps the
    /// form it has.
    /// </summary>
    private static void NormalizeR3Node(XElement copy, bool protectedPasswordDefault)
    {
        foreach (var attribute in copy.DescendantsAndSelf().Attributes(XNamespace.Xml + "space").ToArray()) attribute.Remove();
        foreach (var value in copy.Elements("String").Elements("Value"))
        {
            if (value.Attribute("Protected") is not { } flag) continue;
            if (KdbxDocument.IsProtected(value)) flag.Value = "True";
            else flag.Remove();
        }

        if (copy.Name == "Entry")
        {
            Drop(copy, "IconID", "0");
            Drop(copy, "QualityCheck", "True");
            Drop(copy, "Tags", "");
            Drop(copy, "ForegroundColor", "");
            Drop(copy, "BackgroundColor", "");
            Drop(copy, "OverrideURL", "");
            Drop(copy, "CustomIconUUID", ZeroUuid);
            if (copy.Element("AutoType") is { HasAttributes: false } autoType)
            {
                Drop(autoType, "Enabled", "True");
                Drop(autoType, "DataTransferObfuscation", "0");
                Drop(autoType, "DefaultSequence", "");
                if (!autoType.HasElements && string.IsNullOrWhiteSpace(autoType.Value)) autoType.Remove();
            }
            foreach (var field in copy.Elements("String").Where(field =>
                field.Element("Key") is { } key && StandardOptionalField(key.Value) && Is(field.Element("Value"), "") ||
                protectedPasswordDefault && field.Element("Key")?.Value == "Password" &&
                    IsProtectedEmptyValue(field.Element("Value"))).ToArray())
                field.Remove();
        }
        else
        {
            Drop(copy, "Notes", "");
            Drop(copy, "Tags", "");
            Drop(copy, "DefaultAutoTypeSequence", "");
            Drop(copy, "EnableAutoType", "Null");
            Drop(copy, "EnableSearching", "Null");
            Drop(copy, "CustomIconUUID", ZeroUuid);
        }

        if (copy.Element("Times") is { } times)
        {
            Drop(times, "Expires", "False");
            // 1.1.4: only timestamps are normalized. Expires (True/False) and UsageCount are not times: an entry with
            // expiry turned on made this comparison throw "Invalid KDBX timestamp".
            foreach (var time in times.Elements().Where(element => element.Name.LocalName.EndsWith("Time", StringComparison.Ordinal) ||
                         element.Name.LocalName == "LocationChanged").ToArray())
                if (KdbxDocument.ReadTime(time) is { } value) time.Value = KdbxDocument.Time(value);
        }

        if (copy.Element("CustomData") is { } custom)
        {
            // This KeePassXC marker describes changes to the keyed map itself.
            foreach (var item in custom.Elements("Item").Where(item => XcMarker(item) is not null).ToArray()) item.Remove();
            if (!custom.HasElements && !custom.HasAttributes && string.IsNullOrWhiteSpace(custom.Value)) custom.Remove();
        }
        SortMembers(copy);
    }

    private static bool IsProtectedEmptyValue(XElement? value)
    {
        if (value is null || !KdbxDocument.IsProtected(value)) return false;
        var bytes = MemorySecret.Open(value.Value);
        try { return bytes.Length == 0; }
        finally { KdbxKey.Clear(bytes); }
    }

    private static XElement? PasswordField(Item item) =>
        item.Node.Elements("String").FirstOrDefault(field => field.Element("Key")?.Value == "Password");

    private static bool HasExplicitPasswordPlaceholder(Item item) =>
        item.Node.Name == "Entry" &&
        Is(item.Source.Metadata.Element("MemoryProtection")?.Element("ProtectPassword"), "True") &&
        IsProtectedEmptyValue(PasswordField(item)?.Element("Value"));

    private static XElement? PasswordPlaceholder(Item selected, Item? first, Item? second)
    {
        if (selected.Node.Name != "Entry") return null;
        if (HasExplicitPasswordPlaceholder(selected)) return PasswordField(selected);
        if (PasswordField(selected) is not null) return null;
        return new[] { first, second }.OfType<Item>()
            .Where(item => HasExplicitPasswordPlaceholder(item) && CurrentEqual(item, selected))
            .Select(PasswordField).FirstOrDefault();
    }

    internal static bool PreservesExplicitPasswordPlaceholders(KdbxDocument required, KdbxDocument candidate)
    {
        var found = Index(candidate);
        foreach (var (id, expected) in Index(required))
        {
            if (!found.TryGetValue(id, out var other)) continue;
            if (HasExplicitPasswordPlaceholder(expected) && !HasExplicitPasswordPlaceholder(other) ||
                History(expected).Where(HasExplicitPasswordPlaceholder)
                    .Any(revision => !History(other).Any(item => SameRevision(item, revision) && HasExplicitPasswordPlaceholder(item))))
                return false;
        }
        return true;
    }

    private static void Drop(XElement parent, string name, string value)
    {
        if (Is(parent.Element(name), value)) parent.Element(name)!.Remove();
    }

    private static void SortMembers(XElement parent)
    {
        foreach (var child in parent.Elements()) SortMembers(child);
        if (!parent.HasElements) return;
        var sorted = parent.Elements().OrderBy(child => child.Name.ToString(), StringComparer.Ordinal)
            .ThenBy(child => child.Name.LocalName is "String" or "Binary" or "Item" ? child.Element("Key")?.Value :
                child.Name.LocalName == "Icon" ? child.Element("UUID")?.Value : null, StringComparer.Ordinal).ToArray();
        parent.Elements().Remove();
        parent.Add(sorted);
    }

    private static XElement NormalizeR3Metadata(XElement source)
    {
        var metadata = new XElement(source);
        metadata.Elements().Where(item => MetaUi.Contains(item.Name.LocalName)).Remove();
        foreach (var attribute in metadata.DescendantsAndSelf().Attributes(XNamespace.Xml + "space").ToArray()) attribute.Remove();
        foreach (var name in new[] { "DatabaseDescription", "DefaultUserName", "Color" }) Drop(metadata, name, "");
        foreach (var name in new[] { "MasterKeyChangeRec", "MasterKeyChangeForce" }) Drop(metadata, name, "-1");
        foreach (var name in new[] { "RecycleBinUUID", "EntryTemplatesGroup" }) Drop(metadata, name, ZeroUuid);
        Drop(metadata, "MaintenanceHistoryDays", "365");
        Drop(metadata, "RecycleBinEnabled", "True");
        Drop(metadata, "MasterKeyChangeForceOnce", "False");
        if (metadata.Element("MemoryProtection") is { } mask)
        {
            foreach (var flag in mask.Elements().ToArray())
            {
                if (Is(flag, "False")) flag.Remove();
                else if (Is(flag, "True")) flag.Value = "True";
            }
        }
        foreach (var name in new[] { "MemoryProtection", "CustomIcons", "CustomData" })
            if (metadata.Element(name) is { HasAttributes: false, HasElements: false, Value.Length: 0 } empty) empty.Remove();
        SortMembers(metadata);
        return metadata;
    }

    /// <summary>
    /// The side on which the recycle bin was created since the last verified state, or null. Only the plain case
    /// counts: one new group at the top level, holding entries the other side also knows.
    /// </summary>
    private static KdbxDocument? RecycleBinInitialization(KdbxDocument local, KdbxDocument remote,
        DateTimeOffset now, bool localVerified, bool remoteVerified)
    {
        if (localVerified == remoteVerified) return null;
        var previous = localVerified ? local : remote;
        var changed = localVerified ? remote : local;
        if (Is(previous.Metadata.Element("RecycleBinEnabled"), "False") ||
            Is(changed.Metadata.Element("RecycleBinEnabled"), "False") ||
            previous.Metadata.Element("RecycleBinUUID") is { Value: var priorId } && priorId.Length > 0 && priorId != ZeroUuid ||
            changed.Metadata.Element("RecycleBinUUID") is not { Value: var newId } ||
            newId.Length == 0 || newId == ZeroUuid ||
            KdbxDocument.ReadTime(changed.Metadata.Element("RecycleBinChanged")) is not { } modified ||
            modified > now.AddMinutes(5) || modified < KdbxDocument.ReadTime(previous.Metadata.Element("RecycleBinChanged")))
            return null;

        var id = KdbxDocument.ParseId(newId);
        if (previous.FindGroup(id) is not null || changed.FindGroup(id) is not { } bin ||
            bin.Parent != changed.RootGroup || bin.Elements("Group").Any()) return null;
        var movedEntries = bin.Elements("Entry").ToArray();
        return movedEntries.Length > 0 && movedEntries.All(entry => previous.FindEntry(KdbxDocument.Id(entry)) is not null)
            ? changed : null;
    }

    // 1.1.6 (D-115-03, approved by Lead Engineering): the Recycle Bin on/off setting (Settings > Security) changed on one side
    // only. Exactly one input must be the previously verified state, both must name the same recycle bin group, and the
    // changed side must carry a newer, plausible RecycleBinChanged time; its setting is then adopted. Any other
    // difference keeps the existing rule (database_metadata_requires_review).
    private static KdbxDocument? RecycleBinSetting(KdbxDocument local, KdbxDocument remote,
        DateTimeOffset now, bool localVerified, bool remoteVerified)
    {
        if (localVerified == remoteVerified) return null;
        var previous = localVerified ? local : remote;
        var changed = localVerified ? remote : local;
        static bool Enabled(KdbxDocument vault) => !Is(vault.Metadata.Element("RecycleBinEnabled"), "False");
        static string Bin(KdbxDocument vault) => vault.Metadata.Element("RecycleBinUUID")?.Value is { Length: > 0 } id ? id : ZeroUuid;
        if (Enabled(previous) == Enabled(changed) || Bin(previous) != Bin(changed) ||
            KdbxDocument.ReadTime(changed.Metadata.Element("RecycleBinChanged")) is not { } modified ||
            modified > now.AddMinutes(5) ||
            KdbxDocument.ReadTime(previous.Metadata.Element("RecycleBinChanged")) is { } prior && modified <= prior)
            return null;
        return changed;
    }

    private static XElement? MergeDatabaseCustomData(XElement? left, XElement? right)
    {
        var local = CustomItems(left);
        var remote = CustomItems(right);
        var result = new XElement("CustomData");
        foreach (var key in local.Keys.Union(remote.Keys).Order(StringComparer.Ordinal))
        {
            var a = local.GetValueOrDefault(key);
            var b = remote.GetValueOrDefault(key);
            var item = XmlEqual(a, b) ? a
                : key == XcModified && (a is null || XcMarker(a).HasValue) && (b is null || XcMarker(b).HasValue)
                    ? XcMarker(b) >= XcMarker(a) || a is null ? b : a
                : key == XcSlug && (a is null || ValidXcSlug(a)) && (b is null || ValidXcSlug(b)) ? b ?? a
                : throw Review("unknown_database_custom_metadata");
            if (item is not null) result.Add(new XElement(item));
        }
        return result.HasElements ? result : null;

        static Dictionary<string, XElement> CustomItems(XElement? node) =>
            (node?.Elements("Item") ?? []).ToDictionary(item => item.Element("Key")!.Value, StringComparer.Ordinal);
    }

    private static DateTimeOffset? XcMarker(XElement? item)
    {
        if (item is not { HasAttributes: false } || item.Elements().Count() != 2 ||
            item.Element("Key")?.Value != XcModified ||
            item.Element("Value") is not { HasAttributes: false, HasElements: false } value) return null;
        return DateTimeOffset.TryParseExact(value.Value,
            ["ddd MMM d HH:mm:ss yyyy 'GMT'", "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFF'Z'"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var timestamp) ? timestamp : null;
    }

    private static bool ValidXcSlug(XElement item) =>
        !item.HasAttributes && item.Element("Value") is { HasAttributes: false, HasElements: false } value &&
        value.Value.Length is >= 2 and <= 4096 && value.Value.Length % 2 == 0 && value.Value.All(char.IsAsciiHexDigit);
}
