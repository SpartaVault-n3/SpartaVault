using System.Globalization;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>The entry templates offered by the editor.</summary>
public enum EntryTemplate { Login, SecureNote, CreditCard, Identity, SoftwareLicense, ServerCredentials }
/// <summary>An attachment's name, size and kind, without its contents.</summary>
public sealed record AttachmentInfo(string Name, long Bytes, string Type)
{
    public string Detail => $"{Type} • {Bytes:N0} bytes";
}
/// <summary>One revision of an entry in its history.</summary>
public sealed record EntryRevision(int Index, DateTimeOffset? Time, IReadOnlyList<string> ChangedFields);
/// <summary>One field value within an entry revision.</summary>
public sealed record RevisionValue(string Name, string? Previous, string? Current, bool PreviousProtected, bool CurrentProtected);

// Vault, part: entry, group, attachment, history, icon and metadata edits on the model.
internal sealed partial class Vault
{
    private XElement RequireGroup(Guid id) =>
        document.FindGroup(id) ?? throw new PilotFailure("group_missing", "The selected group no longer exists.");

    private XElement? ConfiguredGroup(string field)
    {
        var id = (string?)document.Metadata.Element(field);
        return id is null ? null : document.FindGroup(KdbxDocument.ParseId(id));
    }

    private XElement? RecycleBin => ConfiguredGroup("RecycleBinUUID");
    private bool Recycles => !string.Equals((string?)document.Metadata.Element("RecycleBinEnabled"), "False", StringComparison.OrdinalIgnoreCase);

    internal bool InRecycleBin(XElement node) =>
        RecycleBin is { } bin && node.Ancestors().Contains(bin);

    internal HashSet<Guid> RecycledGroupIds() => RecycleBin?.DescendantsAndSelf("Group")
        .Select(KdbxDocument.Id).ToHashSet() ?? [];

    // KDBX has no archive flag. The 1Password import (ImportMapping) puts archived items in a group named "Archive",
    // and users can do the same, so an archived entry is one inside such a group (at any depth, outside the recycle
    // bin). Only presentation depends on this: nothing stored is changed.
    internal const string ArchiveGroupName = "Archive";

    internal static bool IsArchiveGroup(XElement group) =>
        string.Equals(group.Element("Name")?.Value.Trim(), ArchiveGroupName, StringComparison.OrdinalIgnoreCase);

    internal HashSet<Guid> ArchivedGroupIds()
    {
        var recycled = RecycledGroupIds();
        return document.RootGroup.Descendants("Group").Where(group => IsArchiveGroup(group) && !recycled.Contains(KdbxDocument.Id(group)))
            .SelectMany(group => group.DescendantsAndSelf("Group")).Select(KdbxDocument.Id).ToHashSet();
    }

    private XElement GetOrCreateBin()
    {
        if (RecycleBin is { } existing)
            return existing;
        var id = AddGroup(document.Identity, "Recycle Bin");
        document.Metadata.SetElementValue("RecycleBinUUID", KdbxDocument.Pack(id));
        document.Metadata.SetElementValue("RecycleBinEnabled", "True");
        document.Metadata.SetElementValue("RecycleBinChanged", KdbxDocument.Time(DateTimeOffset.UtcNow));
        return RequireGroup(id);
    }

    public void RenameGroup(Guid id, string name)
    {
        document.RequireWritable();
        var group = EditableGroup(id);
        group.SetElementValue("Name", GroupName(name));
        EnsureTimes(group).SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
        dirty = true;
    }

    public void MoveGroup(Guid id, Guid parent)
    {
        document.RequireWritable();
        var item = EditableGroup(id);
        var target = RequireGroup(parent);
        if (target == RecycleBin || InRecycleBin(target))
            throw new PilotFailure("invalid_group_target", "Use the recycle action to move a group into the bin.");
        MoveObject(item, target);
    }

    public void DeleteGroup(Guid id, bool allowPermanent)
    {
        document.RequireWritable();
        var group = EditableGroup(id);
        if (Recycles && !InRecycleBin(group))
        {
            MoveObject(group, GetOrCreateBin());
            return;
        }
        if (!allowPermanent)
            throw new PilotFailure("confirmation_required", "Confirm permanent deletion first.");
        if (group.Elements().Any(e => e.Name.LocalName is "Group" or "Entry"))
            throw new PilotFailure("group_not_empty", "Move or remove the group's contents before permanently removing it.");
        MarkDeleted(group);
    }

    public void RestoreFromRecycle(Guid id, bool group)
    {
        document.RequireWritable();
        var selected = group ? EditableGroup(id) : document.FindEntry(id) ??
            throw new PilotFailure("entry_missing", "The selected entry no longer exists.");
        if (!InRecycleBin(selected))
            throw new PilotFailure("not_in_recycle", "Select a group or entry from the recycle bin.");
        var previous = (string?)selected.Element("PreviousParentGroup");
        var target = previous is null ? null : document.FindGroup(KdbxDocument.ParseId(previous));
        if (target is null || target == RecycleBin || InRecycleBin(target) || target.AncestorsAndSelf().Contains(selected))
            target = document.RootGroup;
        MoveObject(selected, target);
    }

    private XElement EditableGroup(Guid id)
    {
        var group = RequireGroup(id);
        var templates = ConfiguredGroup("EntryTemplatesGroup");
        var bin = RecycleBin;
        if (group == document.RootGroup || group.DescendantsAndSelf("Group").Any(node => node == bin || node == templates))
            throw new PilotFailure("special_group", "The root, recycle bin and template groups must stay in their configured locations.");
        return group;
    }

    private void MoveObject(XElement item, XElement target)
    {
        if (target.AncestorsAndSelf().Contains(item))
            throw new PilotFailure("group_cycle", "A group cannot be moved inside itself or a descendant.");
        if (target == item.Parent)
            return;
        if (target.Ancestors().Count() + item.DescendantsAndSelf().Select(node => node.Ancestors().Count() - item.Ancestors().Count()).Max()
            >= KdbxLimits.MaxDepth - 2)
            throw new PilotFailure("group_depth", "This move exceeds the supported hierarchy depth.");
        item.SetElementValue("PreviousParentGroup", KdbxDocument.Pack(KdbxDocument.Id(item.Parent!)));
        EnsureTimes(item).SetElementValue("LocationChanged", KdbxDocument.Time(DateTimeOffset.UtcNow));
        item.Remove();
        target.Add(item);
        dirty = true;
    }

    private void MarkDeleted(XElement item)
    {
        var id = KdbxDocument.Id(item);
        var now = DateTimeOffset.UtcNow;
        if (KdbxDocument.ReadTime(item.Element("Times")?.Element("LastModificationTime")) is { } last && now < last)
            throw new PilotFailure("clock_review", "Check the system clock before permanently deleting this item.");
        var deleted = document.DatabaseRoot.Element("DeletedObjects");
        if (deleted is null)
        {
            deleted = new XElement("DeletedObjects");
            document.DatabaseRoot.Add(deleted);
        }
        deleted.Elements("DeletedObject").Where(record => KdbxDocument.Id(record) == id).Remove();
        deleted.Add(new XElement("DeletedObject", new XElement("UUID", KdbxDocument.Pack(id)),
            new XElement("DeletionTime", KdbxDocument.Time(now))));
        item.Remove();
        dirty = true;
    }

    private static XElement EnsureTimes(XElement node)
    {
        var times = node.Element("Times");
        if (times is not null) return times;
        times = KdbxDocument.Times(DateTimeOffset.UtcNow);
        node.AddFirst(times);
        return times;
    }

    private static string GroupName(string name) => string.IsNullOrWhiteSpace(name) || name.Length > 150
        ? throw new PilotFailure("invalid_group_name", "Enter a group name of up to 150 characters.") : name.Trim();

    internal IReadOnlyList<AttachmentInfo> Attachments(Guid id) => AttachmentFields(id)
        .Select(field => new AttachmentInfo((string)field.Element("Key")!, AttachmentBytes(field).Length - 1,
            AttachmentType((string)field.Element("Key")!))).ToArray();

    internal byte[] PreviewAttachment(Guid id, string name)
    {
        var data = AttachmentBytes(FindAttachment(id, name));
        if (AttachmentType(name) == "File" || data.Length > 4 * 1024 * 1024 + 1)
            throw new PilotFailure("preview_unavailable", "This attachment type or size has no in-app preview. You can export a decrypted copy.");
        return data.AsSpan(1).ToArray();
    }

    internal void RenameAttachment(Guid id, string name, string next)
    {
        ValidateAttachmentName(next);
        var selected = FindAttachment(id, name);
        if (name == next) return;
        if (AttachmentFields(id).Any(field => field != selected && string.Equals((string?)field.Element("Key"), next, StringComparison.OrdinalIgnoreCase)))
            throw new PilotFailure("attachment_exists", "An attachment already uses that name.");
        BeginEdit(id);
        selected.SetElementValue("Key", next);
    }

    internal void RemoveAttachment(Guid id, string name)
    {
        var selected = FindAttachment(id, name);
        BeginEdit(id);
        selected.Remove();
    }

    private static void ValidateAttachmentName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 180 || name.IndexOfAny(System.IO.Path.GetInvalidFileNameChars()) >= 0 ||
            name.EndsWith('.') || name.EndsWith(' '))
            throw new PilotFailure("invalid_attachment_name", "Choose a valid filename without a folder path.");
    }

    private IEnumerable<XElement> AttachmentFields(Guid id) =>
        document.FindEntry(id)?.Elements("Binary") ?? throw new PilotFailure("entry_missing", "The entry no longer exists.");

    private XElement FindAttachment(Guid id, string name) =>
        AttachmentFields(id).FirstOrDefault(item => (string?)item.Element("Key") == name) ??
            throw new PilotFailure("attachment_missing", "The attachment no longer exists.");

    private byte[] AttachmentBytes(XElement item)
    {
        if (!int.TryParse((string?)item.Element("Value")?.Attribute("Ref"), NumberStyles.None, CultureInfo.InvariantCulture, out var index) ||
            index >= document.Binaries.Count)
            throw new InvalidDataException("The attachment reference is invalid.");
        return document.Binaries[index];
    }

    private static string AttachmentType(string name) => System.IO.Path.GetExtension(name).ToLowerInvariant() switch
    {
        ".txt" or ".log" or ".csv" or ".md" or ".json" => "Plain text",
        ".png" or ".jpg" or ".jpeg" => "Image",
        _ => "File"
    };

    internal const int MaxWebsiteIconBytes = 64 * 1024;

    // D-095-04: a fetched website icon is stored as the entry's KDBX custom icon through the ordinary edit path
    // (history revision, modification time), so it syncs and other KeePass apps show it. Identical images share
    // one CustomIcons record. An entry that already has a custom icon, or is archived or in the recycle bin, is left alone.
    // With replace (the user asked for this entry's icon), an existing custom icon is replaced too.
    // 1.1.3 (Product Owner request): with a host, the icon's source website is recorded with the entry (see WebsiteIconKey).
    internal bool SetWebsiteIcon(Guid id, byte[] png, bool replace = false, string? host = null)
    {
        if (png.Length is < 33 or > MaxWebsiteIconBytes || !png.AsSpan(0, 8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }))
            throw new PilotFailure("invalid_icon", "The website icon is not a supported image.");
        var entry = document.FindEntry(id);
        if (entry is null || InRecycleBin(entry) || IsArchived(entry) || HasCustomIcon(entry) && !replace) return false;
        var data = Convert.ToBase64String(png);
        var icons = document.Metadata.Element("CustomIcons");
        if (icons is null)
        {
            icons = new XElement("CustomIcons");
            document.Metadata.Add(icons);
        }
        var uuid = (string?)icons.Elements("Icon").FirstOrDefault(icon => (string?)icon.Element("Data") == data)?.Element("UUID");
        // 1.1 A3: an entry that already shows this exact image is not edited again (no history revision, no sync).
        if (uuid is not null && (string?)entry.Element("CustomIconUUID") is { } current &&
            (current == uuid || (string?)icons.Elements("Icon").FirstOrDefault(icon => (string?)icon.Element("UUID") == current)?.Element("Data") == data))
            return false;
        if (uuid is null)
        {
            uuid = KdbxDocument.Pack(Guid.NewGuid());
            icons.Add(new XElement("Icon", new XElement("UUID", uuid), new XElement("Data", data)));
        }
        var edited = BeginEdit(id);
        if (edited.Element("CustomIconUUID") is { } existing) existing.Value = uuid;
        else if (edited.Element("IconID") is { } standard) standard.AddAfterSelf(new XElement("CustomIconUUID", uuid));
        else edited.Element("UUID")!.AddAfterSelf(new XElement("CustomIconUUID", uuid));
        WriteIconSource(edited, host is null ? null : host.ToLowerInvariant() + " " + uuid);
        return true;
    }

    private static bool HasCustomIcon(XElement entry) =>
        (string?)entry.Element("CustomIconUUID") is { Length: > 0 } value && value != "AAAAAAAAAAAAAAAAAAAAAA==";

    /// <summary>
    /// 1.1.3 (Product Owner request): the website an entry's icon came from, kept in the entry's custom data (valid in
    /// KDBX 4.0 and 4.1; other KeePass apps keep it and do not show it) as "host iconUUID". It counts only while the entry
    /// still shows that icon, so an icon changed by another app is never attributed to a website.
    /// </summary>
    internal const string WebsiteIconKey = "SpartaVault.WebsiteIcon";

    internal static string? IconSourceValue(XElement entry) => (string?)entry.Element("CustomData")?.Elements("Item")
        .FirstOrDefault(item => (string?)item.Element("Key") == WebsiteIconKey)?.Element("Value");

    internal static string? IconSource(XElement entry)
    {
        var value = IconSourceValue(entry);
        return value?.Split(' ') is [{ Length: > 0 } host, { } uuid] && HasCustomIcon(entry) && (string?)entry.Element("CustomIconUUID") == uuid
            ? host : null;
    }

    private static void WriteIconSource(XElement entry, string? value)
    {
        var data = entry.Element("CustomData");
        data?.Elements("Item").Where(item => (string?)item.Element("Key") == WebsiteIconKey).Remove();
        if (value is not null)
        {
            if (data is null) entry.Add(data = new XElement("CustomData"));
            data.Add(new XElement("Item", new XElement("Key", WebsiteIconKey), new XElement("Value", value)));
        }
        else if (data is { HasElements: false }) data.Remove();
    }

    /// <summary>
    /// 1.1.3: records that the icon an entry shows is its website's, as an ordinary edit, only while the image the entry
    /// shows now is exactly <paramref name="png"/> (the image just downloaded for the website): a delayed download never
    /// certifies an icon that has changed since. False when nothing changes (no custom icon, another image, recycle bin, or
    /// already recorded).
    /// </summary>
    internal bool RecordWebsiteIconSource(Guid id, string host, byte[] png)
    {
        var entry = document.FindEntry(id);
        if (entry is null || InRecycleBin(entry) || IsArchived(entry) || !HasCustomIcon(entry) ||
            string.Equals(IconSource(entry), host, StringComparison.OrdinalIgnoreCase)) return false;
        var current = (string?)entry.Element("CustomIconUUID");
        var shown = (string?)document.Metadata.Element("CustomIcons")?.Elements("Icon")
            .FirstOrDefault(icon => (string?)icon.Element("UUID") == current)?.Element("Data");
        if (shown is null || shown != Convert.ToBase64String(png)) return false;
        var edited = BeginEdit(id);
        WriteIconSource(edited, host.ToLowerInvariant() + " " + (string?)edited.Element("CustomIconUUID"));
        return true;
    }

    /// <summary>
    /// 1.1.3: removes an entry's custom icon (the entry shows its initials again), as an ordinary edit with a history revision.
    /// The icon record stays in the vault (other entries and history may use it). False when the entry has no custom icon or
    /// is in the recycle bin, or when it no longer shows <paramref name="icon"/>, the icon the caller saw (a delayed result
    /// never removes a newer icon).
    /// </summary>
    internal bool RemoveWebsiteIcon(Guid id, string icon)
    {
        var entry = document.FindEntry(id);
        if (entry is null || InRecycleBin(entry) || IsArchived(entry) ||
            (string?)entry.Element("CustomIconUUID") is not { Length: > 0 } value || value == "AAAAAAAAAAAAAAAAAAAAAA==" || value != icon)
            return false;
        var edited = BeginEdit(id);
        edited.Element("CustomIconUUID")?.Remove();
        WriteIconSource(edited, null);
        return true;
    }

    /// <summary>
    /// 1.1 A2: turns on KDBX protection for the secret of one of an entry's one-time passwords (entries imported by 1.0
    /// kept additional 1Password one-time passwords unprotected). One entry, on the user's request, with a history
    /// revision; the value and every other field stay as they are. False when already protected.
    /// </summary>
    internal bool ProtectOneTimePassword(Guid id, string field)
    {
        var entry = document.FindEntry(id) ?? throw new PilotFailure("entry_missing", "The entry no longer exists.");
        if (InRecycleBin(entry)) return false;
        if (field is "Password" or "Notes" || !OneTimePasswords.Find(entry, DateTimeOffset.UtcNow).Any(source => source.Field == field))
            throw new PilotFailure("invalid_totp", "This entry has no one-time password in that field.");
        var names = OneTimePasswords.SecretFields(entry, field)
            .Where(name => EntryTemplates.ValueElement(entry, name) is { } value && !KdbxDocument.IsProtected(value)).ToArray();
        if (names.Length == 0) return false;
        var edited = BeginEdit(id);
        foreach (var name in names)
            KdbxDocument.SetField(edited, name, KdbxDocument.Field(edited, name), protect: true);
        return true;
    }

    internal IReadOnlyList<EntryRevision> RevisionDetails(Guid id)
    {
        var entry = document.FindEntry(id) ?? throw new PilotFailure("entry_missing", "The entry no longer exists.");
        return entry.Element("History")?.Elements("Entry").Select((revision, index) =>
        {
            var before = Fields(revision);
            var after = Fields(entry);
            // An absent field equals an empty one, so a field that a later edit wrote out empty is not reported as changed.
            var changed = before.Keys.Union(after.Keys)
                .Where(field => before.GetValueOrDefault(field, "") != after.GetValueOrDefault(field, "")).ToList();
            if (!XNode.DeepEquals(new XElement("Attachments", revision.Elements("Binary")), new XElement("Attachments", entry.Elements("Binary"))))
                changed.Add("Attachments");
            if (!ComparableTags(revision).SequenceEqual(ComparableTags(entry), StringComparer.Ordinal))
                changed.Add("Tags");
            return new EntryRevision(index, KdbxDocument.ReadTime(revision.Element("Times")?.Element("LastModificationTime")), changed);
        }).ToArray() ?? [];

        static Dictionary<string, string> Fields(XElement source) => source.Elements("String").ToDictionary(
            field => field.Element("Key")!.Value, field => ComparableValue(field.Element("Key")!.Value, field.Element("Value")!),
            StringComparer.Ordinal);
    }

    /// <summary>
    /// How Entry History decides that a field changed: line endings are unified, ordinary text ignores leading and
    /// trailing spaces and blank lines (which the comparison cannot show), and empty compares equal to absent. Secrets
    /// (the password and protected fields) compare exactly, and only as equality tokens; turning protection on or off
    /// for the same value is not a change of value.
    /// </summary>
    internal static string ComparableValue(string name, XElement value)
    {
        // A protected value stays sealed: its keyed token is compared, and an empty envelope counts as empty.
        if (KdbxDocument.IsProtected(value))
            return MemorySecret.IsEmpty(value.Value) ? "" : MemorySecret.EqualityToken(value.Value);
        var text = value.Value;
        if (name != "Password") text = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Trim();
        return text.Length == 0 ? "" : MemorySecret.PlainEqualityToken(text);
    }

    /// <summary>Tags as a set: separators, spacing, order and duplicates do not count as changes.</summary>
    internal static string[] ComparableTags(XElement entry) =>
        VaultTags.Comparable((string?)entry.Element("Tags"));

    internal IReadOnlyList<RevisionValue> CompareRevision(Guid id, int index)
    {
        var (previous, current) = RevisionPair(id, index);
        var names = previous.Elements("String").Concat(current.Elements("String"))
            .Select(field => field.Element("Key")!.Value).Distinct(StringComparer.Ordinal);
        var values = names.Select(name =>
        {
            var before = EntryTemplates.ValueElement(previous, name);
            var after = EntryTemplates.ValueElement(current, name);
            var hiddenBefore = before is not null && (name == "Password" || KdbxDocument.IsProtected(before));
            var hiddenAfter = after is not null && (name == "Password" || KdbxDocument.IsProtected(after));
            return new RevisionValue(name, hiddenBefore ? null : before?.Value,
                hiddenAfter ? null : after?.Value, hiddenBefore, hiddenAfter);
        }).ToList();
        values.Add(new("Tags", (string?)previous.Element("Tags"), (string?)current.Element("Tags"), false, false));
        values.Add(new("Attachments", AttachmentNames(previous), AttachmentNames(current), false, false));
        return values;

        static string AttachmentNames(XElement entry) => string.Join(Environment.NewLine,
            entry.Elements("Binary").Select(binary => (string?)binary.Element("Key")));
    }

    internal string RevealRevisionValue(Guid id, int index, string name, bool historical)
    {
        var (previous, current) = RevisionPair(id, index);
        return KdbxDocument.Field(historical ? previous : current, name);
    }

    private (XElement Previous, XElement Current) RevisionPair(Guid id, int index)
    {
        var entry = document.FindEntry(id) ?? throw new PilotFailure("entry_missing", "The entry no longer exists.");
        var revision = entry.Element("History")?.Elements("Entry").ElementAtOrDefault(index) ??
            throw new PilotFailure("revision_missing", "This revision is no longer available.");
        return (revision, entry);
    }

    internal bool WillRecycle(XElement entry) => Recycles && !InRecycleBin(entry);

    internal void MoveEntry(Guid id, Guid group)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        var target = document.FindGroup(group) ?? throw new ArgumentException("Unknown destination group.");
        if (InRecycleBin(entry) || target == RecycleBin || InRecycleBin(target))
            throw new PilotFailure("invalid_entry_move", "Choose an entry and destination outside the recycle bin.");
        RequireNotArchived(entry);
        MoveObject(entry, target);
    }
}
