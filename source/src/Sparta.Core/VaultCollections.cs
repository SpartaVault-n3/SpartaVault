using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>1.1.6: what the Recycle Bin view lists: the items directly in the vault's recycle bin group (a recycled group
/// is listed once, with its contents). No secrets.</summary>
public sealed record RecycledItem(Guid Id, bool IsGroup, string Title, string Detail, DateTimeOffset? Deleted,
    VaultEntry? Entry = null);

// Vault, part (1.1.6): Archive and Recycle Bin, with only standard KDBX structures. An archived entry is an entry inside
// a group named "Archive" (the existing convention, see VaultManagement); archiving moves it there and records its former
// group in the standard PreviousParentGroup field, so Unarchive (and other KDBX 4.1 clients) can move it back. The recycle
// bin is the KDBX recycle bin group; deleting from it writes the standard DeletedObjects tombstones.
internal sealed partial class Vault
{
    internal bool RecycleBinEnabled => Recycles;

    /// <summary>The standard KDBX setting: off, Delete removes items permanently (after the caller's confirmation).</summary>
    internal void SetRecycleBinEnabled(bool enabled)
    {
        document.RequireWritable();
        if (Recycles == enabled) return;
        document.Metadata.SetElementValue("RecycleBinEnabled", enabled ? "True" : "False");
        // R3 adopts the changed side of this setting only with this evidence (Reconciler.RecycleBinSetting).
        document.Metadata.SetElementValue("RecycleBinChanged", KdbxDocument.Time(DateTimeOffset.UtcNow));
        dirty = true;
    }

    private XElement ArchiveGroup()
    {
        var recycled = RecycledGroupIds();
        var candidates = document.RootGroup.Descendants("Group")
            .Where(group => IsArchiveGroup(group) && !recycled.Contains(KdbxDocument.Id(group))).ToArray();
        // The top-level Archive group (the one the 1Password import creates) is preferred over a nested one.
        if ((candidates.FirstOrDefault(group => group.Parent == document.RootGroup) ?? candidates.FirstOrDefault()) is { } existing)
            return existing;
        return RequireGroup(AddGroup(document.Identity, ArchiveGroupName));
    }

    internal const string ArchivedEntryMessage = "This entry is archived, so it is read-only. Unarchive it first, then make the change.";

    /// <summary>1.1.8: an archived entry is read-only in Sparta: every ordinary change needs Unarchive first. Checked by the
    /// user's edit operations only; archiving, unarchiving, deleting and reconciliation never pass through here, so changes
    /// other KDBX apps made to archived entries synchronize as before. Nothing is recorded in the vault.</summary>
    private void RequireNotArchived(XElement entry)
    {
        if (IsArchived(entry)) throw new PilotFailure("entry_archived_read_only", ArchivedEntryMessage);
    }

    private bool IsArchived(XElement entry) => entry.Parent is { } group && InArchiveHierarchy(group);

    internal void ArchiveEntry(Guid id)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new PilotFailure("entry_missing", "The selected entry no longer exists.");
        if (InRecycleBin(entry))
            throw new PilotFailure("entry_recycled", "Restore the entry from the recycle bin before archiving it.");
        if (ArchivedGroupIds().Contains(KdbxDocument.Id(entry.Parent!)))
            throw new PilotFailure("entry_archived", "This entry is already archived.");
        MoveObject(entry, ArchiveGroup());
    }

    /// <summary>Moves an archived entry back to the group recorded in PreviousParentGroup when that group is still a valid
    /// destination; otherwise to <paramref name="destination"/>, an active group the user chose. Without either it refuses
    /// with <c>unarchive_destination_required</c> so the user can choose.</summary>
    internal void UnarchiveEntry(Guid id, Guid? destination = null)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new PilotFailure("entry_missing", "The selected entry no longer exists.");
        var archived = ArchivedGroupIds();
        if (InRecycleBin(entry) || !archived.Contains(KdbxDocument.Id(entry.Parent!)))
            throw new PilotFailure("entry_not_archived", "Select an archived entry.");
        bool Valid(XElement? group) => group is not null && group != RecycleBin && !InRecycleBin(group) &&
            !archived.Contains(KdbxDocument.Id(group)) && group != ConfiguredGroup("EntryTemplatesGroup");
        var previous = (string?)entry.Element("PreviousParentGroup");
        var target = previous is null ? null : document.FindGroup(KdbxDocument.ParseId(previous));
        if (!Valid(target))
        {
            target = destination is Guid chosen ? document.FindGroup(chosen) : null;
            if (destination is null)
                throw new PilotFailure("unarchive_destination_required", "The entry's former group no longer exists. Choose a group.");
            if (!Valid(target))
                throw new PilotFailure("invalid_unarchive_target", "Choose an active group outside the archive and the recycle bin.");
        }
        MoveObject(entry, target!);
    }

    /// <summary>1.1.6: the encrypted active file as saved; refuses when the vault has unsaved changes or the file changed.</summary>
    internal Snapshot SavedSnapshot()
    {
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes first.");
        var current = ReadActive();
        if (current.Hash != savedHash) throw new PilotFailure("local_changed", "The vault file changed since it was opened. Lock and unlock it, then try again.");
        return current;
    }

    /// <summary>1.1.6: 1Password content added to this vault as new entries (ImportMapping.AddToExisting).</summary>
    internal IReadOnlyList<ImportMapping.Placed> ImportInto(IReadOnlyList<Sparta.Import.ImportedVault> content, bool groupPerVault,
        Action<int>? afterEntry = null, Guid? destination = null)
    {
        document.RequireWritable();
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes first.");
        // 1.1.8: a destination group the user selected: outside the recycle bin and the templates group.
        XElement? into = null;
        if (destination is Guid chosen && chosen != document.Identity)
        {
            into = RequireGroup(chosen);
            if (into == RecycleBin || InRecycleBin(into) || into == ConfiguredGroup("EntryTemplatesGroup"))
                throw new PilotFailure("invalid_group_target", "Choose a destination group outside the recycle bin and the templates group.");
        }
        var recycled = RecycledGroupIds();
        var live = document.Entries().Where(item => !recycled.Contains(item.GroupId)).ToArray();
        var existing = new Dictionary<string, Guid>();
        foreach (var item in live) existing.TryAdd(ImportMapping.DuplicateKey(item.Title, item.UserName, item.Website), item.Id);
        var titles = new HashSet<string>(document.Entries().Select(item => item.Title), StringComparer.OrdinalIgnoreCase);
        // Marked before the first change, so every path that discards changes knows the model was touched.
        dirty = true;
        return ImportMapping.AddToExisting(document, content, groupPerVault, ArchiveGroup, existing, titles, afterEntry, into, RecycleBin);
    }

    /// <summary>1.1.6: a complete in-memory copy of the saved model (entries, groups, metadata, attachments).</summary>
    internal KdbxDocument Checkpoint()
    {
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes first.");
        return document.Clone();
    }

    /// <summary>Puts back a <see cref="Checkpoint"/> taken while the model matched the saved file, whatever was changed
    /// since (including a partial import). Only while the saved file is still the one the checkpoint matches.</summary>
    internal void RollBack(KdbxDocument checkpoint, string savedAtCheckpoint)
    {
        if (savedHash != savedAtCheckpoint) throw new InvalidOperationException("The vault was saved after the checkpoint.");
        document.Dispose();
        document = checkpoint;
        dirty = false;
    }

    internal IReadOnlyList<RecycledItem> RecycledItems(Func<Guid, VaultEntry> summary)
    {
        if (RecycleBin is not { } bin) return [];
        static DateTimeOffset? Moved(XElement item) => KdbxDocument.ReadTime(item.Element("Times")?.Element("LocationChanged"));
        return bin.Elements().Where(item => item.Name.LocalName is "Entry" or "Group").Select(item =>
        {
            if (item.Name.LocalName == "Entry")
            {
                var entry = summary(KdbxDocument.Id(item));
                return new RecycledItem(entry.Id, false, entry.Title, entry.Secondary, Moved(item), entry);
            }
            var entries = item.Descendants("Entry").Count(node => node.Parent?.Name == "Group");
            return new RecycledItem(KdbxDocument.Id(item), true, item.Element("Name")?.Value ?? "",
                entries == 1 ? "Group · 1 entry" : $"Group · {entries:N0} entries", Moved(item));
        }).OrderByDescending(item => item.Deleted).ToArray();
    }

    /// <summary>Permanently deletes an item in the recycle bin with everything it contains (one tombstone per entry and
    /// group). <paramref name="id"/> null empties the bin; the bin group itself stays.</summary>
    internal int PurgeRecycled(Guid? id, bool isGroup)
    {
        document.RequireWritable();
        if (RecycleBin is not { } bin)
            return id is null ? 0 : throw new PilotFailure("not_in_recycle", "Select a group or entry from the recycle bin.");
        XElement[] roots;
        if (id is Guid selected)
        {
            var item = isGroup ? document.FindGroup(selected) : document.FindEntry(selected);
            if (item is null || !InRecycleBin(item))
                throw new PilotFailure("not_in_recycle", "Select a group or entry from the recycle bin.");
            roots = [item];
        }
        else roots = bin.Elements().Where(item => item.Name.LocalName is "Entry" or "Group").ToArray();
        // Live entries and groups only: revisions under History are entries too, but are not objects of their own.
        var removed = roots.SelectMany(root => root.DescendantsAndSelf())
            .Where(node => node.Name.LocalName is "Entry" or "Group" && node.Parent?.Name == "Group").ToArray();
        var now = DateTimeOffset.UtcNow;
        // Checked for every item before anything changes, so a refusal leaves the bin as it was.
        if (removed.Any(node => KdbxDocument.ReadTime(node.Element("Times")?.Element("LastModificationTime")) is { } last && now < last))
            throw new PilotFailure("clock_review", "Check the system clock before permanently deleting these items.");
        if (removed.Length == 0) return 0;
        var deleted = document.DatabaseRoot.Element("DeletedObjects");
        if (deleted is null) document.DatabaseRoot.Add(deleted = new XElement("DeletedObjects"));
        var ids = removed.Select(KdbxDocument.Id).ToHashSet();
        deleted.Elements("DeletedObject").Where(record => ids.Contains(KdbxDocument.Id(record))).Remove();
        foreach (var node in removed)
            deleted.Add(new XElement("DeletedObject", new XElement("UUID", KdbxDocument.Pack(KdbxDocument.Id(node))),
                new XElement("DeletionTime", KdbxDocument.Time(now))));
        foreach (var root in roots) root.Remove();
        dirty = true;
        return removed.Count(node => node.Name.LocalName == "Entry");
    }
}
