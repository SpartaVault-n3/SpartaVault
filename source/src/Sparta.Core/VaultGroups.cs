using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// 1.1.8: a group's standard KDBX properties and what may be done with it. Counts include the whole hierarchy below the
/// group. The <c>Can…</c> flags and <see cref="Restriction"/> come from the same rules Core enforces, so the context menu
/// offers exactly the operations that would be accepted.
/// </summary>
public sealed record GroupDetails(Guid Id, string Name, string Notes, string Path, int Entries, int Subgroups,
    DateTimeOffset? Created, DateTimeOffset? Modified, bool IsRoot, bool IsRecycleBin, bool IsTemplates, bool IsArchive,
    bool InArchive, bool InRecycleBin, bool RecycleBinEnabled)
{
    public bool CanAddSubgroup { get; init; }
    public bool CanRename { get; init; }
    public bool CanMove { get; init; }
    public bool CanMoveContents { get; init; }
    public bool CanDelete { get; init; }
    /// <summary>1.1.9: a copy can be written as a new vault (also in a read-only session), or a vault copied into this group.</summary>
    public bool CanExport { get; init; }
    public bool CanImportVault { get; init; }
    /// <summary>Why structural actions are unavailable (special or archive group), or empty.</summary>
    public string Restriction { get; init; } = "";
    public bool Empty => Entries == 0 && Subgroups == 0;
}

// Vault, part (1.1.8): group management rules. KDBX has no archive flag (see VaultManagement): an entry is archived when
// it is inside a group named "Archive". Product Owner and Lead-DEV decision, December 21, 2026: the archive hierarchy is
// locked for group operations, so no rename or move can silently archive or unarchive entries. Entries are archived and
// unarchived one by one with Archive and Unarchive. The root, recycle bin and template groups stay where they are configured.
internal sealed partial class Vault
{
    internal const int MaxGroupNotes = 100_000;

    /// <summary>A copy of the model as it is now (saved or not), for <see cref="RestoreModel"/> after a failed change.</summary>
    internal (KdbxDocument Model, bool Dirty) ModelCheckpoint() => (document.Clone(), dirty);

    internal void RestoreModel((KdbxDocument Model, bool Dirty) checkpoint)
    {
        document.Dispose();
        document = checkpoint.Model;
        dirty = checkpoint.Dirty;
    }

    internal const string ArchiveLockedMessage =
        "Archive groups are managed by Archive and Unarchive. Groups cannot be created, renamed, moved or deleted inside an archive, " +
        "and groups cannot be moved into or out of one, so entries never become archived or unarchived by accident.";

    internal const string RecycleBinOffMessage =
        "The Recycle Bin is turned off for this vault, so a group can be deleted only when it is empty. Move or delete its entries " +
        "and subgroups first, or turn the Recycle Bin on in Settings > Security > Current vault, then delete the group.";

    /// <summary>True for a group named Archive (not the root) and every group inside one, outside the recycle bin.</summary>
    internal bool InArchiveHierarchy(XElement group) =>
        !InRecycleBin(group) && group.AncestorsAndSelf("Group").Any(node => node != document.RootGroup && IsArchiveGroup(node));

    private static bool ArchiveName(string name) =>
        string.Equals(name.Trim(), ArchiveGroupName, StringComparison.OrdinalIgnoreCase);

    private void RequireOutsideArchive(XElement group)
    {
        if (InArchiveHierarchy(group)) throw new PilotFailure("archive_group_locked", ArchiveLockedMessage);
    }

    /// <summary>A new subgroup the user asked for (Archive itself is created only by Archive).</summary>
    internal Guid AddUserGroup(Guid parent, string name)
    {
        document.RequireWritable();
        var target = RequireGroup(parent);
        if (target == ConfiguredGroup("EntryTemplatesGroup"))
            throw new PilotFailure("special_group", "The entry templates group holds templates only.");
        RequireOutsideArchive(target);
        if (ArchiveName(name)) throw new PilotFailure("archive_group_locked", ArchiveLockedMessage);
        return AddGroup(parent, name);
    }

    internal void RenameUserGroup(Guid id, string name)
    {
        var group = EditableGroup(id);
        if (IsArchiveGroup(group) || ArchiveName(name)) throw new PilotFailure("archive_group_locked", ArchiveLockedMessage);
        RenameGroup(id, name);
    }

    /// <summary>Name and notes, the standard group properties Sparta edits. Other properties are kept as they are.</summary>
    internal void SetGroupProperties(Guid id, string name, string notes)
    {
        document.RequireWritable();
        var group = EditableGroup(id);
        if (notes.Length > MaxGroupNotes)
            throw new PilotFailure("invalid_group_notes", "The group notes are too long.");
        var renamed = !string.Equals(group.Element("Name")?.Value, GroupName(name), StringComparison.Ordinal);
        if (renamed && (IsArchiveGroup(group) || ArchiveName(name))) throw new PilotFailure("archive_group_locked", ArchiveLockedMessage);
        if (!renamed && (string?)group.Element("Notes") == notes) return;
        group.SetElementValue("Name", GroupName(name));
        if (notes.Length == 0) group.Element("Notes")?.Remove();
        else if (group.Element("Notes") is { } existing) existing.Value = notes;
        else group.Element("Name")!.AddAfterSelf(new XElement("Notes", notes));
        EnsureTimes(group).SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
        dirty = true;
    }

    internal void MoveUserGroup(Guid id, Guid target)
    {
        document.RequireWritable();
        var group = EditableGroup(id);
        var destination = RequireGroup(target);
        RequireOutsideArchive(group);
        RequireOutsideArchive(destination);
        if (destination == ConfiguredGroup("EntryTemplatesGroup"))
            throw new PilotFailure("special_group", "The entry templates group holds templates only.");
        MoveGroup(id, target);
    }

    /// <summary>
    /// Moves every entry and subgroup directly inside <paramref name="source"/> into <paramref name="target"/>, keeping
    /// the source group (now empty). All-or-nothing in memory: the caller holds a checkpoint and commits the result.
    /// </summary>
    internal int MoveGroupContents(Guid source, Guid target, Action<int>? afterItem = null)
    {
        document.RequireWritable();
        var from = RequireGroup(source);
        var to = RequireGroup(target);
        if (from == to) throw new PilotFailure("invalid_group_target", "Choose a different destination group.");
        if (to.AncestorsAndSelf().Contains(from))
            throw new PilotFailure("group_cycle", "Contents cannot be moved into a group inside the same group.");
        if (from == RecycleBin || InRecycleBin(from))
            throw new PilotFailure("special_group", "Use Restore in the Recycle Bin to move recycled items.");
        if (to == RecycleBin || InRecycleBin(to))
            throw new PilotFailure("invalid_group_target", "Choose a destination outside the recycle bin.");
        var templates = ConfiguredGroup("EntryTemplatesGroup");
        if (from == templates || to == templates || templates is not null && from.Descendants("Group").Contains(templates))
            throw new PilotFailure("special_group", "The entry templates group holds templates only.");
        if (from.Descendants("Group").Any(node => node == RecycleBin))
            throw new PilotFailure("special_group", "The recycle bin must stay in its configured location.");
        RequireOutsideArchive(from);
        RequireOutsideArchive(to);
        var items = from.Elements().Where(item => item.Name.LocalName is "Entry" or "Group").ToArray();
        if (items.Any(item => item.Name.LocalName == "Group" && IsArchiveGroup(item)))
            throw new PilotFailure("archive_group_locked", ArchiveLockedMessage);
        var moved = 0;
        foreach (var item in items)
        {
            MoveObject(item, to);
            afterItem?.Invoke(++moved);
        }
        return moved;
    }

    internal void DeleteUserGroup(Guid id, bool allowPermanent)
    {
        var group = EditableGroup(id);
        if (!InRecycleBin(group)) RequireOutsideArchive(group);
        if (!Recycles && !InRecycleBin(group) && group.Elements().Any(e => e.Name.LocalName is "Group" or "Entry"))
            throw new PilotFailure("recycle_bin_off_group_not_empty", RecycleBinOffMessage);
        DeleteGroup(id, allowPermanent);
    }

    internal GroupDetails GroupDetails(Guid id)
    {
        var group = RequireGroup(id);
        var templates = ConfiguredGroup("EntryTemplatesGroup");
        var bin = RecycleBin;
        var isRoot = group == document.RootGroup;
        var special = isRoot || group.DescendantsAndSelf("Group").Any(node => node == bin || node == templates);
        var inBin = InRecycleBin(group);
        var archive = !isRoot && IsArchiveGroup(group) && !inBin;
        var inArchive = InArchiveHierarchy(group);
        var path = string.Join(" / ", group.AncestorsAndSelf("Group").Reverse().Skip(1).Select(node => node.Element("Name")?.Value ?? ""));
        var times = group.Element("Times");
        var restriction = isRoot ? "The vault's top group cannot be renamed, moved or deleted. Rename the vault in Vault Settings." :
            group == bin ? "The recycle bin stays in place. Open it from the sidebar to restore or delete items." :
            group == templates ? "The entry templates group stays in place." :
            special ? "This group contains the recycle bin or the templates group, so it stays in place." :
            inArchive ? ArchiveLockedMessage : "";
        var editable = !special && !inBin;
        return new GroupDetails(id, group.Element("Name")?.Value ?? "", (string?)group.Element("Notes") ?? "", path,
            group.Descendants("Entry").Count(entry => entry.Parent?.Name.LocalName == "Group"), group.Descendants("Group").Count(),
            KdbxDocument.ReadTime(times?.Element("CreationTime")), KdbxDocument.ReadTime(times?.Element("LastModificationTime")),
            isRoot, group == bin, group == templates, archive, inArchive, inBin, Recycles)
        {
            CanAddSubgroup = !inBin && group != bin && group != templates && !inArchive,
            CanRename = editable && !archive,
            CanMove = editable && !inArchive,
            CanMoveContents = !inBin && group != bin && group != templates && !inArchive &&
                group.Elements().Any(item => item.Name.LocalName is "Entry" or "Group") &&
                !group.Descendants("Group").Any(node => node == bin || node == templates),
            CanDelete = editable && !inArchive,
            CanExport = CanExportGroup(group),
            CanImportVault = CanImportVaultInto(group),
            Restriction = restriction,
        };
    }

    /// <summary>Groups that are valid destinations for moving <paramref name="id"/> itself or (contents) what it holds.</summary>
    internal IReadOnlyList<Guid> GroupDestinations(Guid id, bool contents)
    {
        var group = RequireGroup(id);
        var templates = ConfiguredGroup("EntryTemplatesGroup");
        return document.RootGroup.DescendantsAndSelf("Group").Where(candidate =>
                candidate != RecycleBin && !InRecycleBin(candidate) && candidate != templates && !InArchiveHierarchy(candidate) &&
                !candidate.AncestorsAndSelf().Contains(group) && (contents || candidate != group.Parent))
            .Select(KdbxDocument.Id).ToArray();
    }
}
