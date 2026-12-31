using System.Xml.Linq;
using Sparta.Import;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// Writes parsed import content into a new vault's model before its first verified save. Imported items become
/// ordinary KDBX entries: standard fields, protected custom fields, an otp field with an otpauth URI, tags (Favorite
/// for favourites), password history as KDBX history revisions, and attachments as shared binaries.
/// </summary>
internal static class ImportMapping
{
    internal static void Populate(KdbxDocument model, IReadOnlyList<ImportedVault> vaults, bool groupPerVault)
    {
        foreach (var vault in vaults)
        {
            var target = model.RootGroup;
            if (groupPerVault)
            {
                target = Group(vault.Name);
                if (vault.Description.Length > 0) target.Add(new XElement("Notes", vault.Description));
                model.RootGroup.Add(target);
            }
            XElement? archive = null;
            foreach (var item in vault.Items)
            {
                var parent = target;
                if (item.Archived && !PathArchived(item))
                {
                    if (archive is null) target.Add(archive = Group("Archive"));
                    parent = archive;
                }
                parent = PathGroup(parent, item.GroupPath, null);
                parent.Add(Entry(model, item));
            }
        }
    }

    /// <summary>1.1.8 (CSV): whether the item's own group path already places it in an Archive group.</summary>
    private static bool PathArchived(ImportedItem item) =>
        item.GroupPath.Any(part => string.Equals(part.Trim(), "Archive", StringComparison.OrdinalIgnoreCase));

    /// <summary>1.1.8 (CSV): the group at <paramref name="path"/> below <paramref name="parent"/>, reusing a child group of the
    /// same name (never the recycle bin) and creating the rest. Existing groups and entries are not changed.</summary>
    private static XElement PathGroup(XElement parent, IReadOnlyList<string> path, XElement? recycleBin)
    {
        foreach (var name in path)
        {
            var existing = parent.Elements("Group").FirstOrDefault(group => group != recycleBin &&
                string.Equals(group.Element("Name")?.Value, name, StringComparison.Ordinal));
            if (existing is null)
            {
                if (parent.Ancestors("Group").Count() >= KdbxLimits.MaxDepth - 8)
                    throw new ImportFormatException("A group path in the import is nested too deeply.");
                parent.Add(existing = Group(name));
            }
            parent = existing;
        }
        return parent;
    }

    private static XElement Group(string name) =>
        new("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", name.Length > 0 ? name : "1Password vault"),
            new XElement("IconID", 48), KdbxDocument.Times(DateTimeOffset.UtcNow));

    /// <summary>1.1.6: an item to be added to an existing vault, and the existing entry it may duplicate.</summary>
    internal sealed record Placed(Guid Id, string Title, Guid? DuplicateOf, bool WithinImport = false);

    /// <summary>
    /// 1.1.6: adds imported content to an existing vault. Nothing existing is changed: every item becomes a new entry with
    /// a new UUID, in a new group per 1Password vault or in the root. Archived items go to an Archive group inside the new
    /// group, or (into the root) to the vault's existing Archive group. An item that may duplicate an existing entry (same
    /// title, username and website host), or an item imported earlier in the same batch, is added under a title ending in
    /// " (Imported Duplicate)", numbered when that title is taken; it is still a separate entry. Returns every entry added.
    /// <paramref name="afterEntry"/> is a failure-injection point for checks (called after each entry is added).
    /// </summary>
    internal static IReadOnlyList<Placed> AddToExisting(KdbxDocument model, IReadOnlyList<ImportedVault> vaults, bool groupPerVault,
        Func<XElement> rootArchive, Dictionary<string, Guid> existing, ISet<string> titles, Action<int>? afterEntry = null,
        XElement? destination = null, XElement? recycleBin = null)
    {
        var batch = new HashSet<Guid>();
        var placed = new List<Placed>();
        var into = destination ?? model.RootGroup;
        foreach (var vault in vaults)
        {
            var target = into;
            if (groupPerVault)
            {
                target = Group(vault.Name);
                if (vault.Description.Length > 0) target.Add(new XElement("Notes", vault.Description));
                into.Add(target);
            }
            XElement? archive = null;
            foreach (var item in vault.Items)
            {
                var parent = target;
                // Into the root, archived items join the vault's Archive group; into another group, an Archive group inside it.
                if (item.Archived && !PathArchived(item))
                    parent = archive ??= groupPerVault || target != model.RootGroup ? ChildArchive(target) : rootArchive();
                parent = PathGroup(parent, item.GroupPath, recycleBin);
                var key = DuplicateKey(item.Title, item.UserName, item.Url);
                Guid? duplicate = existing.TryGetValue(key, out var match) ? match : null;
                var title = item.Title;
                if (duplicate is not null)
                {
                    title = $"{item.Title} (Imported Duplicate)";
                    for (var n = 2; titles.Contains(title); n++) title = $"{item.Title} (Imported Duplicate {n})";
                }
                titles.Add(title);
                var entry = Entry(model, item, title);
                while (model.FindEntry(KdbxDocument.Id(entry)) is not null || model.FindGroup(KdbxDocument.Id(entry)) is not null)
                    entry.Element("UUID")!.Value = KdbxDocument.Pack(Guid.NewGuid());
                parent.Add(entry);
                var id = KdbxDocument.Id(entry);
                placed.Add(new(id, title, duplicate, duplicate is Guid other && batch.Contains(other)));
                // Later items of this batch are compared with this one too.
                existing.TryAdd(key, id);
                batch.Add(id);
                afterEntry?.Invoke(placed.Count);
            }
        }
        return placed;

        static XElement ChildArchive(XElement parent) =>
            parent.Elements("Group").FirstOrDefault(group => string.Equals(group.Element("Name")?.Value.Trim(), "Archive", StringComparison.OrdinalIgnoreCase))
                ?? Add(parent, Group("Archive"));
        static XElement Add(XElement parent, XElement child) { parent.Add(child); return child; }
    }

    /// <summary>What makes two entries potential duplicates: title, username and website host, case and spacing ignored.</summary>
    internal static string DuplicateKey(string title, string userName, string website)
    {
        var site = website.Trim();
        if (Uri.TryCreate(site.Contains("://", StringComparison.Ordinal) ? site : "https://" + site, UriKind.Absolute, out var url) &&
            url.Host.Length > 0)
            site = url.Host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? url.Host[4..] : url.Host;
        return string.Join('', title.Trim(), userName.Trim(), site).ToUpperInvariant();
    }

    private static XElement Entry(KdbxDocument model, ImportedItem item, string? title = null)
    {
        var created = item.Created ?? item.Modified ?? DateTimeOffset.UtcNow;
        var modified = item.Modified ?? created;
        var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("IconID", 0),
            KdbxDocument.Times(created));
        entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(modified));
        entry.Element("Times")!.SetElementValue("LastAccessTime", KdbxDocument.Time(modified));
        KdbxDocument.SetField(entry, "Title", title ?? item.Title, false);
        KdbxDocument.SetField(entry, "UserName", item.UserName, false);
        KdbxDocument.SetField(entry, "Password", item.Password, true);
        KdbxDocument.SetField(entry, "URL", item.Url, false);
        KdbxDocument.SetField(entry, "Notes", item.Notes, false);
        if (item.Otp is { } otp) KdbxDocument.SetField(entry, "otp", otp, true);
        foreach (var field in item.Fields) KdbxDocument.SetField(entry, field.Name, field.Value, field.Protected);

        // The universal migration marker is a normal editable KDBX tag, not provenance metadata.
        var tags = item.Tags.Where(tag => !tag.Equals("imported", StringComparison.OrdinalIgnoreCase)).ToList();
        tags.Add("imported");
        if (item.Category.Length > 0 && item.Category != "Login") tags.Add("1Password " + item.Category);
        if (item.Favorite) tags.Add("Favorite");
        if (tags.Count > 0) entry.SetElementValue("Tags", string.Join(";", tags.Distinct(StringComparer.OrdinalIgnoreCase)));

        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var attachment in item.Attachments)
        {
            var name = attachment.Name;
            for (var n = 2; !used.Add(name); n++)
                name = $"{Path.GetFileNameWithoutExtension(attachment.Name)} ({n}){Path.GetExtension(attachment.Name)}";
            var content = new byte[attachment.Data.Length + 1];
            content[0] = 1;
            attachment.Data.CopyTo(content, 1);
            var index = model.Binaries.FindIndex(existing => existing.AsSpan().SequenceEqual(content));
            if (index < 0) { index = model.Binaries.Count; model.Binaries.Add(content); }
            else KdbxKey.Clear(content);
            entry.Add(new XElement("Binary", new XElement("Key", name), new XElement("Value", new XAttribute("Ref", index))));
        }

        // 1Password keeps each earlier password with the time it stopped being current: one KDBX revision each.
        var history = item.PasswordHistory.Where(old => old.Password != item.Password || old.Time < modified)
            .OrderBy(old => old.Time).Select(old =>
            {
                var revision = new XElement(entry);
                KdbxDocument.SetField(revision, "Password", old.Password, true);
                var time = old.Time < modified ? old.Time : modified;
                revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(time));
                return revision;
            }).ToArray();
        if (history.Length > 0) entry.Add(new XElement("History", history));
        return entry;
    }
}
