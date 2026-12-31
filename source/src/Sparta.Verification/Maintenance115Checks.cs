using System.Xml.Linq;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;

// Sparta Vault 1.1.6 maintenance release: synthetic vaults and icons only, no network.
internal static partial class CoreChecks
{
    internal static async Task Maintenance115()
    {
        await Check115RecordedIconsOnly();
        Console.WriteLine("PASS 1.1.6: only icons recorded for the entry's own website are marked for display.");
        await Check115ArchiveAndRecycleBin();
        Console.WriteLine("PASS 1.1.6: archive, unarchive, recycle bin listing, permanent deletion and the bin setting.");
        Check115RecycleBinSettingMerge();
        Console.WriteLine("PASS 1.1.6: a Recycle Bin setting changed on one side synchronizes without review.");
        await Check115Tags();
        Console.WriteLine("PASS 1.1.6: tags are listed with counts, outside the recycle bin.");
        await Check115ImportIntoVault();
        Console.WriteLine("PASS 1.1.6: 1Password import into an existing vault adds new entries only, marks duplicates, snapshot first.");
        await Check115ImportFailures();
        Console.WriteLine("PASS 1.1.6: a failed import (halfway, before the save, in the save) leaves file, memory and later saves unchanged.");
    }

    // 1.1.6 (Product Owner decision, December 20, 2026): Sparta displays a website icon only when it downloaded it and
    // recorded it in the entry for the entry's current website. Pilot: an imported secure note without a website showed an
    // icon. Every other icon is kept in the vault (other apps still show it) and is only not displayed.
    private static async Task Check115RecordedIconsOnly()
    {
        static byte[] Png(byte marker) =>
            [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0, 0, 0, 0, marker];
        static string? Host(string website) => Uri.TryCreate(website, UriKind.Absolute, out var url) ? url.Host : null;
        var folder = Path.Combine(Path.GetTempPath(), "Sparta115-icons-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "icons.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Icon 1.1.6 synthetic", "synthetic password")).RootGroup;
            async Task<bool> Shown(Guid id) =>
                (await session.DetailsAsync(id)).Summary.IconRecorded &&
                (await session.SearchAsync("", null)).Single(entry => entry.Id == id).IconRecorded;
            async Task<bool> Hidden(Guid id) =>
                !(await session.DetailsAsync(id)).Summary.IconRecorded &&
                !(await session.SearchAsync("", null)).Single(entry => entry.Id == id).IconRecorded &&
                (await session.DetailsAsync(id)).Summary.CustomIcon is not null;

            var shop = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic shop", "demo@example.test", "https://shop.example.com/", "", "synthetic"));
            Require(await session.SetWebsiteIconsAsync([(shop, Png(1), "shop.example.com")], Host) == 1 && await Shown(shop),
                "1.1.6: an icon Sparta saved for the entry's website is displayed");
            // The pilot case: a note without a website carrying an icon from an import or another app.
            var note = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic locker", "", "", "", null));
            Require(await session.SetWebsiteIconsAsync([(note, Png(2))]) == 1 && await Hidden(note),
                "1.1.6: an icon without a record (entry without a website) is kept in the vault but not displayed");
            var legacy = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic legacy", "demo@example.test", "https://legacy.example.net/", "", "synthetic"));
            Require(await session.SetWebsiteIconsAsync([(legacy, Png(3))]) == 1 && await Hidden(legacy),
                "1.1.6: an icon from before 1.1.3 or another app (no record) is not displayed");
            Require(await session.RecordWebsiteIconSourcesAsync([(legacy, Png(3), "legacy.example.net")], Host) == 1 && await Shown(legacy),
                "1.1.6: once a save proves it is the website's image and records it, it is displayed");
            // A duplicate pointed at another website keeps the record of the former website: not displayed.
            var copy = await session.DuplicateEntryAsync(shop);
            await session.UpdateEntryAsync(new EntryEdit(copy, root, "Synthetic account", "demo@example.test", "https://id.example.org/", "", null));
            Require(await Hidden(copy) && await Shown(shop), "1.1.6: an icon recorded for a former website is not displayed");
            // Another app replaces the icon: the record names the former icon, so the new one is not displayed.
            Require(await session.SetWebsiteIconsAsync([(legacy, Png(4))], replace: true) == 1 && await Hidden(legacy),
                "1.1.6: an icon changed by another app is not displayed");
            Require(await session.RemoveWebsiteIconsAsync([(note, null, (await session.DetailsAsync(note)).Summary.CustomIcon!)], Host) == 1 &&
                    (await session.DetailsAsync(note)).Summary.CustomIcon is null,
                "1.1.6: Remove website icon still removes an icon that is not displayed");

            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require(await Shown(shop) && await Hidden(copy) && await Hidden(legacy),
                "1.1.6: the display decision is the same after encrypted reopening, and hidden icons stay in the vault");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    // 1.1.6 Archive and Recycle Bin: standard KDBX groups and fields only, checked after encrypted reopening.
    private static async Task Check115ArchiveAndRecycleBin()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta115-collections-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "collections.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Collections 1.1.6 synthetic", "synthetic password")).RootGroup;
            var work = await session.CreateGroupAsync(root, "Synthetic work");
            var mail = await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic mail", "demo@example.test", "https://mail.example.com/", "", "synthetic", "Work;Mail"));
            var bank = await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic bank", "demo@example.test", "", "", "synthetic"));
            var old = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic old", "", "", "", "synthetic"));

            await session.ArchiveEntryAsync(mail);
            var archived = (await session.DetailsAsync(mail)).Summary;
            var archiveGroup = (await session.GroupsAsync()).Single(group => group.IsArchive);
            Require(archived.Archived && archived.GroupId == archiveGroup.Id && archiveGroup.ParentId == root &&
                    (await session.SearchAsync()).All(entry => entry.Id != mail) &&
                    (await session.SearchAsync("", archiveGroup.Id)).Single().Id == mail,
                "1.1.6: Archive moves the entry into the Archive group, out of All entries");
            await RefuseAsync(() => session.ArchiveEntryAsync(mail), "entry_archived", "1.1.6: an archived entry is not archived twice");
            await session.ArchiveEntryAsync(old);
            Require((await session.GroupsAsync()).Count(group => group.IsArchive) == 1, "1.1.6: one Archive group is reused");
            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            await session.UnarchiveEntryAsync(mail);
            var restored = (await session.DetailsAsync(mail)).Summary;
            Require(!restored.Archived && restored.GroupId == work, "1.1.6: Unarchive returns the entry to its former group after reopening");
            await RefuseAsync(() => session.UnarchiveEntryAsync(bank), "entry_not_archived", "1.1.6: only archived entries are unarchived");

            // Archiving moves the entry element itself: UUID, history, attachments and tags are unchanged, and the only
            // fields written are the standard PreviousParentGroup and LocationChanged.
            var before = await session.DetailsAsync(mail);
            await session.ArchiveEntryAsync(mail);
            var after = await session.DetailsAsync(mail);
            Require(after.Summary.Id == mail && after.HistoryCount == before.HistoryCount && after.Summary.Tags == before.Summary.Tags &&
                    after.Attachments.SequenceEqual(before.Attachments) && after.Summary.Modified == before.Summary.Modified,
                "1.1.6: archiving keeps the entry's UUID, history, attachments, tags and modification time");
            await session.UnarchiveEntryAsync(mail);

            // The former group is gone: the user chooses an active group; the root is not assumed.
            await session.ArchiveEntryAsync(bank);
            await session.DeleteGroupAsync(work, false);
            await RefuseAsync(() => session.UnarchiveEntryAsync(bank), "unarchive_destination_required",
                "1.1.6: Unarchive asks for a group when the former group is recycled");
            var binId = (await session.GroupsAsync()).Single(group => group.IsRecycleBin).Id;
            await RefuseAsync(() => session.UnarchiveEntryAsync(bank, destination: binId), "invalid_unarchive_target",
                "1.1.6: the recycle bin is not a destination");
            await session.UnarchiveEntryAsync(bank, destination: root);
            Require((await session.DetailsAsync(bank)).Summary.GroupId == root, "1.1.6: Unarchive uses the group the user chose");

            // Recycle bin view: top-level items, a recycled group once with its entry count; restore and purge.
            await session.DeleteEntryAsync(old);
            var items = await session.RecycleBinAsync();
            Require(items.Count == 2 && items.Single(item => item.IsGroup).Detail == "Group · 1 entry" &&
                    items.Single(item => !item.IsGroup).Entry?.Id == old,
                "1.1.6: the recycle bin lists the recycled group and the recycled entry");
            await session.RestoreFromRecycleAsync(work, true);
            Require((await session.DetailsAsync(mail)).Summary.GroupId == work && !(await session.DetailsAsync(mail)).InRecycleBin,
                "1.1.6: restoring a group restores its entries");
            await session.DeleteGroupAsync(work, false);
            Require(await session.PurgeRecycledAsync(work, true) == 1, "1.1.6: deleting a recycled group permanently removes its entries");
            await RefuseAsync(() => session.PurgeRecycledAsync(bank, false), "not_in_recycle", "1.1.6: only recycle bin items are purged");
            Require(await session.PurgeRecycledAsync(null, false) == 1 && (await session.RecycleBinAsync()).Count == 0,
                "1.1.6: Empty recycle bin removes everything in it");
            var groupsAfter = await session.GroupsAsync();
            Require(groupsAfter.Count(group => group.IsRecycleBin) == 1, "1.1.6: the recycle bin group itself stays");

            // The setting: off, Delete requires confirmation and is permanent.
            Require(await session.RecycleBinEnabledAsync(), "1.1.6: the recycle bin is on by default");
            await session.SetRecycleBinEnabledAsync(false);
            var details = await session.DetailsAsync(bank);
            Require(!details.DeleteToRecycleBin, "1.1.6: with the recycle bin off, Delete is permanent");
            await RefuseAsync(() => session.DeleteEntryAsync(bank), "confirmation_required", "1.1.6: a permanent delete needs confirmation");
            await session.DeleteEntryAsync(bank, allowPermanent: true);
            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require(!await session.RecycleBinEnabledAsync() && (await session.SearchAsync()).All(entry => entry.Id != bank) &&
                    (await session.SearchAsync()).All(entry => entry.Id != mail && entry.Id != old),
                "1.1.6: the setting and the permanent deletions survive encrypted reopening");
            await session.SetRecycleBinEnabledAsync(true);
            var fresh = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic fresh", "", "", "", null));
            Require((await session.DetailsAsync(fresh)).DeleteToRecycleBin, "1.1.6: turned back on, Delete recycles again");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task RefuseAsync(Func<Task> command, string code, string label)
    {
        try { await command(); }
        catch (VaultOperationException error) when (error.Code == code) { return; }
        catch (VaultOperationException error) { throw new InvalidOperationException($"Expected {code}, got {error.Code}: {label}"); }
        throw new InvalidOperationException("Expected " + code + ": " + label);
    }

    // D-115-03: the setting changed on one side synchronizes; changed differently on both sides it still asks for review.
    private static void Check115RecycleBinSettingMerge()
    {
        var now = At.AddMinutes(10);
        using var seed = KdbxDocument.Create("Disposable 1.1.6 recycle bin setting", Quick);
        var bin = Guid.NewGuid();
        var binGroup = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(bin)), new XElement("Name", "Recycle Bin"), KdbxDocument.Times(At));
        seed.RootGroup.Add(binGroup);
        seed.Metadata.SetElementValue("RecycleBinUUID", KdbxDocument.Pack(bin));
        seed.Metadata.SetElementValue("RecycleBinEnabled", "True");
        seed.Metadata.SetElementValue("RecycleBinChanged", KdbxDocument.Time(At));
        Add(seed, "Synthetic entry");
        static void TurnOff(KdbxDocument vault, DateTimeOffset when)
        {
            vault.Metadata.SetElementValue("RecycleBinEnabled", "False");
            vault.Metadata.SetElementValue("RecycleBinChanged", KdbxDocument.Time(when));
        }
        static bool Off(KdbxDocument vault) => (string?)vault.Metadata.Element("RecycleBinEnabled") == "False";

        using (var local = seed.Clone())
        {
            TurnOff(local, At.AddMinutes(5));
            using var merged = Reconciler.MergeTwoInputs(local, seed, now, remotePreviouslyVerified: true);
            Require(Off(merged), "1.1.6: the local setting is kept when the server copy is the verified one");
            Reconciler.VerifyTwoInputs(local, seed, merged, now, remotePreviouslyVerified: true);
            using var pulled = Reconciler.MergeTwoInputs(seed, local, now, localPreviouslyVerified: true);
            Require(Off(pulled), "1.1.6: a setting changed on another device is adopted when the local copy is the verified one");
            RefuseMerge(() => Reconciler.MergeTwoInputs(local, seed, now), "1.1.6: without verified evidence the difference is reviewed");
        }
        using (var local = seed.Clone())
        using (var remote = seed.Clone())
        {
            TurnOff(local, At.AddMinutes(5));
            remote.Metadata.SetElementValue("RecycleBinChanged", KdbxDocument.Time(At.AddMinutes(6)));
            remote.Metadata.SetElementValue("RecycleBinUUID", KdbxDocument.Pack(Guid.NewGuid()));
            RefuseMerge(() => Reconciler.MergeTwoInputs(local, remote, now, remotePreviouslyVerified: true),
                "1.1.6: a different recycle bin group on the other side is still reviewed");
        }
        using (var local = seed.Clone())
        {
            TurnOff(local, At.AddHours(2));
            RefuseMerge(() => Reconciler.MergeTwoInputs(local, seed, now, remotePreviouslyVerified: true),
                "1.1.6: a change time in the future is not evidence");
        }
    }

    private static void RefuseMerge(Func<KdbxDocument> merge, string label)
    {
        try { merge().Dispose(); }
        catch (PilotFailure) { return; }
        throw new InvalidOperationException("Expected a review: " + label);
    }

    // 1.1.6 import into an existing vault: nothing existing changes; every item is a new entry tagged "imported"; potential
    // duplicates (title, username, website host) get " (Imported Duplicate)", numbered when taken; an encrypted snapshot of
    // the vault as saved is kept first; the import is one verified save, the same after encrypted reopening.
    private static async Task Check115ImportIntoVault()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta115-import-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "import.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Import 1.1.6 synthetic", "synthetic password")).RootGroup;
            var mail = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic mail", "demo@example.test", "https://www.mail.example.com/login", "kept notes", "existing secret", "Work"));
            var taken = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic mail (Imported Duplicate)", "other@example.test", "", "", null));
            var bank = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic bank", "demo@example.test", "https://bank.example.org/", "", "bank secret"));
            await session.DeleteEntryAsync(bank);
            await session.ArchiveEntryAsync(await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic old", "", "", "", null)));
            await session.CommitChangesAsync();
            var beforeHash = await session.LocalEncryptedHashAsync();
            var existingBefore = await session.DetailsAsync(mail);

            var items = new ImportedItem[]
            {
                new() { Title = "Synthetic mail", UserName = "Demo@Example.test ", Url = "mail.example.com", Password = "imported secret",
                    Tags = ["Imported", "Travel"], Otp = "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP",
                    Fields = [new ImportedField("PIN", "1234", true)],
                    PasswordHistory = [("older imported secret", DateTimeOffset.Parse("2024-01-01T00:00:00Z"))],
                    Attachments = [new ImportedAttachment("note.txt", [1, 2, 3])],
                    Modified = DateTimeOffset.Parse("2024-06-01T00:00:00Z") },
                new() { Title = "Synthetic mail", UserName = "demo@example.test", Url = "https://mail.example.com/", Password = "second" },
                new() { Title = "Synthetic bank", UserName = "demo@example.test", Url = "https://bank.example.org/", Password = "recycled is no duplicate" },
                new() { Title = "Synthetic archived", Archived = true, Password = "archived" },
                new() { Title = "Synthetic new", UserName = "new@example.test", Password = "new" },
                // Duplicates within the batch: the second is marked against the first, both are imported.
                new() { Title = "Synthetic twin", UserName = "twin@example.test", Url = "https://twin.example.net/", Password = "one" },
                new() { Title = "Synthetic twin", UserName = "TWIN@example.test", Url = "twin.example.net", Password = "two" },
            };
            var content = new[] { new ImportedVault("Synthetic account", "Synthetic personal", "", items) };
            var result = await session.ImportIntoAsync(content, groupPerVault: false);
            var twin = result.Duplicates.Single(item => item.WithinImport);
            Require(result.Imported == 7 && result.Duplicates.Count == 3 &&
                    result.Duplicates.Where(item => !item.WithinImport).All(item => item.Existing == mail) &&
                    result.Duplicates.Where(item => !item.WithinImport).Select(item => item.Title)
                        .SequenceEqual(["Synthetic mail (Imported Duplicate 2)", "Synthetic mail (Imported Duplicate 3)"]) &&
                    twin.Title == "Synthetic twin (Imported Duplicate)" && twin.Existing != mail &&
                    result.SnapshotHash == beforeHash && result.Save.Changed,
                "1.1.6: duplicates are marked and numbered past a taken title, also within the batch; recycled entries are not duplicates; one save");
            var first = await session.DetailsAsync(twin.Existing);
            Require(first.Summary.Title == "Synthetic twin" && VaultSession.SplitTags(first.Summary.Tags).Contains("imported") &&
                    await session.RevealPasswordAsync(twin.Existing) == "one" && await session.RevealPasswordAsync(twin.Imported) == "two",
                "1.1.6: a duplicate within the batch is matched with the item imported before it, and both are separate entries");
            var snapshots = await session.RecoveryAsync();
            Require(snapshots.Any(item => item.Origin == VaultSession.ImportSnapshotRole),
                "1.1.6: an encrypted recovery snapshot of the vault before the import is kept");

            var all = await session.SearchAsync();
            var archive = (await session.GroupsAsync()).Where(group => group.IsArchive).ToArray();
            var imported = (await session.SearchAsync("Synthetic mail (Imported Duplicate 2)")).Single();
            var details = await session.DetailsAsync(imported.Id);
            Require(details.HasTotp && details.HistoryCount == 1 && details.Attachments.SequenceEqual(["note.txt"]) &&
                    VaultSession.SplitTags(imported.Tags).Contains("imported") && VaultSession.SplitTags(imported.Tags).Contains("Travel") &&
                    details.CustomFields.Contains("PIN") && await session.RevealPasswordAsync(imported.Id) == "imported secret",
                "1.1.6: the importer's fields, tags, TOTP, history and attachments are kept");
            Require(archive.Length == 1 && (await session.SearchAsync("Synthetic archived", archive[0].Id)).Count == 1,
                "1.1.6: archived items go to the existing Archive group");
            var existingAfter = await session.DetailsAsync(mail);
            Require(existingAfter.Summary == existingBefore.Summary && existingAfter.Notes == "kept notes" &&
                    await session.RevealPasswordAsync(mail) == "existing secret" && existingAfter.HistoryCount == existingBefore.HistoryCount &&
                    (await session.DetailsAsync(taken)).Summary.Title == "Synthetic mail (Imported Duplicate)",
                "1.1.6: existing entries are not overwritten, updated or merged");
            var importedIds = all.Where(entry => VaultSession.SplitTags(entry.Tags).Contains("imported")).Select(entry => entry.Id).ToArray();
            Require(importedIds.Length == 6 && importedIds.All(id => id != mail && id != taken && id != bank),
                "1.1.6: every imported item is a new entry with a new UUID, tagged imported");

            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require((await session.SearchAsync("(Imported Duplicate")).Count == 4 && (await session.DetailsAsync(mail)).Summary == existingBefore.Summary,
                "1.1.6: the import is the same after encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    // Lead Engineering review of 46569d0: a failure before the verified save leaves the active file unchanged, restores
    // the complete model (no partial entry, group or attachment in memory or in a later unrelated save) and keeps a valid
    // pre-import snapshot. Four failures: halfway through the entries, after the additions before the save, and in the
    // save itself (the active file cannot be replaced, or cannot even be read).
    private static async Task Check115ImportFailures()
    {
        foreach (var failure in new[] { "after_entry_2", "before_save", "save_replace", "save_unreadable" })
        {
            var folder = Path.Combine(Path.GetTempPath(), "Sparta115-import-failure-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                var path = Path.Combine(folder, "failure.kdbx");
                var session = new VaultSession();
                await using (session)
                {
                    var root = (await session.CreateAsync(path, "Import failure 1.1.6 synthetic", "synthetic password")).RootGroup;
                    await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic kept", "demo@example.test", "", "", "kept"));
                    await session.CommitChangesAsync();
                    var fileBefore = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)));
                    var groupsBefore = (await session.GroupsAsync()).Count;
                    var items = Enumerable.Range(1, 5).Select(n => new ImportedItem
                    {
                        Title = $"Synthetic imported {n}", Password = "synthetic", Archived = n == 3,
                        Attachments = [new ImportedAttachment($"file{n}.bin", [(byte)n, 9, 9])]
                    }).ToArray();
                    var content = new[] { new ImportedVault("Synthetic", "Synthetic export", "", items) };
                    FileStream? blocker = null;
                    // save_replace: the file stays readable but cannot be replaced. save_unreadable: it cannot even be read
                    // while the save fails, so the saved model cannot be reread from it.
                    if (failure is "save_replace" or "save_unreadable")
                        session.ImportFailurePoint = point =>
                        {
                            if (point == "before_save")
                                blocker = new FileStream(path, FileMode.Open, FileAccess.Read, failure == "save_replace" ? FileShare.Read : FileShare.None);
                        };
                    else
                        session.ImportFailurePoint = point => { if (point == failure) throw new IOException("Injected failure " + point); };
                    var failed = false;
                    try { await session.ImportIntoAsync(content, groupPerVault: true); }
                    catch (VaultOperationException) { failed = true; }
                    finally { blocker?.Dispose(); session.ImportFailurePoint = null; }
                    Require(failed, $"1.1.6 {failure}: the import fails");
                    var fileAfter = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)));
                    Require(fileAfter == fileBefore, $"1.1.6 {failure}: the active encrypted file is unchanged");
                    Require((await session.SearchAsync("Synthetic imported")).Count == 0 &&
                            (await session.SearchAsync("Synthetic imported", null, archived: true)).Count == 0 &&
                            (await session.GroupsAsync()).Count == groupsBefore,
                        $"1.1.6 {failure}: no imported entry or group remains in memory");
                    var snapshot = (await session.RecoveryAsync()).Single(item => item.Origin == VaultSession.ImportSnapshotRole);
                    var inspection = await session.InspectSnapshotAsync(snapshot);
                    Require(snapshot.Hash == fileBefore && inspection.Entries == 1,
                        $"1.1.6 {failure}: the pre-import recovery snapshot authenticates and holds the vault as it was");

                    // An unrelated save afterwards carries nothing of the failed import.
                    await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic unrelated", "", "", "", null));
                    await session.CommitChangesAsync();
                    await session.LockAsync();
                    using var saved = KdbxFile.Open(File.ReadAllBytes(path), KdbxKey.Create("synthetic password"));
                    Require(saved.Entries().Select(entry => entry.Title).Order().SequenceEqual(["Synthetic kept", "Synthetic unrelated"]) &&
                            saved.Binaries.Count == 0 && saved.RootGroup.Descendants("Group").Count() + 1 == groupsBefore,
                        $"1.1.6 {failure}: a later unrelated save contains no partial entries, groups or attachments");
                }
            }
            finally { Directory.Delete(folder, recursive: true); }
        }
    }

    private static async Task Check115Tags()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta115-tags-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(Path.Combine(folder, "tags.kdbx"), "Tags 1.1.6 synthetic", "synthetic password")).RootGroup;
            await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic one", "", "", "", null, "Work; Mail"));
            await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic two", "", "", "", null, "work,Travel,work"));
            var binned = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic three", "", "", "", null, "Hidden"));
            await session.DeleteEntryAsync(binned);
            var tags = await session.TagsAsync();
            Require(tags.Count == 3 && tags.Single(tag => tag.Tag.Equals("work", StringComparison.OrdinalIgnoreCase)).Count == 2 &&
                    tags.All(tag => tag.Tag != "Hidden"),
                "1.1.6: tags are counted once per entry, case-insensitively, without recycled entries");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
