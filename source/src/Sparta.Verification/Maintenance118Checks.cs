using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;

// Sparta Vault 1.1.8: session restrictions, group management, CSV import and export. Synthetic vaults only, no network.
internal static partial class CoreChecks
{
    internal static async Task Maintenance118()
    {
        await Check118ReadOnlySession();
        Console.WriteLine("PASS 1.1.8: a read-only session refuses every change and save in Core, sends no request, keeps pending changes.");
        await Check118LocalOnlySession();
        Console.WriteLine("PASS 1.1.8: a local-only session saves locally, asks for no sync and makes no WebDAV request; normal reopening restores both.");
        await Check118Groups();
        Console.WriteLine("PASS 1.1.8: group create, rename, properties, move, move contents, delete and restore keep UUIDs and content.");
        await Check118GroupRules();
        Console.WriteLine("PASS 1.1.8: invalid destinations, special groups and the archive hierarchy are refused; recycle bin off needs empty groups.");
        await Check118GroupRollback();
        Console.WriteLine("PASS 1.1.8: a group change that fails part-way leaves the model and the file unchanged.");
        Check118CsvParsing();
        Console.WriteLine("PASS 1.1.8: CSV quoting, line breaks, BOM, Unicode, delimiters, malformed records and limits.");
        Check118CsvSchemas();
        Console.WriteLine("PASS 1.1.8: Apple, Sparta extended, KeePassXC, Bitwarden and generic CSV columns are recognized or mapped.");
        Check118SafariZip();
        Console.WriteLine("PASS 1.1.8: Safari's export ZIP is read in memory, Passwords.csv only, within limits.");
        await Check118AppleImport();
        Console.WriteLine("PASS 1.1.8: Apple CSV import keeps values exactly and its TOTP (algorithm, digits, period) generates the expected codes.");
        await Check118CsvImportInto();
        Console.WriteLine("PASS 1.1.8: CSV import into a selected group marks duplicates, snapshots first and rolls back on failure.");
        await Check118CsvExport();
        Console.WriteLine("PASS 1.1.8: CSV export profiles, scopes, archived/TOTP options, exclusions, overwrite refusal and round trip.");
        await Maintenance118Rc2();
        await Maintenance118Archive();
    }

    private static string Folder118(string name)
    {
        var folder = Path.Combine(Path.GetTempPath(), $"Sparta118-{name}-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        return folder;
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int Requests;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref Requests);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }

    private static async Task Check118ReadOnlySession()
    {
        var folder = Folder118("readonly");
        try
        {
            var path = Path.Combine(folder, "readonly.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Read-only 1.1.8 synthetic", "synthetic password")).RootGroup;
            var group = await session.CreateGroupAsync(root, "Synthetic group");
            var entry = await session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic login", "demo@example.test", "https://example.test/", "notes", "synthetic secret", "Tag"));
            await session.UpdateCustomFieldAsync(entry, "otp", "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", true);
            await session.CommitChangesAsync();
            Require(session.Restrictions == SessionRestrictions.None, "1.1.8: a created vault has no session restriction");
            await session.LockAsync();
            var hash = Hash(path);

            await session.OpenAsync(path, "synthetic password", restrictions: new SessionRestrictions(ReadOnly: true, LocalOnly: false));
            Require(session.Restrictions.ReadOnly && !session.Restrictions.LocalOnly,
                "1.1.8: the chosen restriction applies to the opened vault");
            Require(!await session.CanModifyAsync(), "1.1.8: a read-only session reports the vault as not modifiable");
            // Reading works as usual.
            Require(await session.RevealPasswordAsync(entry) == "synthetic secret" && (await session.SearchAsync("Synthetic")).Count == 1 &&
                    (await session.OneTimePasswordAsync(entry, "otp", DateTimeOffset.UtcNow)).Code.Length == 6,
                "1.1.8: viewing, searching, revealing and TOTP codes work read-only");
            var details = await session.GroupDetailsAsync(group);
            Require(!details.CanAddSubgroup && !details.CanRename && !details.CanMove && !details.CanDelete,
                "1.1.8: a read-only session offers no group change");

            const string code = "session_read_only";
            await RefuseAsync(() => session.UpdateEntryAsync(new EntryEdit(entry, group, "Changed", "", "", "", null)), code, "1.1.8: edit refused");
            await RefuseAsync(() => session.CreateGroupAsync(root, "New"), code, "1.1.8: new group refused");
            await RefuseAsync(() => session.CreateSubgroupAsync(root, "New"), code, "1.1.8: new subgroup refused");
            await RefuseAsync(() => session.MoveUserGroupAsync(group, root), code, "1.1.8: move refused");
            await RefuseAsync(() => session.DeleteEntryAsync(entry), code, "1.1.8: delete refused");
            await RefuseAsync(() => session.ArchiveEntryAsync(entry), code, "1.1.8: archive refused");
            await RefuseAsync(() => session.DeleteUserGroupAsync(group, false), code, "1.1.8: group delete refused");
            await RefuseAsync(() => session.SetRecycleBinEnabledAsync(false), code, "1.1.8: database setting refused");
            await RefuseAsync(() => session.ChangeMasterPasswordAsync("synthetic password", "other password", null), code,
                "1.1.8: credential change refused");
            await RefuseAsync(() => session.ImportIntoAsync([new ImportedVault("", "Synthetic", "", [new ImportedItem { Title = "x" }])], false), code,
                "1.1.8: import refused");
            var snapshot = (await session.RecoveryAsync()).FirstOrDefault();
            if (snapshot is not null)
                await RefuseAsync(() => session.RestoreSnapshotAsync(snapshot, snapshot.Hash), code, "1.1.8: restoring a snapshot refused");

            var transport = new CountingHandler();
            await RefuseAsync(() => session.SynchronizeAsync(new SyncRequest("https://dav.example.invalid/vault.kdbx", "synthetic", "synthetic",
                SyncMode.Intelligent), transport: transport), code, "1.1.8: synchronization refused read-only");
            await RefuseAsync(() => session.PrepareRestoreOverwriteAsync(new SyncRequest("https://dav.example.invalid/vault.kdbx", "synthetic",
                "synthetic", SyncMode.Intelligent), transport), code, "1.1.8: server copy download refused read-only");
            Require(transport.Requests == 0, "1.1.8: zero requests in a read-only session");

            // The save funnel refuses even when a caller bypasses the session checks.
            await session.CommitChangesAsync();
            Require(Hash(path) == hash, "1.1.8: the vault file is unchanged after the read-only session");
            await session.LockAsync();
            Require(session.Restrictions == SessionRestrictions.None, "1.1.8: locking ends the restriction");
            await session.OpenAsync(path, "synthetic password");
            Require(await session.CanModifyAsync() && !session.Restrictions.Any, "1.1.8: reopening normally restores editing");
            await session.UpdateEntryAsync(new EntryEdit(entry, group, "Synthetic login", "demo@example.test", "https://example.test/", "notes", "synthetic secret", "Tag"));
            await session.CommitChangesAsync();
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118LocalOnlySession()
    {
        var folder = Folder118("localonly");
        try
        {
            var path = Path.Combine(folder, "localonly.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Local-only 1.1.8 synthetic", "synthetic password")).RootGroup;
            await session.LockAsync();
            var transport = new CountingHandler();
            var request = new SyncRequest("https://dav.example.invalid/vault.kdbx", "synthetic", "synthetic", SyncMode.Intelligent);

            await session.OpenAsync(path, "synthetic password", restrictions: new SessionRestrictions(false, LocalOnly: true));
            Require(session.Restrictions.LocalOnly && await session.CanModifyAsync(), "1.1.8: a local-only session stays editable");
            var entry = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic local change", "", "", "", "pending"));
            var receipt = await session.CommitChangesAsync("local_only_change");
            Require(receipt.Changed && receipt.SyncId is null, "1.1.8: a local-only save asks for no synchronization");
            await RefuseAsync(() => session.SynchronizeAsync(request, transport: transport), "session_local_only", "1.1.8: sync refused local-only");
            await RefuseAsync(() => session.RefreshOnOpenAsync(request.Endpoint, "synthetic", "synthetic", default, transport), "session_local_only",
                "1.1.8: refresh refused local-only");
            Require(transport.Requests == 0, "1.1.8: zero WebDAV requests in a local-only session");
            await session.LockAsync();

            await session.OpenAsync(path, "synthetic password", restrictions: new SessionRestrictions(true, true));
            Require(session.Restrictions is { ReadOnly: true, LocalOnly: true } && await session.RevealPasswordAsync(entry) == "pending",
                "1.1.8: read-only and local-only together; the pending local change is kept");
            await RefuseAsync(() => session.SynchronizeAsync(request, transport: transport), "session_local_only", "1.1.8: combined refuses sync");
            await RefuseAsync(() => session.UpdateEntryAsync(new EntryEdit(entry, root, "x", "", "", "", null)), "session_read_only",
                "1.1.8: combined refuses edits");
            Require(transport.Requests == 0, "1.1.8: zero requests in a combined session");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118Groups()
    {
        var folder = Folder118("groups");
        try
        {
            var path = Path.Combine(folder, "groups.kdbx");
            var attachment = Path.Combine(folder, "synthetic.txt");
            await File.WriteAllTextAsync(attachment, "synthetic attachment");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Groups 1.1.8 synthetic", "synthetic password")).RootGroup;
            var work = await session.CreateSubgroupAsync(root, "Synthetic work");
            var projects = await session.CreateSubgroupAsync(work, "Synthetic projects");
            var deep = await session.CreateSubgroupAsync(projects, "Synthetic deep");
            var home = await session.CreateSubgroupAsync(root, "Synthetic home");
            var login = await session.UpdateEntryAsync(new EntryEdit(null, deep, "Synthetic deep login", "demo", "", "", "first", "Alpha;Beta"));
            await session.UpdateEntryAsync(new EntryEdit(login, deep, "Synthetic deep login", "demo", "", "", "second", "Alpha;Beta"));
            await session.UpdateCustomFieldAsync(login, "PIN", "1234", true);
            await session.ImportAttachmentAsync(login, attachment);
            var top = await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic work login", "", "", "", "work"));
            await session.CommitChangesAsync();
            var before = await session.DetailsAsync(login);

            await session.RenameUserGroupAsync(projects, "Synthetic renamed projects");
            await session.UpdateGroupPropertiesAsync(projects, "Synthetic renamed projects", "Synthetic group notes\nsecond line");
            var props = await session.GroupDetailsAsync(projects);
            Require(props.Name == "Synthetic renamed projects" && props.Notes == "Synthetic group notes\nsecond line" && props.Entries == 1 &&
                    props.Subgroups == 1 && props.Path == "Synthetic work / Synthetic renamed projects" && props.CanMove && props.CanDelete,
                "1.1.8: rename and notes are stored; counts include the hierarchy");

            // Move the whole group (with its hierarchy) under Home.
            Require((await session.GroupDestinationsAsync(projects, false)).Contains(home) &&
                    !(await session.GroupDestinationsAsync(projects, false)).Contains(deep), "1.1.8: destinations exclude the group's own hierarchy");
            await session.MoveUserGroupAsync(projects, home);
            var groups = await session.GroupsAsync();
            Require(groups.Single(item => item.Id == projects).ParentId == home && groups.Single(item => item.Id == deep).ParentId == projects &&
                    (await session.DetailsAsync(login)).Summary.GroupId == deep, "1.1.8: moving a group moves its hierarchy and entries");
            await session.CommitChangesAsync();

            // Move contents of Work into Home: Work stays, now empty.
            var moved = await session.MoveGroupContentsAsync(work, home);
            Require(moved == 1 && (await session.DetailsAsync(top)).Summary.GroupId == home && (await session.GroupDetailsAsync(work)).Empty,
                "1.1.8: Move contents moves what the group holds and keeps the group");
            await session.CommitChangesAsync();

            // Delete with the recycle bin on: the hierarchy moves to the bin and restores with its former parent.
            await session.DeleteUserGroupAsync(projects, false);
            Require((await session.GroupDetailsAsync(projects)).InRecycleBin && (await session.DetailsAsync(login)).InRecycleBin,
                "1.1.8: deleting moves the group and its contents into the recycle bin");
            await session.CommitChangesAsync();
            await session.RestoreFromRecycleAsync(projects, true);
            Require((await session.GroupsAsync()).Single(item => item.Id == projects).ParentId == home, "1.1.8: restore returns the group to its parent");
            await session.CommitChangesAsync();

            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            var after = await session.DetailsAsync(login);
            Require(after.Summary.Id == login && after.HistoryCount == before.HistoryCount && after.Summary.Tags == before.Summary.Tags &&
                    after.Attachments.SequenceEqual(before.Attachments) && after.CustomFields.Contains("PIN") &&
                    await session.RevealPasswordAsync(login) == "second" && await session.RevealCustomFieldAsync(login, "PIN") == "1234" &&
                    (await session.GroupDetailsAsync(projects)).Notes == "Synthetic group notes\nsecond line",
                "1.1.8: UUIDs, protected fields, attachments, history, tags and group notes survive encrypted reopening");

            // Recycle bin off: an empty group is deleted permanently with a tombstone.
            await session.SetRecycleBinEnabledAsync(false);
            await session.CommitChangesAsync();
            await RefuseAsync(() => session.DeleteUserGroupAsync(work, false), "confirmation_required", "1.1.8: permanent delete needs confirmation");
            await session.DeleteUserGroupAsync(work, true);
            await session.CommitChangesAsync();
            await session.LockAsync();
            using (var vault = Vault.Open(path, KdbxKey.Create("synthetic password"), CancellationToken.None))
                Require(vault.Document.FindGroup(work) is null &&
                        vault.Document.DatabaseRoot.Element("DeletedObjects")!.Elements("DeletedObject").Any(item => KdbxDocument.Id(item) == work),
                    "1.1.8: a permanently deleted group leaves a DeletedObjects tombstone");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118GroupRules()
    {
        var folder = Folder118("grouprules");
        try
        {
            var path = Path.Combine(folder, "rules.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Rules 1.1.8 synthetic", "synthetic password")).RootGroup;
            var work = await session.CreateSubgroupAsync(root, "Synthetic work");
            var child = await session.CreateSubgroupAsync(work, "Synthetic child");
            var other = await session.CreateSubgroupAsync(root, "Synthetic other");
            var archivedEntry = await session.UpdateEntryAsync(new EntryEdit(null, other, "Synthetic archived", "", "", "", null));
            await session.ArchiveEntryAsync(archivedEntry);
            var archive = (await session.GroupsAsync()).Single(group => group.IsArchive).Id;
            await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic work entry", "", "", "", null));
            await session.CommitChangesAsync();

            await RefuseAsync(() => session.MoveUserGroupAsync(work, child), "group_cycle", "1.1.8: a group cannot move into its descendant");
            await RefuseAsync(() => session.MoveUserGroupAsync(work, work), "group_cycle", "1.1.8: a group cannot move into itself");
            await RefuseAsync(() => session.MoveGroupContentsAsync(work, child), "group_cycle", "1.1.8: contents cannot move into a subgroup");
            await RefuseAsync(() => session.MoveGroupContentsAsync(work, work), "invalid_group_target", "1.1.8: contents need another group");
            await RefuseAsync(() => session.RenameUserGroupAsync(root, "Renamed"), "special_group", "1.1.8: the root cannot be renamed");
            await RefuseAsync(() => session.DeleteUserGroupAsync(root, false), "special_group", "1.1.8: the root cannot be deleted");

            // Archive hierarchy (Product Owner and Lead-DEV decision): nothing moves into or out of it, it is not renamed.
            const string locked = "archive_group_locked";
            await RefuseAsync(() => session.RenameUserGroupAsync(archive, "Old"), locked, "1.1.8: Archive cannot be renamed");
            await RefuseAsync(() => session.RenameUserGroupAsync(other, "archive"), locked, "1.1.8: no group is renamed to Archive");
            await RefuseAsync(() => session.UpdateGroupPropertiesAsync(other, " Archive ", ""), locked, "1.1.8: properties cannot rename to Archive");
            await RefuseAsync(() => session.MoveUserGroupAsync(archive, work), locked, "1.1.8: Archive cannot be moved");
            await RefuseAsync(() => session.MoveUserGroupAsync(other, archive), locked, "1.1.8: a group cannot move into Archive");
            await RefuseAsync(() => session.MoveGroupContentsAsync(work, archive), locked, "1.1.8: contents cannot move into Archive");
            await RefuseAsync(() => session.MoveGroupContentsAsync(archive, work), locked, "1.1.8: contents cannot move out of Archive");
            await RefuseAsync(() => session.CreateSubgroupAsync(archive, "Inside"), locked, "1.1.8: no subgroup inside Archive");
            await RefuseAsync(() => session.CreateSubgroupAsync(root, "Archive"), locked, "1.1.8: no new group named Archive");
            await RefuseAsync(() => session.DeleteUserGroupAsync(archive, false), locked, "1.1.8: Archive cannot be deleted as a group");
            var archiveDetails = await session.GroupDetailsAsync(archive);
            Require(archiveDetails.IsArchive && !archiveDetails.CanRename && !archiveDetails.CanMove && !archiveDetails.CanDelete &&
                    !archiveDetails.CanAddSubgroup && !archiveDetails.CanMoveContents && archiveDetails.Restriction.Length > 0,
                "1.1.8: the context menu offers no structural action on Archive");
            Require(!(await session.GroupDestinationsAsync(other, false)).Contains(archive), "1.1.8: Archive is never offered as a destination");

            // Recycle bin: not a destination, not renamed or moved.
            var trash = await session.CreateSubgroupAsync(root, "Synthetic trash");
            await session.DeleteUserGroupAsync(trash, false);
            var bin = (await session.GroupsAsync()).Single(group => group.IsRecycleBin).Id;
            await RefuseAsync(() => session.MoveUserGroupAsync(work, bin), "invalid_group_target", "1.1.8: the bin is not a move destination");
            await RefuseAsync(() => session.MoveGroupContentsAsync(work, bin), "invalid_group_target", "1.1.8: the bin is not a contents destination");
            await RefuseAsync(() => session.RenameUserGroupAsync(bin, "Bin"), "special_group", "1.1.8: the bin cannot be renamed");
            await RefuseAsync(() => session.MoveUserGroupAsync(bin, work), "special_group", "1.1.8: the bin cannot be moved");
            Require(!(await session.GroupDestinationsAsync(other, true)).Contains(bin), "1.1.8: the bin is never offered as a destination");
            await session.CommitChangesAsync();

            // Recycle bin off: a group with contents is refused with the explanation (Lead-DEV: restriction kept).
            await session.SetRecycleBinEnabledAsync(false);
            await session.CommitChangesAsync();
            try
            {
                await session.DeleteUserGroupAsync(work, true);
                throw new InvalidOperationException("Core regression: 1.1.8: a non-empty group was deleted with the recycle bin off");
            }
            catch (VaultOperationException error) when (error.Code == "recycle_bin_off_group_not_empty")
            {
                Require(error.Message.Contains("Settings > Security", StringComparison.Ordinal), "1.1.8: the refusal says where to turn the bin on");
            }
            Require((await session.GroupsAsync()).Any(group => group.Id == work), "1.1.8: the refused group is unchanged");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118GroupRollback()
    {
        var folder = Folder118("grouprollback");
        try
        {
            var path = Path.Combine(folder, "rollback.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Rollback 1.1.8 synthetic", "synthetic password")).RootGroup;
            var source = await session.CreateSubgroupAsync(root, "Synthetic source");
            var target = await session.CreateSubgroupAsync(root, "Synthetic target");
            var ids = new List<Guid>();
            for (var i = 0; i < 4; i++) ids.Add(await session.UpdateEntryAsync(new EntryEdit(null, source, $"Synthetic {i}", "", "", "", null)));
            await session.CreateSubgroupAsync(source, "Synthetic nested");
            await session.CommitChangesAsync();
            var hash = Hash(path);
            session.GroupFailurePoint = point => { if (point == "after_item_2") throw new IOException("Synthetic failure"); };
            try { await session.MoveGroupContentsAsync(source, target); throw new InvalidOperationException("Core regression: 1.1.8: injected failure ignored"); }
            catch (VaultOperationException) { }
            session.GroupFailurePoint = null;
            foreach (var id in ids) Require((await session.DetailsAsync(id)).Summary.GroupId == source, "1.1.8: no entry stays moved after a failure");
            Require((await session.GroupDetailsAsync(source)).Subgroups == 1 && (await session.GroupDetailsAsync(target)).Empty,
                "1.1.8: no group stays moved after a failure");
            var receipt = await session.CommitChangesAsync("after_failure");
            Require(!receipt.Changed && Hash(path) == hash, "1.1.8: nothing of the failed change reaches a later save");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static void Check118CsvParsing()
    {
        var text = "\uFEFFTitle,URL,Username,Password,Notes,OTPAuth\r\n" +
                   "\"Synthetic, comma\",https://a.example.test/,\"de\"\"mo\",\" spaced secret \",\"line one\r\nline two\nline three\",\r\n" +
                   ",,,,,\r\n" +
                   "Ünïcödé 日本語 🔐,,user,pässwörd,,\n" +
                   "Bad \"quote,,,,,\r\n" +
                   "\"after\"x,,,,,\r\n" +
                   "Short row,https://b.example.test/\r\n" +
                   "Trailing,,,,,,\r\n";
        var table = Csv.Parse(text);
        Require(table.Headers.SequenceEqual(Csv.AppleHeaders), "1.1.8: BOM removed and headers read");
        Require(table.Rows.Count == 4 && table.EmptyRows == 1 && table.MalformedLines.SequenceEqual([7, 8]),
            "1.1.8: empty records skipped; malformed records reported by line");
        var first = table.Rows[0];
        Require(first[0] == "Synthetic, comma" && first[2] == "de\"mo" && first[3] == " spaced secret " &&
                first[4] == "line one\r\nline two\nline three", "1.1.8: quoted commas, doubled quotes, spaces and line breaks kept exactly");
        Require(table.Rows[1][0] == "Ünïcödé 日本語 🔐" && table.Rows[1][3] == "pässwörd", "1.1.8: Unicode values kept");
        Require(table.Rows[2][1] == "https://b.example.test/" && table.Rows[2][5] == "", "1.1.8: a short record gets empty trailing values");
        Require(table.Rows[3][0] == "Trailing", "1.1.8: one trailing delimiter is accepted");

        var semicolon = Csv.Parse("Title;Password\nA;\"x;y\"\n");
        Require(semicolon.Rows.Single()[1] == "x;y", "1.1.8: semicolon-delimited CSV");
        var tab = Csv.Parse("Title\tPassword\nA\tsecret\n");
        Require(tab.Rows.Single()[1] == "secret", "1.1.8: tab-delimited CSV");
        var utf16 = Csv.Read(new MemoryStream([.. new UnicodeEncoding(false, true).GetPreamble(), .. Encoding.Unicode.GetBytes("Title,Password\nA,ß\n")]));
        Require(utf16.Rows.Single()[1] == "ß", "1.1.8: UTF-16 with BOM");

        Expect<ImportFormatException>(() => Csv.Parse("Title,Password\n\"never closed,x\n"), "1.1.8: an unterminated quote is refused");
        Expect<ImportFormatException>(() => Csv.Read(new MemoryStream([0x54, 0x69, 0x0A, 0xC3, 0x28])), "1.1.8: invalid UTF-8 is refused");
        Expect<ImportFormatException>(() => Csv.Parse(""), "1.1.8: an empty file is refused");
        Expect<ImportFormatException>(() => Csv.Parse(string.Join(",", Enumerable.Range(0, Csv.MaxColumns + 1)) + "\n"), "1.1.8: too many columns");
        Expect<ImportFormatException>(() => Csv.Parse("Title\n\"" + new string('a', Csv.MaxFieldCharacters + 1) + "\"\n"), "1.1.8: an oversized value");
        Expect<ImportFormatException>(() => Csv.Parse("Title\n" + string.Concat(Enumerable.Repeat("a\n", Csv.MaxRecords + 1))), "1.1.8: too many records");
        Expect<ImportFormatException>(() => Csv.Read(new UnboundedStream()), "1.1.8: an oversized file is refused while reading");

        // Group paths and tags.
        Require(Csv.SplitGroupPath("Work/ Projects /A\\/B").SequenceEqual(["Work", "Projects", "A/B"]) &&
                Csv.JoinGroupPath(["Work", "A/B", "C\\D"]) == "Work/A\\/B/C\\\\D" &&
                Csv.SplitGroupPath(Csv.JoinGroupPath(["Work", "A/B", "C\\D"])).SequenceEqual(["Work", "A/B", "C\\D"]),
            "1.1.8: group paths round-trip, including slashes in names");
        Require(Csv.SplitTags("a; b,a ,,c").SequenceEqual(["a", "b", "c"]), "1.1.8: tags split on commas and semicolons");

        // Simple fuzzing: random bytes and random CSV-like text never escape the documented exception types.
        var random = new Random(118);
        for (var i = 0; i < 2000; i++)
        {
            var bytes = new byte[random.Next(0, 400)];
            random.NextBytes(bytes);
            var alphabet = "ab,\"\r\n;\t\u00e9";
            var fuzz = new string(Enumerable.Range(0, random.Next(0, 200)).Select(_ => alphabet[random.Next(alphabet.Length)]).ToArray());
            foreach (var attempt in new Action[] { () => Csv.Read(new MemoryStream(bytes)), () => Csv.Parse(fuzz) })
            {
                try { attempt(); }
                catch (ImportFormatException) { }
            }
        }
    }

    private sealed class UnboundedStream : Stream
    {
        private long position;
        public override int Read(byte[] buffer, int offset, int count)
        {
            Array.Fill(buffer, (byte)'a', offset, count);
            position += count;
            return count;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static void Expect<T>(Action action, string label) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException("Core regression: " + label);
    }

    private static void Check118CsvSchemas()
    {
        var apple = Csv.Detect(Csv.AppleHeaders);
        Require(apple is { Name: "Apple Passwords", Complete: true } && apple.Columns.Select(column => column.Field)
                .SequenceEqual([CsvField.Title, CsvField.Url, CsvField.UserName, CsvField.Password, CsvField.Notes, CsvField.Totp]),
            "1.1.8: Apple's documented columns map one to one");
        var extended = Csv.Detect(Csv.ExtendedHeaders);
        Require(extended is { Name: "Sparta extended CSV", Complete: true } && extended.Maps(CsvField.Group) && extended.Maps(CsvField.Tags) &&
                extended.Maps(CsvField.Archived), "1.1.8: Sparta's extended CSV is recognized");
        var keepassxc = Csv.Detect(["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon", "Last Modified", "Created"]);
        Require(keepassxc is { Name: "KeePassXC CSV", Complete: true } && keepassxc.Maps(CsvField.Totp) &&
                keepassxc.Columns.Count(column => column.Field == CsvField.Ignore) == 3, "1.1.8: KeePassXC's CSV is recognized");
        var bitwarden = Csv.Detect(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"]);
        Require(bitwarden is { Name: "Bitwarden CSV", Complete: true } && bitwarden.Maps(CsvField.Url) && bitwarden.Maps(CsvField.Group),
            "1.1.8: Bitwarden's CSV is recognized");
        var generic = Csv.Detect(["Site name", "Login", "Secret phrase", "Recovery code"]);
        Require(!generic.Complete && generic.Columns[1].Field == CsvField.UserName &&
                generic.Columns.Count(column => column.Field == CsvField.Custom && column.Protected) == 3,
            "1.1.8: unrecognized columns start as protected custom fields and ask for mapping");
        Require(Csv.ValidateMapping(generic.Columns) is null, "1.1.8: a generic mapping with distinct names is valid");
        var duplicate = generic.Columns.Select(column => column with { Field = CsvField.Password }).ToArray();
        Require(Csv.ValidateMapping(duplicate) is not null, "1.1.8: one column per standard field");
        var reserved = generic.Columns.Select((column, index) => index == 0 ? column with { CustomName = "Password" } : column).ToArray();
        Require(Csv.ValidateMapping(reserved) is not null, "1.1.8: custom fields cannot reuse standard names");
    }

    private static byte[] Zip(params (string Name, string Content)[] files)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in files)
                using (var writer = new StreamWriter(archive.CreateEntry(name).Open(), new UTF8Encoding(false)))
                    writer.Write(content);
        return buffer.ToArray();
    }

    private static void Check118SafariZip()
    {
        var folder = Folder118("zip");
        try
        {
            var csv = string.Join(",", Csv.AppleHeaders) + "\nSynthetic zip,https://z.example.test/,demo,secret,,\n";
            var path = Path.Combine(folder, "Safari Export.zip");
            File.WriteAllBytes(path, Zip(("Safari Export/Passwords.csv", csv), ("Safari Export/History.json", "{\"synthetic\":true}"),
                ("Safari Export/Bookmarks.html", "<html></html>")));
            var table = Csv.Read(path);
            Require(table.Source == "Safari Export/Passwords.csv" && table.Rows.Single()[0] == "Synthetic zip" &&
                    Directory.GetFiles(folder).Length == 1, "1.1.8: only Passwords.csv is read, in memory, nothing extracted");
            File.WriteAllBytes(path, Zip(("History.json", "{}")));
            Expect<ImportFormatException>(() => Csv.Read(path), "1.1.8: a ZIP without Passwords.csv is refused");
            File.WriteAllBytes(path, Zip(("a/Passwords.csv", csv), ("b/passwords.CSV", csv)));
            Expect<ImportFormatException>(() => Csv.Read(path), "1.1.8: a ZIP with two password files is refused");
            File.WriteAllBytes(path, [.. "PK\u0003\u0004"u8, .. new byte[64]]);
            Expect<ImportFormatException>(() => Csv.Read(path), "1.1.8: a damaged ZIP is refused");
            // A highly compressible entry larger than the CSV limit is refused, by its declared and by its actual size.
            using (var buffer = new FileStream(path, FileMode.Create))
            using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create))
            using (var stream = archive.CreateEntry("Passwords.csv", CompressionLevel.SmallestSize).Open())
            {
                var block = new byte[1 << 20];
                Array.Fill(block, (byte)'a');
                for (var i = 0; i <= Csv.MaxFileBytes >> 20; i++) stream.Write(block);
            }
            Require(new FileInfo(path).Length < 1 << 20, "1.1.8: the synthetic ZIP bomb is small");
            Expect<ImportFormatException>(() => Csv.Read(path), "1.1.8: a ZIP entry over the limit is refused");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118AppleImport()
    {
        var folder = Folder118("apple");
        try
        {
            const string secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
            var csv = string.Join(",", Csv.AppleHeaders) + "\n" +
                      "Synthetic Apple,https://apple.example.test/,demo@example.test,\" exact secret \",\"Line 1\nLine 2\"," +
                      $"otpauth://totp/Synthetic:demo?secret={secret}&algorithm=SHA256&digits=8&period=60&issuer=Synthetic\n" +
                      "Synthetic plain,https://plain.example.test/,plain,plain secret,,\n" +
                      "Synthetic steam,,steam,x,,steam://ABCDEFGH\n";
            var table = Csv.Parse(csv);
            var schema = Csv.Detect(table.Headers);
            var (items, skipped) = Csv.Items(table, schema.Columns);
            Require(items.Count == 3 && skipped == 0 && VaultSession.UnsupportedOneTimePasswords(items) == 1,
                "1.1.8: every record is an item; the unsupported TOTP is counted");
            var path = Path.Combine(folder, "apple.kdbx");
            await using var session = new VaultSession();
            await session.CreateImportedAsync(path, "Apple 1.1.8 synthetic", "synthetic password", null, true,
                [new ImportedVault("", "Apple Passwords", "", items)], groupPerVault: false);
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            var entry = (await session.SearchAsync("Synthetic Apple")).Single();
            var details = await session.DetailsAsync(entry.Id);
            Require(await session.RevealPasswordAsync(entry.Id) == " exact secret " && details.Notes == "Line 1\nLine 2" &&
                    entry.UserName == "demo@example.test" && entry.Website == "https://apple.example.test/" &&
                    VaultSession.SplitTags(entry.Tags).Contains("imported"), "1.1.8: values are kept exactly and tagged imported");
            var source = details.OneTimePasswords.Single();
            Require(source.Supported && source.Field == "otp", "1.1.8: the OTPAuth URI becomes the entry's TOTP");
            var time = DateTimeOffset.FromUnixTimeSeconds(1_700_000_040);
            var seed = PasswordTools.DecodeBase32(secret);
            var expected = PasswordTools.Totp(seed, time, 8, 60, HashAlgorithmName.SHA256);
            CryptographicOperations.ZeroMemory(seed);
            var generated = await session.OneTimePasswordAsync(entry.Id, "otp", time);
            Require(generated.Code == expected && generated.Code.Length == 8 && generated.Period == 60,
                "1.1.8: the imported TOTP keeps SHA-256, 8 digits and 60 seconds and generates the expected code");
            var steam = (await session.SearchAsync("Synthetic steam")).Single();
            Require(!(await session.DetailsAsync(steam.Id)).OneTimePasswords.Single().Supported, "1.1.8: an unsupported TOTP is kept, not converted");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118CsvImportInto()
    {
        var folder = Folder118("csvinto");
        try
        {
            var path = Path.Combine(folder, "into.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "CSV into 1.1.8 synthetic", "synthetic password")).RootGroup;
            var team = await session.CreateSubgroupAsync(root, "Synthetic team");
            var existing = await session.UpdateEntryAsync(new EntryEdit(null, team, "Synthetic shared", "demo", "https://shared.example.test/", "", "kept"));
            await session.CommitChangesAsync();
            var csv = string.Join(",", Csv.ExtendedHeaders) + "\n" +
                      "Synthetic shared,shared.example.test,DEMO,new,,,,,\n" +
                      "Synthetic nested,,n,n,,,Sub/Deeper,\"red;blue\",false\n" +
                      "Synthetic archived,,a,a,,,,,true\n" +
                      "Synthetic nested,,n,n,,,Sub/Deeper,,false\n";
            var table = Csv.Parse(csv);
            var (items, _) = Csv.Items(table, Csv.Detect(table.Headers).Columns);
            var before = Hash(path);
            // A failure halfway through leaves file and memory unchanged (the 1.1.6 import architecture).
            session.ImportFailurePoint = point => { if (point == "after_entry_2") throw new IOException("Synthetic failure"); };
            try { await session.ImportIntoAsync([new ImportedVault("", "CSV", "", items)], false, team, "csv_import"); throw new InvalidOperationException("Core regression: 1.1.8: failure ignored"); }
            catch (VaultOperationException) { }
            session.ImportFailurePoint = null;
            Require(Hash(path) == before && (await session.SearchAsync("Synthetic nested")).Count == 0 &&
                    (await session.GroupsAsync()).All(group => group.Name != "Sub"), "1.1.8: a failed CSV import leaves nothing behind");

            var result = await session.ImportIntoAsync([new ImportedVault("", "CSV", "", items)], false, team, "csv_import");
            Require(result.Imported == 4 && result.Duplicates.Count == 2 && result.Duplicates.Count(item => item.WithinImport) == 1 &&
                    result.Duplicates.Single(item => !item.WithinImport).Existing == existing &&
                    (await session.RecoveryAsync()).Any(item => item.Origin == VaultSession.ImportSnapshotRole),
                "1.1.8: CSV duplicates are marked (also within the import), a snapshot is kept first");
            var groups = await session.GroupsAsync();
            var sub = groups.Single(group => group.Name == "Sub");
            var deeper = groups.Single(group => group.Name == "Deeper");
            var archive = groups.Single(group => group.IsArchive);
            Require(sub.ParentId == team && deeper.ParentId == sub.Id && archive.ParentId == team,
                "1.1.8: group paths and archived items are placed inside the selected group");
            var nested = await session.SearchAsync("Synthetic nested", deeper.Id);
            Require(nested.Count == 2 && VaultSession.SplitTags(nested.OrderBy(item => item.Title).First().Tags).Contains("red"),
                "1.1.8: tags imported; the second identical record is a separate entry");
            Require(await session.RevealPasswordAsync(existing) == "kept", "1.1.8: the existing entry is unchanged");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118CsvExport()
    {
        var folder = Folder118("csvexport");
        try
        {
            var path = Path.Combine(folder, "export.kdbx");
            var attachment = Path.Combine(folder, "a.txt");
            await File.WriteAllTextAsync(attachment, "synthetic");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Export 1.1.8 synthetic", "synthetic password")).RootGroup;
            var work = await session.CreateSubgroupAsync(root, "Synthetic work/team");
            var nested = await session.CreateSubgroupAsync(work, "Nested");
            var main = await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic main", "demo", "https://main.example.test/",
                "Multi\nline, \"quoted\" notes", "p,a\"ss", "One;Two"));
            await session.UpdateEntryAsync(new EntryEdit(main, work, "Synthetic main", "demo", "https://main.example.test/",
                "Multi\nline, \"quoted\" notes", "p,a\"ss", "One;Two"));
            await session.UpdateCustomFieldAsync(main, "otp", "JBSWY3DPEHPK3PXP", true);
            await session.UpdateCustomFieldAsync(main, "PIN", "9", true);
            await session.ImportAttachmentAsync(main, attachment);
            var formula = await session.UpdateEntryAsync(new EntryEdit(null, nested, "=SUM(A1)", "", "", "", "@risk"));
            var archived = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic archived", "", "", "", "old"));
            await session.ArchiveEntryAsync(archived);
            var recycled = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic recycled", "", "", "", "gone"));
            await session.DeleteEntryAsync(recycled);
            await session.CommitChangesAsync();

            var apple = Path.Combine(folder, "apple.csv");
            var summary = await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.Vault), apple);
            var appleTable = Csv.Parse(await File.ReadAllTextAsync(apple));
            Require(appleTable.Headers.SequenceEqual(Csv.AppleHeaders) && appleTable.Rows.Count == 2 && summary.Entries == 2 &&
                    summary.ArchivedLeftOut == 1 && summary.TotpLeftOut == 1 && summary.TotpWritten == 0 && summary.EntriesWithAttachments == 1 &&
                    summary.EntriesWithCustomFields == 1 && summary.EntriesWithHistory == 1 && summary.FormulaLikeValues == 2 &&
                    summary.EntriesWithGroups == 2 && summary.EntriesWithTags == 1,
                "1.1.8: Apple profile: documented columns only; archived and TOTP left out by default; disclosures counted");
            var mainRow = appleTable.Rows.Single(row => row[0] == "Synthetic main");
            Require(mainRow[3] == "p,a\"ss" && mainRow[4] == "Multi\nline, \"quoted\" notes" && mainRow[5] == "" &&
                    appleTable.Rows.Single(row => row[0] == "=SUM(A1)")[3] == "@risk",
                "1.1.8: values written exactly (quoting, line breaks, formula-like values unchanged)");
            Require(appleTable.Rows.All(row => row[0] != "Synthetic recycled"), "1.1.8: recycled entries are never exported");
            await RefuseAsync(() => session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.Vault), apple),
                "export_destination_exists", "1.1.8: an existing file is never replaced");

            var extended = Path.Combine(folder, "extended.csv");
            summary = await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Extended, CsvScope.Vault, IncludeArchived: true, IncludeTotp: true),
                extended);
            var text = await File.ReadAllTextAsync(extended);
            var table = Csv.Parse(text);
            Require(Csv.Detect(table.Headers) is { Name: "Sparta extended CSV", Complete: true } && summary.Entries == 3 && summary.TotpWritten == 1,
                "1.1.8: Sparta recognizes its own extended CSV");
            var row = table.Rows.Single(item => item[0] == "Synthetic main");
            Require(row[6] == "Synthetic work\\/team" && row[7] == "One;Two" && row[8] == "false" &&
                    row[5].StartsWith("otpauth://totp/", StringComparison.Ordinal) && row[5].Contains("secret=JBSWY3DPEHPK3PXP", StringComparison.Ordinal),
                "1.1.8: group path, tags, archived and a standard otpauth URI are written");
            Require(table.Rows.Single(item => item[0] == "=SUM(A1)")[6] == "Synthetic work\\/team/Nested" &&
                    table.Rows.Single(item => item[0] == "Synthetic archived")[8] == "true", "1.1.8: nested paths and archived status");

            // Round trip: the extended CSV imports into a new vault with the same supported fields.
            var (items, _) = Csv.Items(table, Csv.Detect(table.Headers).Columns);
            var copy = Path.Combine(folder, "roundtrip.kdbx");
            await using (var second = new VaultSession())
            {
                await second.CreateImportedAsync(copy, "Round trip", "synthetic password", null, true, [new ImportedVault("", "", "", items)], false);
                var back = (await second.SearchAsync("Synthetic main")).Single();
                var details = await second.DetailsAsync(back.Id);
                var groups = await second.GroupsAsync();
                Require(await second.RevealPasswordAsync(back.Id) == "p,a\"ss" && details.Notes == "Multi\nline, \"quoted\" notes" &&
                        groups.Single(group => group.Id == back.GroupId).Name == "Synthetic work/team" &&
                        VaultSession.SplitTags(back.Tags).Contains("One") && VaultSession.SplitTags(back.Tags).Contains("Two") &&
                        (await second.OneTimePasswordAsync(back.Id, "otp", DateTimeOffset.FromUnixTimeSeconds(1_700_000_000))).Code ==
                        (await session.OneTimePasswordAsync(main, "otp", DateTimeOffset.FromUnixTimeSeconds(1_700_000_000))).Code,
                    "1.1.8: password, notes, group, tags and TOTP round-trip through the extended CSV");
                Require((await second.SearchAsync("Synthetic archived", groups.Single(group => group.IsArchive).Id)).Count == 1,
                    "1.1.8: archived status round-trips (the entry is in an Archive group)");
                await second.LockAsync();
            }

            var scoped = Path.Combine(folder, "group.csv");
            summary = await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.Group, work), scoped);
            Require(summary.Entries == 1, "1.1.8: Selected group holds its own entries only");
            summary = await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.GroupAndSubgroups, work), scoped + "2");
            Require(summary.Entries == 2, "1.1.8: Selected group and subgroups");
            summary = await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.Entries, Entries: [formula]), scoped + "3");
            Require(summary.Entries == 1 && Csv.Parse(await File.ReadAllTextAsync(scoped + "3")).Rows.Single()[0] == "=SUM(A1)", "1.1.8: selected entries");

            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            var never = Path.Combine(folder, "cancelled.csv");
            try { await session.ExportCsvAsync(new CsvExportRequest(CsvProfile.Apple, CsvScope.Vault), never, cancelled.Token); }
            catch (OperationCanceledException) { }
            Require(!File.Exists(never), "1.1.8: a cancelled export leaves no file");
            await session.LockAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
}
