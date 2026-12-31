using System.Net.Http;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.1.9: exporting a group and importing a vault through VaultSession. Synthetic vaults only, no network.
internal static partial class CoreChecks
{
    private static Rich WriteRich119(string path)
    {
        Rich? ids = null;
        using var key = KdbxKey.Create(CopyPassword);
        using var vault = Vault.Create(path, "Rich synthetic", key, default, Quick, model => ids = Seed119(model));
        return ids!;
    }

    private static KdbxDocument Read119(string path, string password)
    {
        using var key = KdbxKey.Create(password);
        return KdbxFile.Open(File.ReadAllBytes(path), key);
    }

    private static string GroupText119(string path, string password, Guid? group = null)
    {
        using var model = Read119(path, password);
        return Content119(model, group is Guid id ? model.FindGroup(id)! : model.RootGroup);
    }

    private static string[] Files119(string folder) => Directory.GetFiles(folder).Select(Path.GetFileName).Order().ToArray()!;

    private static async Task Check119GroupExport()
    {
        var folder = Folder119("export");
        try
        {
            var path = Path.Combine(folder, "open.kdbx");
            var ids = WriteRich119(path);
            var (hash, expected) = (Hash(path), GroupText119(path, CopyPassword, ids.Work));
            foreach (var readOnly in new[] { false, true })
            {
                await using var session = new VaultSession();
                await session.OpenAsync(path, CopyPassword, restrictions: new SessionRestrictions(readOnly, false));
                var details = await session.GroupDetailsAsync(ids.Work);
                Require(details.CanExport && details.CanImportVault == !readOnly, "1.1.9 export: offered in a read-only session, import is not");
                var summary = await session.GroupExportSummaryAsync(ids.Work, true);
                Require(summary is { Entries: 4, Groups: 2, Archived: 1 }, "1.1.9 export: summary");
                Require((await session.GroupExportSummaryAsync(ids.Work, true)).Fingerprint == summary.Fingerprint &&
                        (await session.GroupExportSummaryAsync(ids.Work, false)).Fingerprint != summary.Fingerprint, "1.1.9 export: a fingerprint names one scope");
                var destination = Path.Combine(folder, $"exported {readOnly}.kdbx");
                Task<GroupExportResult> Export(string to) => session.ExportGroupAsync(ids.Work, true, summary.Fingerprint, to, "Exported synthetic", ExportPassword, null);

                await RefuseAsync(() => Export(destination), "authentication_required", "1.1.9 export: refused without authentication");
                Require(!await session.VerifyCredentialsAsync("wrong password", null, true), "1.1.9 export: wrong credentials are not accepted");
                await RefuseAsync(() => Export(destination), "authentication_required", "1.1.9 export: refused after wrong credentials");
                Require(await session.VerifyCredentialsAsync(CopyPassword, null, true), "1.1.9 export: authenticated");
                session.GroupCopyClock = () => Environment.TickCount64 + 121_000;
                await RefuseAsync(() => Export(destination), "authentication_required", "1.1.9 export: an old authentication is refused");
                session.GroupCopyClock = () => Environment.TickCount64;
                Require(!File.Exists(destination), "1.1.9 export: nothing was written without authentication");
                await session.VerifyCredentialsAsync(CopyPassword, null, true);
                var result = await Export(destination);
                Require(result.Path == destination && result.Copied.Entries == 4, "1.1.9 export: result");
                await RefuseAsync(() => Export(Path.Combine(folder, "second.kdbx")), "authentication_required", "1.1.9 export: one authentication allows one export");

                Require(GroupText119(destination, ExportPassword) == expected, "1.1.9 export: the new vault holds the group's content");
                using (var written = Read119(destination, ExportPassword))
                    Require(written.FormatVersion == 0x40001 && written.Name == "Exported synthetic" && written.Settings.Derivation == KdbxDerivation.Argon2id &&
                            written.Identity != ids.Work, "1.1.9 export: a new KDBX 4.1 vault with its own identity and encryption");
                try { using var _ = Read119(destination, CopyPassword); Require(false, "1.1.9 export: the open vault's password does not open the copy"); }
                catch (KdbxAuthenticationException) { }

                await session.VerifyCredentialsAsync(CopyPassword, null, true);
                var kept = Hash(destination);
                await RefuseAsync(() => Export(destination), "export_destination_exists", "1.1.9 export: an existing file is refused");
                await RefuseAsync(() => Export(path), "export_destination_exists", "1.1.9 export: the open vault's own file is refused");
                Require(Hash(destination) == kept && Hash(path) == hash, "1.1.9 export: existing files are unchanged");
                Require((await session.SearchAsync()).Count == 4 && await session.RevealPasswordAsync(ids.Login) == "secret of Login", "1.1.9 export: the open vault stays open");
                foreach (var refused in new[] { (await session.GroupsAsync()).Single(item => item.ParentId is null).Id, (await session.GroupsAsync()).Single(item => item.IsArchive).Id })
                {
                    Require(!(await session.GroupDetailsAsync(refused)).CanExport, "1.1.9 export: not offered for the top level or an archive");
                    await RefuseAsync(() => session.GroupExportSummaryAsync(refused, true), "invalid_group_source", "1.1.9 export: top level and archive refused");
                }
            }
            Require(Hash(path) == hash, "1.1.9 export: the open vault's file is unchanged");
            Require(Files119(folder).SequenceEqual(new[] { "exported False.kdbx", "exported True.kdbx", "open.kdbx" }.Order()), "1.1.9 export: no other file is left");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check119GroupExportFailures()
    {
        var folder = Folder119("exportfail");
        try
        {
            var path = Path.Combine(folder, "open.kdbx");
            var ids = WriteRich119(path);
            var destination = Path.Combine(folder, "exported.kdbx");
            var session = new VaultSession();
            await using var _ = session;
            await session.OpenAsync(path, CopyPassword);
            async Task<Task<GroupExportResult>> Start(string confirmed, CancellationToken token = default)
            {
                Require(await session.VerifyCredentialsAsync(CopyPassword, null, true), "1.1.9 export: authenticated");
                return session.ExportGroupAsync(ids.Work, true, confirmed, destination, "Exported synthetic", ExportPassword, null, token: token);
            }
            // The open vault's own saves keep its encrypted previous version next to it; an export adds nothing.
            void Nothing(string label) => Require(Files119(folder).All(name => name is "open.kdbx" or "open.kdbx.sparta080.previous.kdbx"), "1.1.9 export: no file is left after " + label + ": " + string.Join(", ", Files119(folder)));

            // Requirement 4: a change after the summary, wherever it comes from, needs a new confirmation.
            var confirmed = (await session.GroupExportSummaryAsync(ids.Work, true)).Fingerprint;
            await session.UpdateEntryAsync(new EntryEdit(ids.Peer, ids.Work, "Peer", "changed@example.test", "", "", null));
            await RefuseAsync(async () => await await Start(confirmed), "unsaved_changes", "1.1.9 export: unsaved changes refused");
            await session.CommitChangesAsync();
            await RefuseAsync(async () => await await Start(confirmed), "copy_scope_changed", "1.1.9 export: a changed entry refused");
            confirmed = (await session.GroupExportSummaryAsync(ids.Work, true)).Fingerprint;
            await session.UpdateEntryAsync(new EntryEdit(ids.Peer, ids.Work, "Peer", "changed@example.test", "", "", "a changed secret"));
            await session.CommitChangesAsync();
            await RefuseAsync(async () => await await Start(confirmed), "copy_scope_changed", "1.1.9 export: a changed password refused");
            confirmed = (await session.GroupExportSummaryAsync(ids.Work, true)).Fingerprint;
            // A change elsewhere in the vault does not matter.
            await session.UpdateEntryAsync(new EntryEdit(ids.Outside, ids.Old, "Outside", "changed@example.test", "", "", null));
            await session.CommitChangesAsync();
            Require((await session.GroupExportSummaryAsync(ids.Work, true)).Fingerprint == confirmed, "1.1.9 export: a change outside the group keeps the scope");
            Nothing("a changed scope");

            foreach (var step in new[] { "before_create", "after_copy" })
            {
                session.GroupCopyPoint = at => { if (at == step) throw new IOException("synthetic failure"); };
                await RefuseAsync(async () => await await Start(confirmed), "local_io_error", "1.1.9 export: failure reported");
                Nothing("a failure " + step);
                using var stop = new CancellationTokenSource();
                session.GroupCopyPoint = at => { if (at == step) stop.Cancel(); };
                try { await await Start(confirmed, stop.Token); Require(false, "1.1.9 export: cancelled"); }
                catch (OperationCanceledException) { }
                Nothing("a cancellation " + step);
            }
            // A lock during the export stops it, and the vault then locks.
            Task? locking = null;
            session.GroupCopyPoint = at => { if (at == "after_copy") locking = session.LockAsync(); };
            try { await await Start(confirmed); Require(false, "1.1.9 export: a lock stops the export"); }
            catch (OperationCanceledException) { }
            await locking!;
            Nothing("a lock");
            await RefuseAsync(() => session.GroupExportSummaryAsync(ids.Work, true), "vault_locked", "1.1.9 export: the vault is locked");
            session.GroupCopyPoint = null;
            // Authentication does not outlive the lock.
            await session.OpenAsync(path, CopyPassword);
            await session.VerifyCredentialsAsync(CopyPassword, null, true);
            await session.LockAsync();
            await session.OpenAsync(path, CopyPassword);
            await RefuseAsync(() => session.ExportGroupAsync(ids.Work, true, confirmed, destination, "x", ExportPassword, null), "authentication_required",
                "1.1.9 export: authentication ends with the lock");
            Nothing("a new session without authentication");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task<(VaultSession Session, string Path, Guid Root, Guid Target)> OpenTarget119(string folder)
    {
        var session = new VaultSession();
        var path = Path.Combine(folder, "target.kdbx");
        var root = (await session.CreateAsync(path, "Target synthetic", "synthetic target password")).RootGroup;
        var target = await session.CreateGroupAsync(root, "Destination");
        await session.UpdateEntryAsync(new EntryEdit(null, target, "Peer", "peer@example.test", "https://peer.example.test/other", "", "mine"));
        await session.CommitChangesAsync();
        return (session, path, root, target);
    }

    private static async Task Check119VaultImport()
    {
        var folder = Folder119("import");
        try
        {
            var source = Path.Combine(folder, "source.kdbx");
            var ids = WriteRich119(source);
            var (hash, stamp) = (Hash(source), File.GetLastWriteTimeUtc(source));
            var (session, path, _, target) = await OpenTarget119(folder);
            await using var _2 = session;
            await RefuseAsync(() => session.OpenVaultToImportAsync(source, "wrong password", null, true, target, false), "incorrect_database_credentials",
                "1.1.9 import: wrong credentials");
            await RefuseAsync(() => session.VaultImportSummaryAsync(target, false), "import_source_closed", "1.1.9 import: a failed opening holds nothing");
            await RefuseAsync(() => session.OpenVaultToImportAsync(path, "synthetic target password", null, true, target, false), "import_open_vault",
                "1.1.9 import: the open vault is not a source");
            var without = await session.OpenVaultToImportAsync(source, CopyPassword, null, true, target, false);
            Require(without is { Entries: 4, Archived: 1, ArchivedIncluded: false, PossibleDuplicates: 1, SameVault: false, SourceName: "Rich synthetic", GroupName: "Rich synthetic" },
                "1.1.9 import: summary without archived entries: " + without);
            var groups = new List<Guid>();
            foreach (var expectedName in new[] { "Rich synthetic", "Rich synthetic (2)" })
            {
                var with = await session.OpenVaultToImportAsync(source, CopyPassword, null, true, target, true);
                var snapshots = (await session.RecoveryAsync()).Count(item => item.Origin == VaultSession.ImportSnapshotRole);
                var result = await session.ImportVaultAsync(target, true, with.Fingerprint);
                groups.Add(result.Group);
                Require(result is { Copied: { Entries: 5, Groups: 4 }, Save.Changed: true, Duplicates.Count: >= 1 } && result.Copied.GroupName == expectedName, "1.1.9 import: result " + result.Copied);
                Require((await session.GroupsAsync()).Single(item => item.Id == result.Group) is { } added && added.ParentId == target && added.Name == expectedName,
                    "1.1.9 import: one new subgroup of the destination");
                Require((await session.RecoveryAsync()).Count(item => item.Origin == VaultSession.ImportSnapshotRole) > snapshots, "1.1.9 import: a snapshot is kept first");
                foreach (var pair in result.Duplicates)
                    Require((await session.DetailsAsync(pair.Imported)).Summary.Title == "Peer" && (await session.DetailsAsync(pair.Existing)).Summary.Title == "Peer" ||
                            expectedName.EndsWith(')'), "1.1.9 import: duplicates name the pair, with titles unchanged");
                await RefuseAsync(() => session.VaultImportSummaryAsync(target, true), "import_source_closed", "1.1.9 import: the source is closed afterwards");
            }
            Require(Hash(source) == hash && File.GetLastWriteTimeUtc(source) == stamp, "1.1.9 import: the source file is unchanged");
            await session.LockAsync();
            var expected = GroupText119(source, CopyPassword);
            foreach (var group in groups) Require(GroupText119(path, "synthetic target password", group) == expected, "1.1.9 import: the group holds the vault's content");
            using (var written = Read119(path, "synthetic target password"))
                Require(written.Entries().Count == 11 && Content119(written, written.FindGroup(target)!).Contains("protected mine"), "1.1.9 import: existing entries are unchanged");

            // A vault called Archive must not archive what it holds, and a copy of the open vault is announced.
            var named = Path.Combine(folder, "archive.kdbx");
            using (var key = KdbxKey.Create(CopyPassword))
            using (Vault.Create(named, "Archive", key, default, Quick, model => Seed119(model))) { }
            File.Copy(path, Path.Combine(folder, "copy.kdbx"));
            await session.OpenAsync(path, "synthetic target password");
            Require((await session.OpenVaultToImportAsync(named, CopyPassword, null, true, target, false)).GroupName == "Archive (imported)", "1.1.9 import: a vault called Archive");
            Require((await session.OpenVaultToImportAsync(Path.Combine(folder, "copy.kdbx"), "synthetic target password", null, true, target, false)).SameVault, "1.1.9 import: a copy of the open vault");
            await session.CloseVaultToImportAsync();
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check119VaultImportFailures()
    {
        var folder = Folder119("importfail");
        try
        {
            var source = Path.Combine(folder, "source.kdbx");
            WriteRich119(source);
            var (session, path, root, target) = await OpenTarget119(folder);
            await using var _ = session;
            var hash = Hash(path);
            Task<GroupCopySummary> Open(Guid? into = null) => session.OpenVaultToImportAsync(source, CopyPassword, null, true, into ?? target, false);
            async Task Unchanged(string label)
            {
                Require(Hash(path) == hash && !await session.HasUnsaved119() && (await session.SearchAsync()).Count == 1 && (await session.GroupsAsync()).Count == 2,
                    "1.1.9 import: vault and file unchanged after " + label);
            }

            foreach (var step in new[] { "after_copy", "before_save" })
            {
                var confirmed = (await Open()).Fingerprint;
                session.ImportFailurePoint = at => { if (at == step) throw new IOException("synthetic failure"); };
                await RefuseAsync(() => session.ImportVaultAsync(target, false, confirmed), "local_io_error", "1.1.9 import: failure reported");
                await Unchanged("a failure " + step);
                using var stop = new CancellationTokenSource();
                session.ImportFailurePoint = at => { if (at == step) stop.Cancel(); };
                try { await session.ImportVaultAsync(target, false, confirmed, stop.Token); Require(false, "1.1.9 import: cancelled"); }
                catch (OperationCanceledException) { }
                await Unchanged("a cancellation " + step);
            }
            session.ImportFailurePoint = null;

            // Requirement 4: the file, or what the summary said about the open vault, changed while the summary was shown.
            var shown = (await Open()).Fingerprint;
            await RefuseAsync(() => session.ImportVaultAsync(target, true, shown), "copy_scope_changed", "1.1.9 import: other choices than confirmed");
            using (var editor = new VaultSession119(await Reopen(source)))
            {
                var peer = (await editor.Session.SearchAsync("Peer")).First(entry => entry.Title == "Peer");
                await editor.Session.UpdateEntryAsync(new EntryEdit(peer.Id, peer.GroupId, "Peer", "edited@example.test", "", "", null));
                await editor.Session.CommitChangesAsync();
                await editor.Session.LockAsync();
            }
            await RefuseAsync(() => session.ImportVaultAsync(target, false, shown), "copy_scope_changed", "1.1.9 import: a changed file");
            await Unchanged("a changed file");
            var again = await session.VaultImportSummaryAsync(target, false);
            Require(again.Fingerprint != shown && again.PossibleDuplicates == 0, "1.1.9 import: the new summary reads the changed file");
            File.Move(source, source + ".moved");
            await RefuseAsync(() => session.ImportVaultAsync(target, false, again.Fingerprint), "local_file_missing", "1.1.9 import: a removed file");
            File.Move(source + ".moved", source);
            await Unchanged("a removed file");

            // Destinations: not an archive, the recycle bin or the templates group.
            await Open();
            var entry = (await session.SearchAsync()).Single();
            await session.ArchiveEntryAsync(entry.Id);
            await session.CommitChangesAsync();
            var archive = (await session.GroupsAsync()).Single(group => group.IsArchive).Id;
            Require(!(await session.GroupDetailsAsync(archive)).CanImportVault && (await session.GroupDetailsAsync(root)).CanImportVault, "1.1.9 import: where it is offered");
            await RefuseAsync(() => session.VaultImportSummaryAsync(archive, false), "invalid_group_target", "1.1.9 import: into an archive refused");

            // A lock during the import: nothing is added, and the source is closed with the vault.
            var before = Hash(path);
            var last = (await Open(root)).Fingerprint;
            Task? locking = null;
            session.ImportFailurePoint = at => { if (at == "after_copy") locking = session.LockAsync(); };
            try { await session.ImportVaultAsync(root, false, last); Require(false, "1.1.9 import: a lock stops the import"); }
            catch (OperationCanceledException) { }
            await locking!;
            session.ImportFailurePoint = null;
            Require(Hash(path) == before, "1.1.9 import: the file is unchanged after a lock");
            await session.OpenAsync(path, "synthetic target password");
            await RefuseAsync(() => session.VaultImportSummaryAsync(root, false), "import_source_closed", "1.1.9 import: a lock closes the source");
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic target password", restrictions: new SessionRestrictions(true, false));
            await RefuseAsync(() => Open(root), "session_read_only", "1.1.9 import: refused in a read-only session");
        }
        finally { Directory.Delete(folder, recursive: true); }

        static async Task<VaultSession> Reopen(string path)
        {
            var session = new VaultSession();
            await session.OpenAsync(path, CopyPassword);
            return session;
        }
    }

    /// <summary>Two devices: one imports a vault while the other changed an entry. One upload, no review, the same content on both.</summary>
    private static async Task Check119Synchronization()
    {
        var folder = Folder119("sync");
        try
        {
            using var seed = KdbxDocument.Create("Disposable group copy sync", Quick);
            var (mine, theirs) = (Add(seed, "Synthetic mine"), Add(seed, "Synthetic theirs"));
            using var key = Key();
            var shared = Save(seed, key);
            using var changed = seed.Clone();
            var edited = changed.FindEntry(theirs)!;
            edited.Add(new XElement("History", new XElement(edited)));
            KdbxDocument.SetField(edited, "UserName", "changed on the other device", false);
            edited.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddSeconds(30)));
            using var mock = new DavFixture(Save(changed, key).Bytes);
            using var client = new HttpClient(mock, disposeHandler: false);
            using var source = RichModel(out var ids);
            var expected = Content119(source, source.RootGroup);

            async Task<SyncResult> Synchronize(string device, Action<Vault>? change)
            {
                var path = Path.Combine(folder, device + ".kdbx");
                var state = Path.Combine(folder, "state " + device);
                if (!File.Exists(path)) File.WriteAllBytes(path, shared.Bytes);
                using var vault = Vault.Open(path, Key(), default);
                if (!Directory.Exists(state))
                    Require(new VerifiedBaseline(path, Remote, vault.Identity, state, null).Commit(shared, shared, WriteProtection.None, "fixture"), "1.1.9 sync: baseline");
                change?.Invoke(vault);
                var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = state, Delay = (_, _) => Task.CompletedTask };
                return (await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result;
            }

            var imported = Guid.Empty;
            var first = await Synchronize("first", vault =>
            {
                using var copy = vault.PrepareVaultImport(source, vault.Document.Identity, true, default);
                vault.ApplyVaultImport(copy, vault.Document.Identity);
                imported = KdbxDocument.Id(copy.Group);
                vault.Save();
            });
            Require(first != SyncResult.ReviewRequired && mock.VaultPuts == 1, $"1.1.9 sync: one upload without review ({first}, PUTs {mock.VaultPuts})");
            var second = await Synchronize("second", null);
            var again = await Synchronize("first", null);
            Require(second != SyncResult.ReviewRequired && again != SyncResult.ReviewRequired && mock.VaultPuts == 1,
                $"1.1.9 sync: the other device receives it without another upload ({second}, {again}, PUTs {mock.VaultPuts})");
            foreach (var device in new[] { "first", "second" })
            {
                using var vault = Vault.Open(Path.Combine(folder, device + ".kdbx"), Key(), default);
                Require(Content119(vault.Document, vault.Document.FindGroup(imported)!) == expected &&
                        KdbxDocument.Field(vault.Document.FindEntry(theirs)!, "UserName") == "changed on the other device" &&
                        vault.Document.FindEntry(mine) is not null, "1.1.9 sync: both devices hold the imported content and the other change: " + device);
            }
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private sealed record VaultSession119(VaultSession Session) : IDisposable
    {
        public void Dispose() => Session.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    // A commit without changes returns "unchanged"; a partial import left in memory would be saved by it.
    private static async Task<bool> HasUnsaved119(this VaultSession session) => (await session.CommitChangesAsync("check")).Changed;
}
