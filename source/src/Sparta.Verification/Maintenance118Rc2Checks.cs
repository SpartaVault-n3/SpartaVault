using System.Net.Http;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;

// Sparta Vault 1.1.8 RC2: tag comparison, restricted recovery, plaintext export safety and one-time password input.
// Synthetic vaults only; WebDAV is an in-memory handler.
internal static partial class CoreChecks
{
    private static async Task Maintenance118Rc2()
    {
        Check118TagSemantics();
        Console.WriteLine("PASS 1.1.8 RC2: tags compare as a set; six tag-only pairs need no review; stored tags are not rewritten.");
        Check118TagChanges();
        Console.WriteLine("PASS 1.1.8 RC2: tag additions and removals synchronize; competing tag, password, notes, TOTP, attachment and history changes stay conflicts.");
        await Check118TagWebDav();
        Console.WriteLine("PASS 1.1.8 RC2: a tag representation difference sends no PUT, also repeated and after reopening.");
        await Check118FavoriteColon();
        Console.WriteLine("PASS 1.1.8 RC2: toggling Favorite keeps a tag with a colon whole.");
        await Check118RestrictedRecovery();
        Console.WriteLine("PASS 1.1.8 RC2: recovery of a missing or corrupted managed copy: zero requests and no change under read-only, local-only and both.");
        await Check118StaleRestrictions();
        Console.WriteLine("PASS 1.1.8 RC2: failed and cancelled opens leave no restriction for the next open.");
        await Check118ExportSafety();
        Console.WriteLine("PASS 1.1.8 RC2: export creates new files only; write failure, cancellation and lock during writing remove only Sparta's file.");
        Check118TotpInput();
        Console.WriteLine("PASS 1.1.8 RC2: one-time password input accepts keys and links and names a verification code entered by mistake.");
    }

    private static void SetTags(KdbxDocument vault, Guid id, string? tags) => vault.FindEntry(id)!.SetElementValue("Tags", tags);
    private static string? TagsOf(KdbxDocument vault, Guid id) => (string?)vault.FindEntry(id)!.Element("Tags");

    private static void Check118TagSemantics()
    {
        Require(VaultTags.Same("work;home;area:one;imported", "area:one,home,imported,work"), "1.1.8 RC2: order and separators");
        Require(VaultTags.Same(" work ; home;", "home,work,work"), "1.1.8 RC2: spaces, empty parts and repeated tags");
        Require(VaultTags.Same(null, "") && VaultTags.Same("", " ; , "), "1.1.8 RC2: absent and empty");
        Require(!VaultTags.Same("home", "Home") && !VaultTags.Same("area:one", "area;one") && !VaultTags.Same("a", "a;imported") &&
            !VaultTags.Same("a;Favorite", "a"), "1.1.8 RC2: case, colon, imported and Favorite are meaningful");

        // Reproduction of the reported pattern: six entries, same times and history counts, only the tag text differs.
        using var local = KdbxDocument.Create("Disposable tag representation", Quick);
        var pairs = new (string? Local, string? Remote)[]
        {
            ("work;home;area:one;imported", "area:one,home,imported,work"), ("imported;1Password Login", "1Password Login,imported"),
            ("b; a", "a;b"), ("x;x;y", "y,x"), ("", null), ("Favorite;imported", "imported;Favorite;")
        };
        var ids = pairs.Select((_, index) => Add(local, $"Synthetic tagged {index}")).ToArray();
        using var remote = local.Clone();
        for (var index = 0; index < ids.Length; index++)
        {
            SetTags(local, ids[index], pairs[index].Local);
            SetTags(remote, ids[index], pairs[index].Remote);
        }
        // The same representation difference on a group and inside history.
        local.RootGroup.SetElementValue("Tags", "g1;g2");
        remote.RootGroup.SetElementValue("Tags", "g2,g1");
        foreach (var (vault, tags) in new[] { (local, "one;two"), (remote, "two,one") })
        {
            var revision = new XElement(vault.FindEntry(ids[0])!);
            revision.SetElementValue("Tags", tags);
            revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddMinutes(-5)));
            vault.FindEntry(ids[0])!.Add(new XElement("History", revision));
        }
        var now = At.AddMinutes(1);
        Require(Reconciler.TwoInputEquivalent(local, remote), "1.1.8 RC2: representation alone is not a difference");
        foreach (var id in ids)
        {
            var (one, two) = (Reconciler.Index(local)[id], Reconciler.Index(remote)[id]);
            Require(Reconciler.R3DifferingFields(one, two).Count == 0 && !Reconciler.DifferingFields(one, two).Any(),
                "1.1.8 RC2: review and Recovery Center name no difference");
        }
        foreach (var verified in new[] { false, true })
        {
            using var merged = Reconciler.MergeTwoInputs(local, remote, now, localPreviouslyVerified: verified);
            Reconciler.VerifyTwoInputs(local, remote, merged, now, localPreviouslyVerified: verified);
            Require(ids.All(id => TagsOf(merged, id) == TagsOf(local, id) || TagsOf(merged, id) == TagsOf(remote, id)),
                "1.1.8 RC2: a stored tag text is kept as one side wrote it");
            Require(HistoryOf(merged, ids[0]) == 1, "1.1.8 RC2: history is not doubled by a tag representation");
        }
        using var key = Key();
        using var saved = KdbxFile.Open(KdbxFile.Save(local, key), key);
        Require(TagsOf(saved, ids[0]) == pairs[0].Local, "1.1.8 RC2: saving does not normalize tags");
    }

    private static void Check118TagChanges()
    {
        using var seed = KdbxDocument.Create("Disposable tag changes", Quick);
        var id = Add(seed, "Synthetic tagged");
        SetTags(seed, id, "work;home");
        var now = At.AddMinutes(1);

        // One side adds or removes a tag later (with its history): that side wins, and nothing is put back.
        void Newer(string? tags, bool changedLocally)
        {
            using var changed = seed.Clone();
            var entry = changed.FindEntry(id)!;
            var previous = new XElement(entry);
            entry.Add(new XElement("History", previous));
            entry.SetElementValue("Tags", tags);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddSeconds(30)));
            using var other = seed.Clone();
            SetTags(other, id, "home,work");   // The other side only rewrote the text.
            using var merged = changedLocally
                ? Reconciler.MergeTwoInputs(changed, other, now, remotePreviouslyVerified: true)
                : Reconciler.MergeTwoInputs(other, changed, now, localPreviouslyVerified: true);
            Require(VaultTags.Same(TagsOf(merged, id), tags), "1.1.8 RC2: a tag change synchronizes without a union: " + tags);
        }
        foreach (var locally in new[] { true, false })
            foreach (var tags in new[] { "work;home;imported", "work", "work;home;Favorite", null })
                Newer(tags, locally);

        void Conflict(string label, Action<XElement> one, Action<XElement> two)
        {
            using var left = seed.Clone();
            using var right = seed.Clone();
            one(left.FindEntry(id)!);
            two(right.FindEntry(id)!);
            Refuse114(() => Reconciler.MergeTwoInputs(left, right, now).Dispose(), "competing_substantive_changes", label);
        }
        void None(XElement entry) => entry.SetElementValue("Tags", "home,work");
        Conflict("competing tags", entry => entry.SetElementValue("Tags", "work;one"), entry => entry.SetElementValue("Tags", "work;two"));
        Conflict("tag removed on one side, same time", entry => entry.SetElementValue("Tags", "work"), None);
        Conflict("imported tag", entry => entry.SetElementValue("Tags", "work;home;imported"), None);
        Conflict("Favorite", entry => entry.SetElementValue("Tags", "work;home;Favorite"), None);
        Conflict("letter case", entry => entry.SetElementValue("Tags", "Work;home"), None);
        Conflict("password", entry => KdbxDocument.SetField(entry, "Password", "synthetic other", true), None);
        Conflict("notes", entry => KdbxDocument.SetField(entry, "Notes", "synthetic other", false), None);
        Conflict("one-time password", entry => KdbxDocument.SetField(entry, "otp", "JBSWY3DPEHPK3PXP", true), None);

        // An attachment and a history difference are still seen beside a rewritten tag text.
        using (var attached = seed.Clone())
        {
            attached.Binaries.Add([1, 2, 3]);
            attached.FindEntry(id)!.Add(new XElement("Binary", new XElement("Key", "a.txt"), new XElement("Value", new XAttribute("Ref", attached.Binaries.Count - 1))));
            using var plain = seed.Clone();
            None(plain.FindEntry(id)!);
            Require(!Reconciler.TwoInputEquivalent(attached, plain), "1.1.8 RC2: an attachment difference is detected");
            Refuse114(() => Reconciler.MergeTwoInputs(attached, plain, now).Dispose(), "competing_substantive_changes", "attachment");
        }
        using (var withHistory = seed.Clone())
        {
            var revision = new XElement(withHistory.FindEntry(id)!);
            KdbxDocument.SetField(revision, "Password", "synthetic earlier", true);
            revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddMinutes(-5)));
            withHistory.FindEntry(id)!.Add(new XElement("History", revision));
            using var plain = seed.Clone();
            None(plain.FindEntry(id)!);
            Require(Reconciler.R3DifferingFields(Reconciler.Index(withHistory)[id], Reconciler.Index(plain)[id]).SequenceEqual([ConflictDifferences.EntryHistory]),
                "1.1.8 RC2: a history difference is still named");
        }
    }

    private static async Task Check118TagWebDav()
    {
        var folder = Folder118("tagsync");
        try
        {
            using var seed = KdbxDocument.Create("Disposable tag sync", Quick);
            var id = Add(seed, "Synthetic tagged");
            SetTags(seed, id, "work;home;area:one;imported");
            using var rewritten = seed.Clone();
            SetTags(rewritten, id, "area:one,home,imported,work");
            using var key = Key();
            var (local, remote) = (Save(seed, key), Save(rewritten, key));
            // With and without a verified generation on this computer, over the lifetime of two sessions.
            foreach (var verified in new[] { true, false })
            {
                var path = Path.Combine(folder, $"tags-{verified}.kdbx");
                var state = Path.Combine(folder, $"state-{verified}");
                File.WriteAllBytes(path, local.Bytes);
                if (verified)
                    using (var vault = Vault.Open(path, Key(), default))
                        Require(new VerifiedBaseline(path, Remote, vault.Identity, state, null).Commit(local, local, WriteProtection.None, "fixture"), "1.1.8 RC2: baseline");
                using var mock = new DavFixture(remote.Bytes);
                using var client = new HttpClient(mock, disposeHandler: false);
                var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = state, Delay = (_, _) => Task.CompletedTask };
                var results = new List<SyncResult>();
                for (var open = 0; open < 2; open++)
                {
                    using var vault = Vault.Open(path, Key(), default);
                    for (var run = 0; run < 2; run++) results.Add((await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result);
                }
                Require(mock.VaultPuts == 0 && !results.Contains(SyncResult.ReviewRequired) && !results.Contains(SyncResult.RemoteChanged),
                    $"1.1.8 RC2: tag representation synchronizes without review or PUT (verified {verified}: {string.Join(",", results)}, PUTs {mock.VaultPuts})");
            }
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118FavoriteColon()
    {
        var folder = Folder118("favorite");
        try
        {
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(Path.Combine(folder, "favorite.kdbx"), "Favorite 1.1.8 synthetic", "synthetic password")).RootGroup;
            var id = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic", "", "", "", "x", "area:one;work"));
            await session.ToggleFavoriteAsync(id);
            var on = VaultSession.SplitTags((await session.DetailsAsync(id)).Summary.Tags);
            await session.ToggleFavoriteAsync(id);
            var off = VaultSession.SplitTags((await session.DetailsAsync(id)).Summary.Tags);
            Require(on.ToHashSet().SetEquals(["area:one", "work", "Favorite"]) && off.ToHashSet().SetEquals(["area:one", "work"]),
                "1.1.8 RC2: Favorite on and off keeps the other tags");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118RestrictedRecovery()
    {
        var folder = Folder118("recovery");
        try
        {
            const string password = "Synthetic recovery password";
            using var key = KdbxKey.Create(password);
            using var seed = KdbxDocument.Create("Disposable restricted recovery", Quick);
            Add(seed, "Synthetic entry");
            var initial = Save(seed, key);
            foreach (var missing in new[] { true, false })
            {
                var area = Directory.CreateDirectory(Path.Combine(folder, missing ? "missing" : "corrupted")).FullName;
                var source = Path.Combine(area, "source.kdbx");
                Vault.SaveEncryptedCopy(source, initial);
                var profiles = new ProfileStore(Path.Combine(area, "profiles.json"));
                var credentials = new MemoryCredentials();
                var manager = new ManagedVaults(() => Directory.CreateDirectory(Path.Combine(area, "managed")).FullName, credentials);
                var keys = new ManagedKeys(() => Path.Combine(area, "keyfiles"), credentials, _ => { });
                var profile = profiles.Save(new(Guid.NewGuid(), "Disposable restricted recovery", source, Remote.AbsoluteUri, "test"));
                await using var session = new VaultSession();
                Task Open(SessionRestrictions? restrictions = null) =>
                    session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default, restrictions);
                await Open();
                await session.LockAsync();
                profile = profiles.List().Single(item => item.Id == profile.Id);
                // The next open rotates the local key and records the vault's identity beside the copy; without that record
                // a server copy cannot replace a damaged one.
                await Open();
                await session.LockAsync();
                Require(profile.ManagedVaultDirectory is not null, "1.1.8 RC2: the WebDAV profile has a managed local copy");
                using var server = new DavFixture(initial.Bytes);
                // Downloaded in a normal open, so the restricted calls below have a server copy they could misuse.
                var download = await session.DownloadRemoteAsync(Remote.AbsoluteUri, "test", "synthetic", default, server);

                if (missing) File.Delete(profile.VaultPath);
                else
                {
                    var damaged = File.ReadAllBytes(profile.VaultPath);
                    for (var index = damaged.Length / 2; index < damaged.Length / 2 + 64; index++) damaged[index] ^= 0x5A;
                    File.WriteAllBytes(profile.VaultPath, damaged);
                }
                Dictionary<string, string> Files() => Directory.GetFiles(Path.Combine(area, "managed"), "*", SearchOption.AllDirectories)
                    .Where(file => !file.EndsWith(".lock", StringComparison.OrdinalIgnoreCase)).ToDictionary(file => file, Hash);
                async Task Fails(Func<Task> action, string? code, string label)
                {
                    try { await action(); }
                    catch (VaultOperationException error) when (code is null || error.Code == code) { return; }
                    throw new InvalidOperationException("Core regression: 1.1.8 RC2: expected a refusal: " + label);
                }
                await Fails(() => Open(), null, "the unusable local copy does not open");
                var before = Files();
                var requests = server.Requests;
                foreach (var chosen in new SessionRestrictions[] { new(true, false), new(false, true), new(true, true) })
                {
                    var code = chosen.ReadOnly ? "session_read_only" : "session_local_only";
                    await Fails(() => Open(chosen), null, "restricted open");
                    Require(!session.Restrictions.Any, "1.1.8 RC2: a failed restricted open leaves nothing behind");
                    await Fails(() => session.DownloadRemoteAsync(Remote.AbsoluteUri, "test", "synthetic", default, server, chosen),
                        chosen.LocalOnly ? "session_local_only" : "session_read_only", "restricted download");
                    await Fails(() => session.RecoverManagedProfileAsync(profiles, profile, manager, password, null, true, null, download, default,
                        requireMissing: missing, restrictions: chosen), code, "restricted recovery");
                    Require(server.Requests == requests, "1.1.8 RC2: zero WebDAV requests while restricted");
                    var after = Files();
                    Require(after.Count == before.Count && after.All(pair => before.GetValueOrDefault(pair.Key) == pair.Value),
                        "1.1.8 RC2: no local file is created, removed or changed while restricted");
                    Require(!session.Restrictions.Any, "1.1.8 RC2: no stale restriction after a refused recovery");
                }
                // The explicit normal open recovers.
                var recovered = await session.RecoverManagedProfileAsync(profiles, profile, manager, password, null, true, null, download, default, requireMissing: missing);
                Require(recovered.CanEdit && EntryCount(session) == 1 && !session.Restrictions.Any, "1.1.8 RC2: a normal open recovers the vault");
                await session.LockAsync();
            }

            // An open vault: the two WebDAV paths outside ordinary synchronization are refused as well.
            await using var open = new VaultSession();
            var path = Path.Combine(folder, "open.kdbx");
            Vault.SaveEncryptedCopy(path, initial);
            using var counting = new CountingHandler();
            var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic", SyncMode.Intelligent);
            foreach (var chosen in new SessionRestrictions[] { new(true, false), new(false, true), new(true, true) })
            {
                await open.OpenAsync(path, password, restrictions: chosen);
                var code = chosen.LocalOnly ? "session_local_only" : "session_read_only";
                await RefuseAsync(() => open.VerifyRestoredServerAsync(request, transport: counting), code, "1.1.8 RC2: restore verification refused");
                await RefuseAsync(() => open.VerifyConditionalWritesAsync(request, transport: counting), code, "1.1.8 RC2: condition check refused");
                await open.LockAsync();
            }
            Require(counting.Requests == 0, "1.1.8 RC2: zero requests from an open restricted vault");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static int EntryCount(VaultSession session) => session.SearchAsync().GetAwaiter().GetResult().Count;

    private static async Task Check118StaleRestrictions()
    {
        var folder = Folder118("stale");
        try
        {
            var path = Path.Combine(folder, "stale.kdbx");
            await using var session = new VaultSession();
            await session.CreateAsync(path, "Stale 1.1.8 synthetic", "synthetic password");
            await session.LockAsync();
            await RefuseAsync(() => session.OpenAsync(path, "wrong password", restrictions: new SessionRestrictions(true, true)), "incorrect_database_credentials", "1.1.8 RC2: wrong password");
            Require(!session.Restrictions.Any, "1.1.8 RC2: a failed open drops its restriction");
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try { await session.OpenAsync(path, "synthetic password", cancellationToken: cancelled.Token, restrictions: new SessionRestrictions(true, true)); }
            catch (OperationCanceledException) { }
            Require(!session.Restrictions.Any, "1.1.8 RC2: a cancelled open drops its restriction");
            await session.OpenAsync(path, "synthetic password");
            Require(!session.Restrictions.Any && await session.CanModifyAsync(), "1.1.8 RC2: the next normal open is unrestricted");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118ExportSafety()
    {
        var folder = Folder118("exportsafety");
        try
        {
            var path = Path.Combine(folder, "export.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Export safety 1.1.8 synthetic", "synthetic password")).RootGroup;
            // Several 64 KiB blocks, so an export is really in progress when it is stopped.
            var notes = new string('n', 30_000);
            await session.ImportIntoAsync([new ImportedVault("", "Synthetic", "", Enumerable.Range(0, 12).Select(index =>
                new ImportedItem { Title = $"Synthetic {index}", Notes = notes }).ToArray())], false);
            await session.CommitChangesAsync();
            var request = new CsvExportRequest(CsvProfile.Extended, CsvScope.Vault);
            string[] Left() => Directory.GetFiles(folder, "*.csv");

            // A destination that appears after the user chose it (during reauthentication) is refused, byte for byte unchanged.
            var appeared = Path.Combine(folder, "appeared.csv");
            await File.WriteAllTextAsync(appeared, "synthetic existing file");
            var stamp = File.GetLastWriteTimeUtc(appeared);
            await RefuseAsync(() => session.ExportCsvAsync(request, appeared), "export_destination_exists", "1.1.8 RC2: existing destination");
            using (var cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel();
                try { await session.ExportCsvAsync(request, appeared, cancelled.Token); } catch (OperationCanceledException) { }
            }
            Require(await File.ReadAllTextAsync(appeared) == "synthetic existing file" && File.GetLastWriteTimeUtc(appeared) == stamp,
                "1.1.8 RC2: an existing file is never truncated, changed or deleted");
            var empty = Path.Combine(folder, "empty.csv");
            File.WriteAllBytes(empty, []);
            await RefuseAsync(() => session.ExportCsvAsync(request, empty), "export_destination_exists", "1.1.8 RC2: an empty existing file");
            Directory.CreateDirectory(Path.Combine(folder, "folder"));
            await RefuseAsync(() => session.ExportCsvAsync(request, Path.Combine(folder, "folder")), "export_destination_exists", "1.1.8 RC2: a folder");
            Require(File.Exists(empty) && Directory.Exists(Path.Combine(folder, "folder")), "1.1.8 RC2: they stay");

            // A write that fails part-way.
            var target = Path.Combine(folder, "target.csv");
            session.ExportWritePoint = offset => { if (offset >= 128 * 1024) throw new IOException("Synthetic disk full"); };
            try { await session.ExportCsvAsync(request, target); throw new InvalidOperationException("Core regression: 1.1.8 RC2: injected failure"); }
            catch (VaultOperationException) { }
            Require(!File.Exists(target) && Left().Length == 2, "1.1.8 RC2: a failed export leaves no file and no other file is touched");

            // Fail closed: when Windows refuses to mark the new file for deletion, no decrypted byte is written.
            var writes = 0;
            var marks = 0;
            session.ExportWritePoint = _ => writes++;
            session.ExportDeletionMark = (_, _) => { marks++; return false; };
            await RefuseAsync(() => session.ExportCsvAsync(request, target), "export_destination_unprotected", "1.1.8: unprotected destination");
            Require(writes == 0 && marks == 2 && new FileInfo(target) is { Exists: true, Length: 0 },
                "1.1.8: an export that cannot be protected is refused before the first write; only an empty file can remain");
            await RefuseAsync(() => session.ExportCsvAsync(request, target), "export_destination_exists", "1.1.8: that empty file is not reused");
            File.Delete(target);
            // A protected file whose protection cannot be lifted at the end: refused, and Windows removes it.
            session.ExportDeletionMark = (handle, delete) => delete && PlaintextExportFile.Mark(handle, true);
            try { await session.ExportCsvAsync(request, target); throw new InvalidOperationException("Core regression: 1.1.8: kept without confirmation"); }
            catch (VaultOperationException) { }
            session.ExportDeletionMark = null;
            Require(writes > 1 && !File.Exists(target) && Left().Length == 2, "1.1.8: an export that cannot be completed leaves no file");

            // Stopped while writing: by the caller, by the lock (manual, automatic and Windows lock share it) and by disposal.
            async Task Interrupt(string label, Func<CancellationTokenSource, Task> stop)
            {
                using var reached = new ManualResetEventSlim();
                using var resume = new ManualResetEventSlim();
                using var source = new CancellationTokenSource();
                var blocks = 0;
                session.ExportWritePoint = offset =>
                {
                    blocks++;
                    if (offset != 128 * 1024) return;
                    reached.Set();
                    resume.Wait(TimeSpan.FromSeconds(20));
                };
                var export = session.ExportCsvAsync(request, target, source.Token);
                Require(await Task.Run(() => reached.Wait(TimeSpan.FromSeconds(20))), "1.1.8 RC2: export in progress: " + label);
                var stopping = stop(source);
                resume.Set();
                var ended = false;
                try { await export; } catch (OperationCanceledException) { ended = true; }
                await stopping;
                Require(ended && blocks == 3 && !File.Exists(target) && Left().Length == 2, "1.1.8 RC2: export stopped at once, partial file removed: " + label);
            }
            await Interrupt("cancelled", source => { source.Cancel(); return Task.CompletedTask; });
            await Interrupt("lock request", _ => { session.CancelPlaintextExport(); return Task.CompletedTask; });
            await Interrupt("vault locked", _ => session.LockAsync());
            session.ExportWritePoint = null;
            await RefuseAsync(() => session.ExportCsvAsync(request, target), "vault_locked", "1.1.8 RC2: no export after the lock");
            Require(!File.Exists(target), "1.1.8 RC2: nothing is written after the lock");

            // An earlier cancellation does not affect the next export, and a completed file stays.
            await session.OpenAsync(path, "synthetic password");
            var summary = await session.ExportCsvAsync(request, target);
            Require(summary.Entries == 12 && Csv.Parse(await File.ReadAllTextAsync(target)).Rows.Count == 12, "1.1.8 RC2: a complete export is kept");

            // The Apple summary counts what that format cannot hold.
            var group = await session.CreateSubgroupAsync(root, "Synthetic group");
            var full = await session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic grouped", "", "", "", "x", "one;two"));
            await session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic grouped only", "", "", "", "x"));
            var apple = await session.CsvExportSummaryAsync(new(CsvProfile.Apple, CsvScope.Vault));
            var extended = await session.CsvExportSummaryAsync(new(CsvProfile.Extended, CsvScope.Vault));
            // The twelve imported entries carry the tag "imported".
            Require(apple is { Entries: 14, EntriesWithGroups: 2, EntriesWithTags: 13 } && extended.EntriesWithGroups == 2 && extended.EntriesWithTags == 13,
                $"1.1.8 RC2: group and tag counts (groups {apple.EntriesWithGroups}, tags {apple.EntriesWithTags})");
            var single = await session.CsvExportSummaryAsync(new(CsvProfile.Apple, CsvScope.Entries, Entries: [full]));
            Require(single is { Entries: 1, EntriesWithGroups: 1, EntriesWithTags: 1, EntriesWithExpiry: 0, EntriesWithMoreTotp: 0 }, "1.1.8 RC2: counts follow the scope");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static void Check118TotpInput()
    {
        Require(VaultSession.OneTimePasswordProblem("JBSW Y3DP EHPK 3PXP") is null &&
            VaultSession.OneTimePasswordProblem("otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP") is null, "1.1.8 RC2: key and link accepted");
        foreach (var code in new[] { "123456", "234567", "234 567", "23456723" })
            Require(VaultSession.OneTimePasswordProblem(code)?.Contains("verification code", StringComparison.Ordinal) == true, "1.1.8 RC2: a current code is named");
        foreach (var bad in new[] { "", "not a key!", "otpauth://totp/Synthetic" })
            Require(VaultSession.OneTimePasswordProblem(bad) is { } message && (bad.Length == 0 || !message.Contains(bad, StringComparison.Ordinal)),
                "1.1.8 RC2: invalid input is explained without repeating it");
    }
}
