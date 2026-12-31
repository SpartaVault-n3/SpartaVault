using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>0.95 sync smoothness: background checks must not abort, block or repeat work when nothing changed.</summary>
internal static partial class CoreChecks
{
    internal static async Task CheckSyncSmoothness()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-smooth-");
        try
        {
            await CheckInstallOnlyWorkspaceGate(Path.Combine(directory.FullName, "install-gate"));
            await CheckConditionalPolls(Path.Combine(directory.FullName, "conditional"));
            CheckPollingCadence(Path.Combine(directory.FullName, "cadence"));
            await CheckPeerHistoryParity(Path.Combine(directory.FullName, "history-parity"));
            await CheckSmallFixes(Path.Combine(directory.FullName, "small-fixes"));
            await CheckOfflineRoundTrip(Path.Combine(directory.FullName, "offline"));
            var before = await MeasureKeyDerivations(Path.Combine(directory.FullName, "kdf-before"), cache: false);
            var after = await MeasureKeyDerivations(Path.Combine(directory.FullName, "kdf-after"), cache: true);
            Console.WriteLine("S-4 key derivations (Argon2d 64 MiB, 2 iterations), before -> after:");
            foreach (var step in after.Keys)
                Console.WriteLine($"  {step,-22} {before[step].Count} ({before[step].Ms} ms) -> {after[step].Count} ({after[step].Ms} ms)");
            Require(after["open_sync"].Count <= 2 && after["save_sync"].Count <= 2 && after["adopt_sync"].Count <= 2 &&
                after["local_save"].Count <= 1 && after["idle_poll"].Count == 0,
                "S-4: at most two derivations per sync, one per local save and none for an unchanged poll");
            var probe = KdbxKey.Create("Synthetic cache lifetime");
            using (var document = KdbxDocument.Create("Disposable cache lifetime", Quick))
            {
                var bytes = KdbxFile.Save(document, probe);
                var counted = KdbxKey.DerivationStatistics.Count;
                KdbxFile.Open(bytes, probe).Dispose();
                Require(KdbxKey.DerivationStatistics.Count == counted && probe.CachedDerivationCount == 1,
                    "S-4: reopening just-saved bytes reuses the cached derivation");
            }
            probe.Dispose();
            Require(probe.CachedDerivationCount == 0, "S-4: disposing the key (lock, close) zeroes and drops cached derivations");
            Console.WriteLine("PASS 0.95 S-4: derivation budget met; cache zeroed with the key.");
        }
        finally { directory.Delete(recursive: true); }
    }

    // S-3: the workspace gate applies only to the local install step.
    private static async Task CheckInstallOnlyWorkspaceGate(string folder)
    {
        Directory.CreateDirectory(folder);
        var profiles = new ProfileStore(Path.Combine(folder, "profiles.json"));
        var credentials = new MemoryCredentials();
        var managedRoot = Directory.CreateDirectory(Path.Combine(folder, "managed")).FullName;
        var manager = new ManagedVaults(() => managedRoot, credentials);
        var keys = new ManagedKeys(() => Path.Combine(folder, "keyfiles"), credentials, _ => { });
        using var key = KdbxKey.Create("Synthetic smoothness password");
        using var seed = KdbxDocument.Create("Disposable smoothness vault", Quick);
        _ = Add(seed, "Shared entry");
        var initial = Save(seed, key);
        var path = Path.Combine(folder, "smooth.kdbx");
        Vault.SaveEncryptedCopy(path, initial);
        var profile = profiles.Save(new(Guid.NewGuid(), "Disposable smoothness vault", path, Remote.AbsoluteUri, "test"));
        await using var session = new VaultSession();
        await session.OpenProfileAsync(profiles, profile, keys, manager, "Synthetic smoothness password", null, true, false, default);
        using var server = new DavFixture(initial.Bytes) { Latency = TimeSpan.FromMilliseconds(15) };
        var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
        var editorOpen = true;
        var consulted = 0;
        Guid? draft = null;
        IReadOnlySet<Guid>? offered = null;
        LocalInstallDecision Workspace(IReadOnlySet<Guid> changed)
        {
            consulted++;
            offered = changed;
            return draft is Guid id && changed.Contains(id) ? LocalInstallDecision.DeferForDraft :
                editorOpen ? LocalInstallDecision.Wait : LocalInstallDecision.Install;
        }

        var first = await session.SynchronizeAsync(request, transport: server, trigger: "open", allowLocalUpdate: Workspace);
        Require(first.Result == SyncResult.AlreadyCurrent && consulted == 0 && server.VaultPuts == 0,
            $"an open editor does not abort a sync with nothing to install, observed {first.Result} after {consulted} workspace checks");
        var second = await session.SynchronizeAsync(request, transport: server, trigger: "interval", allowLocalUpdate: Workspace);
        Require(second.Result == SyncResult.AlreadyCurrent && consulted == 0 &&
            await session.InspectLocalSynchronizationAsync(Remote.AbsoluteUri) == LocalSynchronizationState.MatchesLastVerification,
            $"a repeated unchanged poll with the editor open completes without a pending state, observed {second.Result}");

        var peerEntry = Add(seed, "Peer addition while editing");
        server.Contents = Save(seed, key).Bytes;
        var readsBefore = server.VaultReads;
        var waitLimit = VaultSession.LocalInstallWaitLimit;
        var poll = VaultSession.LocalInstallPollInterval;
        VaultSession.LocalInstallPollInterval = TimeSpan.FromMilliseconds(20);
        try
        {
            var closeEditor = Task.Delay(300).ContinueWith(_ => editorOpen = false);
            var adopted = await session.SynchronizeAsync(request, transport: server, trigger: "interval", allowLocalUpdate: Workspace);
            await closeEditor;
            Require(adopted.Result == SyncResult.RemoteAdopted && consulted > 1 && server.VaultReads - readsBefore == 2 &&
                (await session.DetailsAsync(peerEntry)).Summary.Id == peerEntry,
                $"the reconciled candidate waits for the editor and installs without re-reconciling, observed {adopted.Result}");
            Require(adopted is { AddedEntries: 1, ModifiedEntries: 0, DeletedEntries: 0, InstalledServerChanges: true } &&
                offered?.SetEquals([peerEntry]) == true, "S-2: the outcome counts the adopted entries and names them before install");

            editorOpen = true;
            VaultSession.LocalInstallWaitLimit = TimeSpan.FromMilliseconds(200);
            var heldBack = Add(seed, "Peer addition held back");
            server.Contents = Save(seed, key).Bytes;
            var before = await session.LocalEncryptedHashAsync();
            var deferred = await session.SynchronizeAsync(request, transport: server, trigger: "interval", allowLocalUpdate: Workspace);
            Require(deferred.Result == SyncResult.PublicationPending && await session.LocalEncryptedHashAsync() == before &&
                server.VaultPuts == 0, "a draft that stays open defers the install without touching the local vault or the server");
            editorOpen = false;
            var resumed = await session.SynchronizeAsync(request, transport: server, trigger: "reconnection", allowLocalUpdate: Workspace);
            Require(resumed.Result == SyncResult.RemoteAdopted && (await session.DetailsAsync(heldBack)).Summary.Id == heldBack,
                "the deferred change installs on the next attempt");

            // S-2: a draft open on the very entry the server changed defers at once and is never overwritten.
            var draftTitle = (await session.DetailsAsync(heldBack)).Summary.Title;
            KdbxDocument.SetField(seed.FindEntry(heldBack)!, "Title", "Peer rename of the drafted entry", false);
            seed.FindEntry(heldBack)!.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
            server.Contents = Save(seed, key).Bytes;
            draft = heldBack;
            VaultSession.LocalInstallWaitLimit = TimeSpan.FromMinutes(5);
            var timer = System.Diagnostics.Stopwatch.StartNew();
            var drafted = await session.SynchronizeAsync(request, transport: server, trigger: "interval", allowLocalUpdate: Workspace);
            Require(drafted is { Result: SyncResult.PublicationPending, DeferredForDraft: true, InstalledServerChanges: false } &&
                timer.Elapsed < TimeSpan.FromSeconds(30) && (await session.DetailsAsync(heldBack)).Summary.Title == draftTitle,
                "S-2: the server change to the drafted entry is deferred immediately and the local entry is untouched");
            draft = null;
            var renamed = await session.SynchronizeAsync(request, transport: server, trigger: "reconnection", allowLocalUpdate: Workspace);
            Require(renamed is { IsVerifiedCurrent: true, ModifiedEntries: 1, AddedEntries: 0, DeletedEntries: 0 } &&
                (await session.DetailsAsync(heldBack)).Summary.Title == "Peer rename of the drafted entry",
                "S-2: once the draft closes the server version installs and is counted as one change");
        }
        finally
        {
            VaultSession.LocalInstallWaitLimit = waitLimit;
            VaultSession.LocalInstallPollInterval = poll;
        }
        Console.WriteLine("PASS 0.95 S-3/S-2: workspace gate only at install; open editor yields AlreadyCurrent; busy waits; drafted entry defers; counts reported.");
    }

    // S-6: one request per unchanged poll; a strong validator turns it into a bodiless 304.
    private static async Task CheckConditionalPolls(string folder)
    {
        Directory.CreateDirectory(folder);
        using var key = Key();
        using var seed = KdbxDocument.Create("Disposable conditional polls", Quick);
        _ = Add(seed, "Shared entry");
        var initial = Save(seed, key);
        var peerId = Add(seed, "Peer addition");
        var changed = Save(seed, key);

        // Strong ETag: establish, then 304 with no body.
        using (var vault = Open("strong"))
        using (var server = new DavFixture(initial.Bytes))
        using (var client = new HttpClient(server))
        {
            var options = Options("strong");
            Require((await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result == SyncResult.AlreadyCurrent &&
                server.ConditionalReads == 0, "the first verification uses an ordinary GET");
            var reads = server.VaultReads;
            var poll = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(poll.Result == SyncResult.AlreadyCurrent && server.VaultReads - reads == 1 && server.NotModifiedResponses == 1 &&
                server.VaultPuts == 0, "an unchanged poll is one conditional GET answered by 304");

            // Same bytes, new strong ETag: one full GET, no final check, the new validator is recorded.
            server.TagSalt = "-relabelled";
            reads = server.VaultReads;
            var relabelled = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(relabelled.Result == SyncResult.AlreadyCurrent && server.VaultReads - reads == 1 && server.NotModifiedResponses == 1,
                "a changed ETag over identical bytes costs one GET and settles without a stability read");
            reads = server.VaultReads;
            Require((await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result == SyncResult.AlreadyCurrent &&
                server.VaultReads - reads == 1 && server.NotModifiedResponses == 2, "the relabelled validator is used by the next poll");

            // A cached 304 is refused exactly like a cached 200.
            server.Cached = true;
            try
            {
                await TwoInputSync.Run(vault, client, Remote, options, false, default);
                throw new InvalidOperationException("A cached 304 was accepted.");
            }
            catch (PilotFailure failure) when (failure.Code == "webdav_cached_response") { }
            server.Cached = false;

            // Remote change: the 304 path yields to a full reconciliation that keeps final_remote_check.
            server.Contents = changed.Bytes;
            reads = server.VaultReads;
            var adopted = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(adopted.Result == SyncResult.RemoteAdopted && server.VaultReads - reads == 2 &&
                vault.Document.FindEntry(peerId) is not null, "a changed remote is downloaded, adopted and re-checked");

            // A local change never sends If-None-Match: the remote body is needed for reconciliation.
            var conditional = server.ConditionalReads;
            vault.SetEntry(new(null, seed.Identity, "Local addition", "", "", "", ""));
            vault.Save();
            var published = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(published.Result == SyncResult.Published && server.ConditionalReads == conditional && server.VaultPuts == 1,
                "a local change is reconciled from a full GET and published with read-backs");
            reads = server.VaultReads;
            Require((await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result == SyncResult.AlreadyCurrent &&
                server.VaultReads - reads == 1 && server.NotModifiedResponses == 4, "the published bytes' validator backs the next 304");
        }

        // Weak and missing ETags fall back to one ordinary GET per unchanged poll.
        foreach (var (scenario, weak) in new[] { ("weak", true), ("missing", false) })
        {
            using var vault = Open(scenario);
            using var server = new DavFixture(initial.Bytes) { WeakVault = weak, MissingVaultTag = !weak };
            using var client = new HttpClient(server);
            var options = Options(scenario);
            await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var reads = server.VaultReads;
            var poll = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(poll.Result == SyncResult.AlreadyCurrent && server.VaultReads - reads == 1 && server.ConditionalReads == 0,
                $"a {scenario} ETag uses one ordinary GET per unchanged poll");
        }
        Console.WriteLine("PASS 0.95 S-6: 304 poll, relabelled ETag, cached 304 refused, change adopted, weak and missing ETags.");

        Vault Open(string scenario)
        {
            var path = Path.Combine(folder, scenario + ".kdbx");
            File.WriteAllBytes(path, initial.Bytes);
            return Vault.Open(path, Key(), default);
        }

        SyncOptions Options(string scenario) => new(SyncMode.Intelligent)
        {
            StateDirectory = Path.Combine(folder, scenario + "-state"),
            Delay = static (_, _) => Task.CompletedTask
        };
    }

    // S-1: 60 s default, 15-600 s range, and migration of settings written with the old 5 s default.
    private static void CheckPollingCadence(string folder)
    {
        Directory.CreateDirectory(folder);
        Require(new VaultPreferences().AutoSyncSeconds == 60, "fresh preferences check every 60 s");
        var file = Path.Combine(folder, "settings.json");
        var store = new ProfileStore(file);
        foreach (var (value, accepted) in new[] { (14, false), (15, true), (600, true), (601, false), (5, false) })
        {
            try
            {
                store.SavePreferences(new VaultPreferences() with { AutoSyncSeconds = value });
                Require(accepted, $"interval {value} s is rejected");
            }
            catch (ArgumentException) { Require(!accepted, $"interval {value} s is accepted"); }
        }
        foreach (var (stored, migrated) in new[] { (5, 60), (2, 15), (14, 15), (30, 30), (60, 60) })
        {
            store.SavePreferences(new VaultPreferences() with { AutoSyncSeconds = 60 });
            var text = File.ReadAllText(file);
            Require(text.Contains("\"AutoSyncSeconds\":60"), "settings record the interval");
            File.WriteAllText(file, text.Replace("\"AutoSyncSeconds\":60", $"\"AutoSyncSeconds\":{stored}"));
            var reread = new ProfileStore(file).Preferences();
            Require(reread.AutoSyncSeconds == migrated, $"stored {stored} s migrates to {migrated} s, observed {reread.AutoSyncSeconds} s");
            new ProfileStore(file).SavePreferences(reread with { Theme = 1 });
        }
        Console.WriteLine("PASS 0.95 S-1: 60 s default, 15-600 s bounds, old 5 s settings migrate to 60 s and stay savable.");
    }

    // S-4: count real key derivations per operation, with and without the session cache.
    private static async Task<Dictionary<string, (long Count, long Ms)>> MeasureKeyDerivations(string folder, bool cache)
    {
        Directory.CreateDirectory(folder);
        var previous = KdbxKey.CacheDerivations;
        KdbxKey.CacheDerivations = cache;
        var results = new Dictionary<string, (long Count, long Ms)>();
        try
        {
            var settings = new KdbxSettings(KdbxCipher.ChaCha20, KdbxDerivation.Argon2d, true, 2, 64UL * 1024 * 1024, 2, 0x13);
            const string password = "Synthetic derivation budget password";
            using var key = KdbxKey.Create(password);
            using var seed = KdbxDocument.Create("Disposable derivation budget", settings);
            var shared = Add(seed, "Shared entry");
            var initial = Save(seed, key);
            var path = Path.Combine(folder, "budget.kdbx");
            Vault.SaveEncryptedCopy(path, initial);
            var profiles = new ProfileStore(Path.Combine(folder, "profiles.json"));
            var credentials = new MemoryCredentials();
            var manager = new ManagedVaults(() => Directory.CreateDirectory(Path.Combine(folder, "managed")).FullName, credentials);
            var keys = new ManagedKeys(() => Path.Combine(folder, "keyfiles"), credentials, _ => { });
            var profile = profiles.Save(new(Guid.NewGuid(), "Disposable derivation budget", path, Remote.AbsoluteUri, "test"));
            await using var session = new VaultSession();
            using var server = new DavFixture(initial.Bytes) { Latency = TimeSpan.FromMilliseconds(5) };
            var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);

            async Task Measure(string step, Func<Task> action)
            {
                var start = KdbxKey.DerivationStatistics;
                await action();
                var end = KdbxKey.DerivationStatistics;
                results[step] = (end.Count - start.Count, (long)(end.Elapsed - start.Elapsed).TotalMilliseconds);
            }

            VaultSummary? opened = null;
            await Measure("open", async () => opened = await session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default));
            await Measure("open_sync", () => session.SynchronizeAsync(request, transport: server, trigger: "open"));
            await Measure("local_save", async () =>
            {
                await session.UpdateEntryAsync(new(null, opened!.RootGroup, "Local addition", "", "", "", "synthetic"));
                await session.SaveAsync();
            });
            await Measure("save_sync", async () => Require((await session.SynchronizeAsync(request, transport: server, trigger: "save")).Result ==
                SyncResult.Published, "budget fixture publishes the local save"));
            using (var peer = KdbxFile.Open(server.Contents, key))
            {
                KdbxDocument.SetField(peer.FindEntry(shared)!, "Notes", "Peer edit", false);
                peer.FindEntry(shared)!.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
                server.Contents = KdbxFile.Save(peer, key);
            }
            await Measure("adopt_sync", async () => Require((await session.SynchronizeAsync(request, transport: server, trigger: "interval"))
                .InstalledServerChanges, "budget fixture adopts the peer edit"));
            await Measure("idle_poll", () => session.SynchronizeAsync(request, transport: server, trigger: "interval"));
            await session.LockAsync();
            return results;
        }
        finally { KdbxKey.CacheDerivations = previous; }
    }

    // S-7: a peer (Strongbox-style) edit adds a history item within the vault's own HistoryMaxItems; Sparta syncs.
    private static async Task CheckPeerHistoryParity(string folder)
    {
        Directory.CreateDirectory(folder);
        var observed = new List<string>();
        foreach (var limit in new[] { 3, 9, 10, 12 })
        {
            using var key = Key();
            using var seed = KdbxDocument.Create("Disposable history parity", Quick);
            seed.Metadata.SetElementValue("HistoryMaxItems", limit.ToString(System.Globalization.CultureInfo.InvariantCulture));
            var id = Add(seed, "Saturated entry");
            var start = DateTimeOffset.UtcNow.AddHours(-1);
            for (var revision = 1; revision <= limit; revision++)
                PeerEdit(seed, id, $"Revision {revision}", start.AddMinutes(revision), limit);
            var initial = Save(seed, key);
            var path = Path.Combine(folder, $"limit-{limit}.kdbx");
            File.WriteAllBytes(path, initial.Bytes);
            using var vault = Vault.Open(path, Key(), default);
            using var server = new DavFixture(initial.Bytes);
            using var client = new HttpClient(server);
            var options = new SyncOptions(SyncMode.Intelligent)
            {
                StateDirectory = Path.Combine(folder, $"limit-{limit}-state"),
                Delay = static (_, _) => Task.CompletedTask
            };
            await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var settledPuts = server.VaultPuts;

            // The peer applies its own retention (the vault's HistoryMaxItems) and publishes one more edit.
            PeerEdit(seed, id, "Peer edit", start.AddMinutes(limit + 1), limit);
            server.Contents = Save(seed, key).Bytes;
            var outcome = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var kept = vault.Document.FindEntry(id)!.Element("History")?.Elements("Entry").Count() ?? 0;
            var expected = Math.Min(limit, HistoryRetention.MaximumRevisions);
            Require(outcome.IsVerifiedCurrent && KdbxDocument.Field(vault.Document.FindEntry(id)!, "Notes") == "Peer edit" && kept == expected,
                $"limit {limit}: the peer's current revision is adopted and {expected} history items remain, observed {kept}");
            var puts = server.VaultPuts - settledPuts;
            observed.Add($"limit {limit}: peer {limit} -> Sparta {kept}, {puts} PUT(s)");
            if (limit <= HistoryRetention.MaximumRevisions)
                Require(kept == limit && puts == 0, $"limit {limit}: peer history within the policy is kept without republishing");
        }
        Console.WriteLine("S-7 history parity: " + string.Join("; ", observed));
        Console.WriteLine("PASS 0.95 S-7: peer history up to the ten-revision ceiling (the KeePass default) is kept without churn.");

        static void PeerEdit(KdbxDocument document, Guid id, string notes, DateTimeOffset at, int limit)
        {
            var entry = document.FindEntry(id)!;
            var history = entry.Element("History") ?? new XElement("History");
            if (history.Parent is null) entry.Add(history);
            var snapshot = new XElement(entry);
            snapshot.Element("History")?.Remove();
            history.Add(snapshot);
            while (history.Elements("Entry").Count() > limit) history.Elements("Entry").First().Remove();
            KdbxDocument.SetField(entry, "Notes", notes, false);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(at));
        }
    }

    // S-8, S-9, S-11.
    private static async Task CheckSmallFixes(string folder)
    {
        Directory.CreateDirectory(folder);
        using var key = Key();
        using var seed = KdbxDocument.Create("Disposable small fixes", Quick);
        _ = Add(seed, "Shared entry");
        var initial = Save(seed, key);

        // S-8: a stale restore marker is archived after a verified Intelligent Sync, kept after Local Merge Only.
        foreach (var mode in new[] { SyncMode.LocalOnly, SyncMode.Intelligent })
        {
            var path = Path.Combine(folder, $"restore-{mode}.kdbx");
            File.WriteAllBytes(path, initial.Bytes);
            using var vault = Vault.Open(path, Key(), default);
            var recovery = vault.Recovery();
            recovery.RecordRestore(initial, (string?)null);
            using var server = new DavFixture(initial.Bytes);
            using var client = new HttpClient(server);
            var outcome = await TwoInputSync.Run(vault, client, Remote, new SyncOptions(mode)
            {
                StateDirectory = Path.Combine(folder, $"restore-{mode}-state"),
                Delay = static (_, _) => Task.CompletedTask
            }, false, default);
            var archived = Directory.EnumerateFiles(recovery.Folder, "restore-review-retired-*.json").Count();
            Require(outcome.IsVerifiedCurrent && recovery.RestoreReviewPending == (mode == SyncMode.LocalOnly) &&
                archived == (mode == SyncMode.LocalOnly ? 0 : 1),
                $"S-8: {mode} leaves the restore marker {(mode == SyncMode.LocalOnly ? "in place" : "archived")}");
        }

        // S-11: "Publication confirmed" is reported after the immediate read-back and before the follow-up read-back.
        {
            var path = Path.Combine(folder, "publish.kdbx");
            File.WriteAllBytes(path, initial.Bytes);
            using var vault = Vault.Open(path, Key(), default);
            using var server = new DavFixture(initial.Bytes);
            using var client = new HttpClient(server);
            var options = new SyncOptions(SyncMode.Intelligent)
            {
                StateDirectory = Path.Combine(folder, "publish-state"),
                Delay = static (_, _) => Task.CompletedTask
            };
            await TwoInputSync.Run(vault, client, Remote, options, false, default);
            vault.SetEntry(new(null, seed.Identity, "Local addition", "", "", "", ""));
            vault.Save();
            var readsAtConfirmation = -1;
            var putsAtConfirmation = -1;
            var start = server.VaultReads;
            var published = await TwoInputSync.Run(vault, client, Remote, options with
            {
                Progress = stage =>
                {
                    if (stage == SyncProgressStages.PublicationConfirmed)
                        (readsAtConfirmation, putsAtConfirmation) = (server.VaultReads - start, server.VaultPuts);
                }
            }, false, default);
            Require(published.Result == SyncResult.Published && putsAtConfirmation == 1 && readsAtConfirmation == 3 &&
                server.VaultReads - start == 4, "S-11: publication is confirmed after the immediate read-back; the follow-up still runs and decides");
        }

        // S-9: the shared handler settings, and an untrusted TLS 1.3 server is refused while its handshake is recorded.
        using (var handler = VaultSync.CreateHandler())
            Require(handler.ConnectTimeout == TimeSpan.FromSeconds(10) && handler.PooledConnectionLifetime == TimeSpan.FromMinutes(5) &&
                handler.SslOptions.EnabledSslProtocols == System.Security.Authentication.SslProtocols.Tls13 &&
                !handler.AllowAutoRedirect && !handler.UseCookies, "S-9: R-1 handler settings");
        using (var hardened = VaultSync.Connect("test", "synthetic"))
        {
            Require(hardened.Timeout == TimeSpan.FromSeconds(60), "S-9: 60 s per request");
            var observed = await UntrustedTlsHandshake(hardened);
            Console.WriteLine($"S-9 untrusted loopback TLS: refused={observed.Refused}, protocol={observed.Protocol}, cipher={observed.Cipher}");
            Require(observed.Refused && observed.Protocol == "Tls13" && observed.Cipher is not null,
                "S-9: platform validation refuses an untrusted certificate and the negotiated protocol and cipher are recorded");
            var untrusted = await LoopbackTlsFailure(hardened, System.Security.Authentication.SslProtocols.Tls13);
            var legacy = await LoopbackTlsFailure(hardened, System.Security.Authentication.SslProtocols.Tls12);
            Console.WriteLine($"S-9 loopback TLS classification: TLS 1.3 untrusted -> {untrusted}, TLS 1.2 only -> {legacy}");
            Require(untrusted == "tls_verification_failed" && legacy == "tls_version_unsupported",
                "S-9: a TLS 1.2-only server is reported as such; an untrusted TLS 1.3 server is still a certificate failure");
        }
        Console.WriteLine("PASS 0.95 S-8/S-9/S-11: restore marker archived, R-1 handler and TLS logging, early publication confirmation.");
    }

    private static async Task<(bool Refused, string? Protocol, string? Cipher)> UntrustedTlsHandshake(HttpClient client)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(30));
        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
            ephemeral.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx), null);
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        var serve = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync();
            using var tls = new System.Net.Security.SslStream(socket.GetStream());
            try
            {
                await tls.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls13
                });
            }
            catch (Exception error) when (error is IOException or System.Security.Authentication.AuthenticationException) { }
        });
        var before = VaultSync.Tls(client).Handshakes;
        var refused = false;
        try { using var _ = await client.GetAsync($"https://localhost:{port}/vault.kdbx"); }
        catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.SecureConnectionError) { refused = true; }
        finally { listener.Stop(); }
        await Task.WhenAny(serve, Task.Delay(5000));
        var after = VaultSync.Tls(client);
        return (refused && after.Handshakes > before, after.Protocol, after.Cipher);
    }

    // Serves an untrusted self-signed certificate on loopback with only the given protocols, and returns the failure code
    // a WebDAV read reports. The TLS 1.2 classification probe opens a second connection, so the listener keeps accepting.
    private static async Task<string?> LoopbackTlsFailure(HttpClient client, System.Security.Authentication.SslProtocols protocols)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(30));
        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
            ephemeral.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx), null);
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        using var stop = new CancellationTokenSource();
        var serve = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient socket;
                try { socket = await listener.AcceptTcpClientAsync(stop.Token); }
                catch (Exception error) when (error is OperationCanceledException or System.Net.Sockets.SocketException or ObjectDisposedException) { return; }
                using (socket)
                await using (var tls = new System.Net.Security.SslStream(socket.GetStream()))
                {
                    try
                    {
                        await tls.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions
                        {
                            ServerCertificate = certificate,
                            EnabledSslProtocols = protocols
                        }, stop.Token);
                    }
                    catch (Exception error) when (error is IOException or System.Security.Authentication.AuthenticationException or
                        OperationCanceledException or System.ComponentModel.Win32Exception) { }
                }
            }
        });
        string? code = null;
        try { await new Dav(client, new Uri($"https://localhost:{port}/vault.kdbx")).Get("tls_classification", default); }
        catch (PilotFailure failure) { code = failure.Code; }
        finally
        {
            stop.Cancel();
            listener.Stop();
        }
        await Task.WhenAny(serve, Task.Delay(5000));
        return code;
    }

    // Requirement A (automated part): offline editing, peer edit meanwhile, one publishing sync on reconnection.
    // Also measures timings against ~450 ms per request (the Pi's bcrypt cost) with realistic Argon2d settings.
    private static async Task CheckOfflineRoundTrip(string folder)
    {
        Directory.CreateDirectory(folder);
        var settings = new KdbxSettings(KdbxCipher.ChaCha20, KdbxDerivation.Argon2d, true, 2, 64UL * 1024 * 1024, 2, 0x13);
        const string password = "Synthetic offline password";
        using var key = KdbxKey.Create(password);
        using var seed = KdbxDocument.Create("Disposable offline round trip", settings);
        var peerTarget = Add(seed, "Edited by the peer");
        var localTarget = Add(seed, "Edited in Sparta");
        var initial = Save(seed, key);
        var path = Path.Combine(folder, "offline.kdbx");
        Vault.SaveEncryptedCopy(path, initial);
        var profiles = new ProfileStore(Path.Combine(folder, "profiles.json"));
        var credentials = new MemoryCredentials();
        var manager = new ManagedVaults(() => Directory.CreateDirectory(Path.Combine(folder, "managed")).FullName, credentials);
        var keys = new ManagedKeys(() => Path.Combine(folder, "keyfiles"), credentials, _ => { });
        var profile = profiles.Save(new(Guid.NewGuid(), "Disposable offline round trip", path, Remote.AbsoluteUri, "test"));
        await using var session = new VaultSession();
        using var server = new DavFixture(initial.Bytes) { Latency = TimeSpan.FromMilliseconds(450) };
        var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var opened = await session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default);
        var openToUsable = clock.ElapsedMilliseconds;
        clock.Restart();
        Require((await session.SynchronizeAsync(request, transport: server, trigger: "open")).IsVerifiedCurrent, "online open verifies");
        var openSync = clock.ElapsedMilliseconds;

        // Offline: reads and edits stay local; the sync reports a network failure and keeps changes pending.
        server.Offline = true;
        try
        {
            await session.SynchronizeAsync(request, transport: server, trigger: "interval");
            throw new InvalidOperationException("An unreachable server synchronized.");
        }
        catch (VaultOperationException failure) when (VaultOperationException.IsNetworkUnavailable(failure.Code)) { }
        Require(await session.CanModifyAsync() && (await session.DetailsAsync(localTarget)).Summary.Id == localTarget,
            "A: offline, the local copy stays readable and editable");
        var added = await session.UpdateEntryAsync(new(null, opened.RootGroup, "Added while offline", "", "", "", "synthetic"));
        var current = await session.DetailsAsync(localTarget);
        await session.UpdateEntryAsync(new(localTarget, current.Summary.GroupId, "Edited in Sparta (offline)", "", "", "", "synthetic"));
        await session.SaveAsync();
        Require(await session.InspectLocalSynchronizationAsync(Remote.AbsoluteUri) == LocalSynchronizationState.ChangesPending,
            "A: offline saves are kept locally and reported as pending");
        try
        {
            await session.SynchronizeAsync(request, transport: server, trigger: "reconnection");
            throw new InvalidOperationException("An unreachable server synchronized.");
        }
        catch (VaultOperationException failure) when (VaultOperationException.IsNetworkUnavailable(failure.Code)) { }

        // Meanwhile a peer (Strongbox) edits a different entry on the server.
        using (var peer = KdbxFile.Open(server.Contents, key))
        {
            // Like Strongbox and KeePassXC, the peer records the previous revision in the entry's history.
            var entry = peer.FindEntry(peerTarget)!;
            var previous = new XElement(entry);
            previous.Element("History")?.Remove();
            (entry.Element("History") ?? AddHistory(entry)).Add(previous);
            KdbxDocument.SetField(entry, "Title", "Edited by the peer (while Sparta offline)", false);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
            server.Contents = KdbxFile.Save(peer, key);
        }

        // Reconnection: one sync merges both edits, publishes once and verifies both read-backs.
        server.Offline = false;
        var putsBefore = server.VaultPuts;
        var readsBefore = server.VaultReads;
        long confirmedAt = -1;
        clock.Restart();
        var reconnected = await session.SynchronizeAsync(request,
            new InlineProgress(value => { if (value.Stage == SyncProgressStages.PublicationConfirmed) confirmedAt = clock.ElapsedMilliseconds; }),
            transport: server, trigger: "reconnection");
        var reconnectSync = clock.ElapsedMilliseconds;
        var reconnectReads = server.VaultReads - readsBefore;
        Require(reconnected.Result == SyncResult.Published && server.VaultPuts - putsBefore == 1 &&
            await session.LocalEncryptedHashAsync() == Snapshot.ComputeHash(server.Contents) &&
            await session.InspectLocalSynchronizationAsync(Remote.AbsoluteUri) == LocalSynchronizationState.MatchesLastVerification,
            "A: one reconnection sync publishes once and both read-backs match");
        using (var published = KdbxFile.Open(server.Contents, key))
            Require(published.FindEntry(added) is not null &&
                KdbxDocument.Field(published.FindEntry(localTarget)!, "Title") == "Edited in Sparta (offline)" &&
                KdbxDocument.Field(published.FindEntry(peerTarget)!, "Title") == "Edited by the peer (while Sparta offline)",
                "A: the server copy (what Strongbox reads) has the offline edits and the peer's edit");

        // Save-to-published and idle cost.
        clock.Restart();
        await session.UpdateEntryAsync(new(null, opened.RootGroup, "Timed save", "", "", "", "synthetic"));
        await session.SaveAsync();
        var localSave = clock.ElapsedMilliseconds;
        confirmedAt = -1;
        await session.SynchronizeAsync(request,
            new InlineProgress(value => { if (value.Stage == SyncProgressStages.PublicationConfirmed) confirmedAt = clock.ElapsedMilliseconds; }),
            transport: server, trigger: "save");
        var saveVerified = clock.ElapsedMilliseconds;
        var idleReads = server.VaultReads;
        clock.Restart();
        await session.SynchronizeAsync(request, transport: server, trigger: "interval");
        var idlePoll = clock.ElapsedMilliseconds;
        idleReads = server.VaultReads - idleReads;
        Console.WriteLine($"Timings (450 ms per request, Argon2d 64 MiB): open-to-usable {openToUsable} ms; open sync {openSync} ms " +
            $"(background); offline reconnect sync {reconnectSync} ms ({reconnectReads} GETs, 1 PUT); " +
            $"local save {localSave} ms; save-to-published {confirmedAt} ms, fully verified {saveVerified} ms; idle poll {idlePoll} ms " +
            $"with {idleReads} request(s) = {idleReads * 60 / VaultPreferences.DefaultAutoSyncSeconds} per minute at the default interval.");
        Console.WriteLine("PASS 0.95 requirement A (Core): offline read/add/edit, pending state, peer edit meanwhile, one publishing sync, both edits kept.");
    }

    private static XElement AddHistory(XElement entry)
    {
        var history = new XElement("History");
        entry.Add(history);
        return history;
    }

    private sealed class InlineProgress(Action<SyncProgress> report) : IProgress<SyncProgress>
    {
        public void Report(SyncProgress value) => report(value);
    }
}
