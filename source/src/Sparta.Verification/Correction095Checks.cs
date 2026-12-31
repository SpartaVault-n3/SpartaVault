using System.IO.Compression;
using System.Net;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    internal static async Task Check095Correction()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-correction-");
        try
        {
            await CheckSynchronizedHistory(Path.Combine(directory.FullName, "history"));
            await CheckRestoreVerification(Path.Combine(directory.FullName, "restore"));
            CheckDiagnosticRotation(Path.Combine(directory.FullName, "logs"));
            await CheckDiagnosticFailures(Path.Combine(directory.FullName, "failures"));
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task CheckSynchronizedHistory(string folder)
    {
        Directory.CreateDirectory(folder);
        using var seed = KdbxDocument.Create("Disposable saturated history", Quick);
        using var key = Key();
        var path = Path.Combine(folder, "history.kdbx");
        Vault.SaveEncryptedCopy(path, Save(seed, key));
        using var vault = Vault.Open(path, Key(), default);
        var id = vault.SetEntry(new(null, seed.Identity, "Saturated entry", "", "", "Revision 0", "Synthetic protected value"));
        for (var revision = 1; revision <= 10; revision++)
            vault.SetNotes(id, $"Revision {revision - 1}", $"Revision {revision}");
        var initial = vault.Save();
        using var server = new ChangingPeer([initial.Bytes]);
        using var client = new HttpClient(server);
        var options = new SyncOptions(SyncMode.Intelligent)
        {
            StateDirectory = Path.Combine(folder, "state"),
            Delay = static (_, _) => Task.CompletedTask
        };

        await TwoInputSync.Run(vault, client, Remote, options, false, default);
        for (var revision = 11; revision <= 110; revision++)
        {
            vault.SetNotes(id, $"Revision {revision - 1}", $"Revision {revision}");
            vault.Save();
            var outcome = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var entry = vault.Document.FindEntry(id)!;
            var history = entry.Element("History")?.Elements("Entry").Select(item => KdbxDocument.Field(item, "Notes")).ToArray() ?? [];
            Require(outcome.Result == SyncResult.Published && server.Puts == revision - 10,
                $"saturated history edit {revision - 10} publishes once, observed {outcome.Result}/{outcome.Review?.Cause} and {server.Puts} writes");
            Require(KdbxDocument.Field(entry, "Notes") == $"Revision {revision}" &&
                KdbxDocument.Field(entry, "Password") == "Synthetic protected value" &&
                history.SequenceEqual(Enumerable.Range(revision - 10, 10).Select(item => $"Revision {item}")),
                $"saturated history edit {revision - 10} preserves its live and previous revisions, observed {string.Join(", ", history)}");
        }
        Require((await TwoInputSync.Run(vault, client, Remote, options, false, default)).IsVerifiedCurrent &&
            server.Puts == 100, "settled saturated history does not republish or resurrect expired revisions");
        Console.WriteLine("PASS 0.95 history stress: 100 synchronized edits, current and protected values, latest ten, no repeat PUT.");
    }

    private static async Task CheckRestoreVerification(string folder)
    {
        Directory.CreateDirectory(folder);
        var profiles = new ProfileStore(Path.Combine(folder, "profiles.json"));
        var credentials = new MemoryCredentials();
        var managedRoot = Directory.CreateDirectory(Path.Combine(folder, "managed")).FullName;
        var manager = new ManagedVaults(() => managedRoot, credentials);
        var keys = new ManagedKeys(() => Path.Combine(folder, "keyfiles"), credentials, _ => { });
        using var key = KdbxKey.Create("Synthetic correction password");
        using var seed = KdbxDocument.Create("Disposable restore verification", Quick);
        var initial = Save(seed, key);
        var currentId = Add(seed, "Current server entry");
        var latest = Save(seed, key);
        var path = Path.Combine(folder, "restore.kdbx");
        Vault.SaveEncryptedCopy(path, initial);
        var profile = profiles.Save(new(Guid.NewGuid(), "Disposable restore vault", path, Remote.AbsoluteUri, "test"));
        await using var session = new VaultSession();
        await session.OpenProfileAsync(profiles, profile, keys, manager, "Synthetic correction password", null, true, false, default);
        using var server = new DavFixture(latest.Bytes);
        var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
        Require((await session.SynchronizeAsync(request, transport: server)).IsVerifiedCurrent, "latest independent copy adopted");
        var activeProfile = profiles.FindByVaultPath(path)!;
        var previous = (await session.RecoveryAsync()).Single(item => item.Hash == initial.Hash && item.Store == RecoveryStore.PreviousVersions);
        var activeBeforeExport = Snapshot.ComputeHash(File.ReadAllBytes(activeProfile.VaultPath));
        var exportedPath = Path.Combine(folder, "encrypted-export.kdbx");
        manager.ExportRecovery(activeProfile, previous, key, exportedPath, default);
        Require(Vault.ReadFile(exportedPath).Hash == initial.Hash &&
            Snapshot.ComputeHash(File.ReadAllBytes(activeProfile.VaultPath)) == activeBeforeExport,
            "profile-bound historical export authenticates and preserves the exact inner KDBX without touching the active envelope");

        // Decision D-095-02: restoring a WebDAV vault overwrites the server version after a typed confirmation. Sparta first
        // saves a fresh authenticated copy of the server version in Recovery; nothing changes when that is impossible.
        var putsBeforeRestore = server.VaultPuts;
        server.Offline = true;
        try
        {
            await session.PrepareRestoreOverwriteAsync(request, server);
            throw new InvalidOperationException("An unreachable server produced a pre-restore copy.");
        }
        catch (VaultOperationException failure) when (VaultOperationException.IsNetworkUnavailable(failure.Code)) { }
        Require(await session.LocalEncryptedHashAsync() == latest.Hash &&
            !(await session.RecoveryAsync()).Any(item => item.Origin == VaultSession.RestoreServerCopyRole),
            "offline, the overwriting restore does not start and nothing changes");
        server.Offline = false;

        var copy = await session.PrepareRestoreOverwriteAsync(request, server);
        Require(copy.Hash == latest.Hash && (await session.RecoveryAsync()).Any(item =>
                item.Hash == latest.Hash && item.Origin == VaultSession.RestoreServerCopyRole),
            "the fresh server version is kept in Recovery, labelled as the WebDAV copy before restore");
        await session.RestoreSnapshotAsync(previous, previous.Hash, copy);
        Require(await session.CanModifyAsync() && await session.LocalEncryptedHashAsync() == initial.Hash,
            "restored vault opens as the new local version and is editable");

        // Sync pauses after the restore: automatic checks make no request and publish nothing until the user's Sync.
        // An edit made meanwhile stays part of the approved version.
        Require(await session.RestorePublicationPausedAsync(), "the restore waits for the user's Sync");
        var requestsBeforePause = server.Requests;
        var root = seed.Entries().Single(entry => entry.Id == currentId).GroupId;
        var addedAfterRestore = await session.UpdateEntryAsync(new(null, root, "Added after restore", "", "", "", "synthetic"));
        await session.SaveAsync();
        foreach (var automatic in new[] { "restore", "save", "interval", "reconnection", "activation", "open" })
        {
            var paused = await session.SynchronizeAsync(request, transport: server, trigger: automatic);
            Require(paused.RestorePaused && paused.Result == SyncResult.PublicationPending,
                $"automatic {automatic} check stays paused after the restore, observed {paused.Result}");
        }
        Require(server.Requests == requestsBeforePause && server.VaultPuts == putsBeforeRestore,
            $"paused checks contact the server {server.Requests - requestsBeforePause} time(s) and publish nothing");

        var published = await session.SynchronizeAsync(request, transport: server, trigger: "manual");
        var localAfter = await session.LocalEncryptedHashAsync();
        using (var remote = KdbxFile.Open(server.Contents, key))
        {
            var titles = remote.Entries().Select(entry => entry.Title).ToArray();
            Require(published.Result == SyncResult.Published && server.VaultPuts == putsBeforeRestore + 1 &&
                Snapshot.ComputeHash(server.Contents) == localAfter &&
                titles.Contains("Added after restore") && !titles.Contains("Current server entry"),
                $"one verified PUT replaces the server version with the restored copy, observed {published.Result}/{published.Review?.Cause}, " +
                $"{server.VaultPuts - putsBeforeRestore} PUT(s), [{string.Join(", ", titles)}]");
        }
        Require((await session.DetailsAsync(addedAfterRestore)).Summary.Id == addedAfterRestore &&
            !await session.RestoreVerificationPendingAsync() && !await session.RestorePublicationPausedAsync(),
            "the edit is kept, the restore record is retired and sync is no longer paused");
        var settled = server.VaultPuts;
        Require((await session.SynchronizeAsync(request, transport: server, trigger: "interval")).IsVerifiedCurrent &&
            server.VaultPuts == settled, "the published restoration settles without another PUT");

        // The server changes after the confirmation: Sparta does not overwrite the newer version.
        var again = (await session.RecoveryAsync()).First(item => item.Hash == initial.Hash);
        var second = await session.PrepareRestoreOverwriteAsync(request, server);
        await session.RestoreSnapshotAsync(again, again.Hash, second);
        using (var peer = KdbxFile.Open(server.Contents, key))
        {
            Add(peer, "Peer edit after confirmation");
            server.Contents = Save(peer, key).Bytes;
        }
        var newer = server.Contents;
        var refused = await session.SynchronizeAsync(request, transport: server, trigger: "manual");
        Require(refused.Review is { Reason: SyncReviewReason.RestoredVault, Cause: "restore_server_changed" } &&
            server.VaultPuts == settled && server.Contents.SequenceEqual(newer) &&
            await session.LocalEncryptedHashAsync() == initial.Hash,
            $"a server change after the confirmation is not overwritten, observed {refused.Result}/{refused.Review?.Cause}");
        Console.WriteLine("PASS 0.95 restore: server copy kept first, automatic sync paused with no requests, manual Sync makes one verified PUT, newer server not overwritten.");
    }

    private static async Task CheckDiagnosticFailures(string folder)
    {
        Directory.CreateDirectory(folder);
        var log = new PilotLog(Path.Combine(folder, "logs"));
        PilotLog.Configure(DiagnosticLevel.Verbose, 7);
        try
        {
            foreach (var (error, phase) in new[]
            {
                (HttpRequestError.NameResolutionError, "dns"),
                (HttpRequestError.ConnectionError, "connection"),
                (HttpRequestError.SecureConnectionError, "tls")
            })
            {
                using var client = new HttpClient(new DiagnosticFailureHandler((_, _) =>
                    throw new HttpRequestException(error, "PRIVATE synthetic credentials should stay out of the log")));
                try { await new Dav(client, Remote, log.Begin()).Get("fixture_network", default); }
                catch (PilotFailure) { }
                Require(log.Export().Contains($"\"network_phase\":\"{phase}\""), $"diagnostic phase {phase} captured");
            }
            foreach (var status in new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden,
                HttpStatusCode.TooManyRequests, HttpStatusCode.ServiceUnavailable })
            {
                using var client = new HttpClient(new DiagnosticFailureHandler((_, _) =>
                    Task.FromResult(new HttpResponseMessage(status))));
                try { await new Dav(client, Remote, log.Begin()).Get("fixture_http_status", default); }
                catch (PilotFailure) { }
                Require(log.Export().Contains($"\"status\":{(int)status}"), "actual response status captured");
            }
            using (var caller = new CancellationTokenSource())
            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(caller.Token))
            using (var client = new HttpClient(new DiagnosticFailureHandler((_, _) => throw new OperationCanceledException())))
            {
                budget.Cancel();
                try { await new Dav(client, Remote, log.Begin(), caller.Token).Get("fixture_header_timeout", budget.Token); }
                catch (PilotFailure) { }
            }
            var path = Path.Combine(folder, "synthetic-failed-save.kdbx");
            using var seed = KdbxDocument.Create("Synthetic sharing test", Quick);
            using var key = Key();
            var encrypted = Save(seed, key);
            Vault.SaveEncryptedCopy(path, encrypted);
            using var vault = Vault.Open(path, Key(), default);
            vault.SetEntry(new(null, seed.Identity, "Synthetic local edit", "", "", "", null));
            using (var hold = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                try
                {
                    vault.Save(log.Begin());
                    throw new InvalidOperationException("The sharing fixture did not block local replacement.");
                }
                catch (IOException) { }
            }
            var exported = log.Export();
            Require(Vault.ReadFile(path).Hash == encrypted.Hash && exported.Contains("\"stage\":\"atomic_replace\"") &&
                exported.Contains("\"cancellation_source\":\"operation_deadline\"") &&
                !exported.Contains("PRIVATE synthetic credentials"), "timeout and precise failed installation are sanitized and preserve the original");
            Console.WriteLine("PASS 0.95 Verbose failure telemetry: DNS, TCP, TLS classification, HTTP 401/403/429/503, deadline and local sharing failure.");
        }
        finally { PilotLog.Configure(DiagnosticLevel.Normal, 7); }
    }

    private sealed class DiagnosticFailureHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

    private static void CheckDiagnosticRotation(string folder)
    {
        Directory.CreateDirectory(folder);
        var settingsPath = Path.Combine(folder, "synthetic-settings.json");
        File.WriteAllText(settingsPath, """{"Schema":1,"Preferences":{"LogRetentionDays":14},"Profiles":[]}""");
        var preferences = new ProfileStore(settingsPath);
        Require(preferences.Preferences().LogRetentionDays == 7, "unmarked historical fourteen-day default migrates");
        preferences.SavePreferences(preferences.Preferences() with { LogRetentionDays = 14 });
        Require(preferences.Preferences().LogRetentionDays == 14, "an explicitly selected fourteen days survives restart");
        preferences.SavePreferences(preferences.Preferences() with { LogRetentionDays = 30 });
        Require(preferences.Preferences().LogRetentionDays == 30, "other customized retention survives restart");
        var now = DateTimeOffset.UtcNow.Date.AddHours(8);
        var time = new DateTimeOffset(now, TimeSpan.Zero);
        var log = new PilotLog(folder, () => time);
        PilotLog.Configure(DiagnosticLevel.Verbose, 7);
        try
        {
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var operation = log.Begin();
            for (var index = 0; index < 2000; index++)
                operation.Write("rotation_fixture", ("result", "synthetic diagnostic entry"), ("count", index));
            var written = stopwatch.ElapsedMilliseconds;
            var oldPath = Path.Combine(folder, $"SpartaVault-sanitized-{time:yyyy-MM-dd}.jsonl");
            var currentLength = new FileInfo(oldPath).Length;
            using (var pad = File.Open(oldPath, FileMode.Append))
            {
                pad.SetLength(PilotLog.MaxFileBytes - 10);
                pad.Position = pad.Length - 1;
                pad.WriteByte((byte)'\n');
            }
            operation.Write("rotation_size_marker");
            Require(Directory.GetFiles(folder, "*.gz").Length > 0 && log.Export().Contains("rotation_size_marker") &&
                new FileInfo(oldPath).Length < PilotLog.MaxFileBytes && currentLength <= PilotLog.MaxFileBytes,
                "size rotation compresses a closed file and can export its records");
            time = time.AddDays(1);
            Parallel.For(0, 32, index =>
            {
                log.Begin().Write("rotation_concurrent", ("count", index));
                if (index % 8 == 0) log.EnforceRetention();
            });
            Require(!File.Exists(oldPath) && File.Exists(oldPath + ".gz") &&
                log.Export().Contains("rotation_size_marker") && log.Export().Contains("rotation_concurrent"),
                "date rotation and concurrent writers preserve records across compression");

            var unrelated = Path.Combine(folder, "Sparta-diagnostics-export-test.jsonl");
            File.WriteAllText(unrelated, "External export");
            var expired = Path.Combine(folder, "SpartaVault-sanitized-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.jsonl");
            File.WriteAllText(expired, "Old diagnostic");
            File.SetLastWriteTimeUtc(expired, time.UtcDateTime.AddDays(-8));
            log.EnforceRetention();
            Require(!File.Exists(expired) && File.Exists(unrelated), "seven-day expiration is limited to recognized diagnostic names");

            for (var index = 0; index < 51; index++)
            {
                var archive = Path.Combine(folder, $"SpartaVault-sanitized-{index:x32}.jsonl.gz");
                using (var file = File.Create(archive)) file.SetLength(PilotLog.MaxFileBytes);
                File.SetLastWriteTimeUtc(archive, time.UtcDateTime.AddHours(-72 - index));
            }
            log.EnforceRetention();
            var storage = log.Storage();
            Require(storage.Bytes <= PilotLog.MaxStorageBytes && storage.LimitedByStorage && storage.Oldest is not null &&
                Directory.GetFiles(folder, "*.jsonl").Any(file => Path.GetFileName(file).Contains(time.ToString("yyyy-MM-dd"))),
                "the oldest closed logs are pruned under the ceiling while the active log is retained");
            var export = Path.Combine(folder, "separate-export.jsonl");
            log.ExportTo(export);
            Require(File.ReadAllText(export).Contains("rotation_size_marker") && File.Exists(unrelated),
                "file export reads surviving compressed history while protecting user exports");
            Console.WriteLine($"PASS 0.95 diagnostic rotation: 2,000 synthetic writes in {written} ms; date, size, gzip, export, concurrent cleanup, expiry and {storage.Bytes:N0} bytes after ceiling enforcement.");
        }
        finally { PilotLog.Configure(DiagnosticLevel.Normal, 7); }
    }
}
