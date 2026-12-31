using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task CheckManagedStorage()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta-managed-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            CheckEnvelopeEncryption(folder);
            await CheckManagedKeyAttempts(folder);
            await CheckManagedMigration(folder);
            CheckManagedGenerations(folder);
            await MeasureManagedOpening(folder);
            CheckNativeManagedKeyCredential();
            await CheckDiagnosticControls(folder);
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task CheckManagedKeyAttempts(string folder)
    {
        const string password = "Disposable managed key test";
        var file = Path.Combine(folder, "source.kdbx");
        var original = Path.Combine(folder, "original.key");
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(original, keyBytes);
        using (var composite = KdbxKey.Create(password, true, keyBytes))
        using (Vault.Create(file, "Synthetic managed record", composite, default, Quick)) { }
        var before = Vault.ReadFile(file);

        var root = Path.Combine(folder, "ManagedKeys");
        Directory.CreateDirectory(root);
        var credentials = new MemoryCredentials();
        var warnings = new List<string>();
        ManagedKeys Restart() => new(() => root, credentials, warnings.Add);
        var service = Restart();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        service.Enroll(first, keyBytes, true);
        service.Enroll(second, keyBytes, true);
        var firstRecord = credentials.Records.Single(pair => pair.Key.Profile == first);
        var secondRecord = credentials.Records.Single(pair => pair.Key.Profile == second);
        Require(!firstRecord.Value.SequenceEqual(secondRecord.Value), "independent AES keys");
        var reads = credentials.Reads;
        Require(service.Status(first).Configured && service.Status(second).Configured && credentials.Reads == reads,
            "managed enumeration reads no encryption keys");
        var firstBlob = Path.Combine(root, first.ToString("N"), firstRecord.Key.Record.ToString("N") + ".key");
        var secondBlob = Path.Combine(root, second.ToString("N"), secondRecord.Key.Record.ToString("N") + ".key");
        Require(File.ReadAllBytes(firstBlob).AsSpan().IndexOf(keyBytes) < 0, "no plaintext in stored record");

        Vault Unlock(Guid profile, string secret) =>
            service.Authenticate(profile, secret, true, key => Vault.Open(file, key, default), default);
        string Fail(Guid profile, string expected)
        {
            try { using var ignored = Unlock(profile, "deliberately incorrect"); }
            catch (PilotFailure failure) when (failure.Code == expected) { return failure.Message; }
            throw new InvalidOperationException("Expected managed authentication refusal " + expected);
        }

        Require(!Fail(first, "incorrect_database_credentials").Contains("One attempt"), "first failure");
        service = Restart();
        Require(Fail(first, "incorrect_database_credentials").Contains("One attempt"), "second failure after service recreation");
        using (Unlock(first, password)) { }
        Require(!Fail(first, "incorrect_database_credentials").Contains("One attempt"), "successful reset");
        Require(!Fail(second, "incorrect_database_credentials").Contains("One attempt"), "independent vault attempt counter");

        try
        {
            service.Authenticate(first, password, true, key => Vault.Open(file + ".missing", key, default), default);
            throw new InvalidOperationException("Missing database unexpectedly opened.");
        }
        catch (FileNotFoundException) { }
        try
        {
            service.Authenticate<Vault>(first, password, true, _ => throw new OperationCanceledException(), default);
            throw new InvalidOperationException("Cancelled attempt unexpectedly opened.");
        }
        catch (OperationCanceledException) { }

        using (var held = File.OpenRead(firstBlob))
        {
            Require(Fail(first, "incorrect_database_credentials").Contains("One attempt"), "missing file and cancellation did not count");
            service = Restart();
            Fail(first, "managed_key_original_required");
            Require(File.Exists(firstBlob) && !credentials.Records.ContainsKey(firstRecord.Key) &&
                service.Status(first) is { Configured: false, OriginalRequired: true }, "third failure invalidates before deletion");
            reads = credentials.Reads;
            Fail(first, "managed_key_original_required");
            Require(credentials.Reads == reads, "invalidated file is never reused");
        }
        service = Restart();
        service.RetryCleanup();
        Require(!File.Exists(firstBlob) && warnings.SequenceEqual(["attempt_limit"]), "cleanup after restart and sanitized warning");

        // Offline original-file recovery and explicit enrollment use the production session methods.
        var profiles = new ProfileStore(Path.Combine(folder, "keys-settings.json"));
        var stored = profiles.Save(new(first, "Disposable local vault", file, null, null));
        await using (var session = new VaultSession())
        {
            await session.OpenProfileAsync(profiles, stored, service, password, original, true, false);
            Require(!service.Status(first).Configured, "original-file recovery does not reenroll the record");
            await session.EnrollManagedKeyAsync(profiles, stored, service, original, password, true);
            await session.LockAsync();
            File.Move(original, original + ".moved");
            await session.OpenProfileAsync(profiles, stored, service, password, null, true, true);
        }
        var newRecord = credentials.Records.Single(pair => pair.Key.Profile == first);
        Require(!newRecord.Value.SequenceEqual(firstRecord.Value), "new enrollment uses a fresh key");
        var newBlob = Path.Combine(root, first.ToString("N"), newRecord.Key.Record.ToString("N") + ".key");
        File.Copy(secondBlob, newBlob, overwrite: true);
        Fail(first, "managed_key_original_required");
        Require(warnings.Last() == "record_authentication_failed" && !File.Exists(newBlob), "cross-profile substitution invalidates");
        using (Unlock(second, password)) { }
        Require(Vault.ReadFile(file).Hash == before.Hash && File.ReadAllBytes(original + ".moved").SequenceEqual(keyBytes),
            "vault and original key are unchanged");
        service.Remove(second);
        CryptographicOperations.ZeroMemory(keyBytes);
        Console.WriteLine("Managed key limit, restart, isolation, recovery, substitution and deferred cleanup passed.");
    }

    private static async Task CheckManagedMigration(string folder)
    {
        var profileFile = Path.Combine(folder, "migration-settings.json");
        var storage = Directory.CreateDirectory(Path.Combine(folder, "Vaults")).FullName;
        var stateRoot = Path.Combine(folder, "migration-sync");
        var manager = new ManagedVaults(() => storage, new MemoryCredentials(), stateRoot);
        var keys = new ManagedKeys(() => folder, new MemoryCredentials(), _ => { });
        const string password = "Synthetic migration fixture";
        var source = Path.Combine(Directory.CreateDirectory(Path.Combine(folder, "legacy")).FullName, "same.kdbx");
        Snapshot ancestor;
        Snapshot pending;
        string identity;
        using (var vault = Vault.Create(source, "Original migration identity", KdbxKey.Create(password), default, Quick))
        {
            ancestor = Vault.ReadFile(source);
            identity = vault.Identity;
            vault.SetEntry(new(null, vault.Document.Identity, "Pending local edit", "", "", "", null));
            pending = vault.Save();
        }

        var profiles = new ProfileStore(profileFile);
        var profile = profiles.Save(new(Guid.NewGuid(), "Friendly migration profile", source, Remote.AbsoluteUri, "synthetic"),
            "synthetic WebDAV credential");
        var baseline = new VerifiedBaseline(source, Remote, identity, stateRoot, null);
        Require(baseline.Commit(ancestor, ancestor, WriteProtection.None, "synthetic"), "pre-migration verified baseline");
        var recovery = new VaultRecovery(source, null);
        using (recovery.Lock())
        using (var original = Vault.Open(source, KdbxKey.Create(password), default))
        {
            var journal = new PublicationJournal(baseline, recovery, original, null);
            journal.Mark(journal.Prepare(ancestor, pending, baseline.Read()?.Record, null, WriteProtection.Unconditional), "uncertain");
        }

        // Simulate interruption after ciphertext was installed but before the profile was committed.
        var directory = Guid.NewGuid();
        var staged = manager.Destination(directory);
        var stageEnvelope = manager.Provision(directory, profile.Id);
        Vault.WriteNewFile(staged, pending, stageEnvelope);
        VerifiedBaseline.WriteRecord(Path.Combine(storage, profile.Id.ToString("N") + ".migration.json"),
            new { Version = 1, Profile = profile.Id, Directory = directory, Source = source, Hash = pending.Hash });
        await using var session = new VaultSession();
        try
        {
            await session.OpenProfileAsync(profiles, profile, keys, manager, "wrong", null, true, false, default);
            throw new InvalidOperationException("Unauthenticated migration unexpectedly succeeded.");
        }
        catch (VaultOperationException failure) when (failure.Code == "incorrect_database_credentials") { }
        Require(profiles.FindByVaultPath(source) == profile, "unauthenticated attempt leaves association untouched");
        var opened = await session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default);
        Require(opened.Path == staged && opened.RootGroup == new Guid(Convert.FromHexString(identity)) &&
            await session.LocalEncryptedHashAsync() == pending.Hash && Vault.ReadFile(source).Hash == pending.Hash &&
            File.ReadAllBytes(staged).AsSpan(0, 4).SequenceEqual("SVE!"u8), "exact pending ciphertext migrated into an outer envelope");
        var explicitExport = Path.Combine(folder, "user-authorized-export.kdbx");
        await session.ExportCurrentAsync(explicitExport);
        Require(Vault.ReadFile(explicitExport).Hash == pending.Hash, "explicit KDBX export preserves exact underlying bytes");
        await session.LockAsync();

        profiles = new ProfileStore(profileFile);
        var migrated = profiles.FindByVaultPath(source)!;
        Require(migrated.ManagedVaultDirectory == directory && migrated.VaultPath == staged && migrated.Name == profile.Name &&
            profiles.ReadWebDavPassword(migrated) == "synthetic WebDAV credential", "stable profile and DPAPI scope after restart");
        using (var vault = manager.Open(profiles, migrated, KdbxKey.Create(password), default))
        {
            var migratedBaseline = vault.Baseline(Remote, stateRoot, null);
            var relocatedRecovery = vault.Recovery();
            var journal = new PublicationJournal(migratedBaseline, relocatedRecovery, vault, null);
            Require(Path.GetFileName(migratedBaseline.DirectoryPath) == Path.GetFileName(baseline.DirectoryPath) &&
                journal.Read()?.Phase == "uncertain",
                "publication journal and referenced snapshots survive migration");
            var legacyIntent = File.ReadAllBytes(journal.Manifest);
            using (var migratedPeer = new DavFixture(pending.Bytes))
            using (var migratedClient = new HttpClient(migratedPeer))
            {
                var result = await TwoInputSync.Run(vault, migratedClient, Remote,
                    new SyncOptions(SyncMode.Intelligent) { StateDirectory = stateRoot, Delay = static (_, _) => Task.CompletedTask },
                    verifiedAtomic: false, default);
                Require(result.IsVerifiedCurrent && migratedPeer.VaultPuts == 0 &&
                    migratedPeer.VaultReads == 2 && journal.Read() is null &&
                    relocatedRecovery.ReadSnapshot(pending.Hash)?.Hash == pending.Hash,
                    "R3 recovers an R2 uncertain journal by fresh verification and retains its protected snapshots");
            }
            // Exercise the historical reader against the identical disposable journal too.
            File.WriteAllBytes(journal.Manifest, legacyIntent);
            using var fixture = new DavFixture(pending.Bytes);
            using var client = new HttpClient(fixture);
            var outcome = await VaultSync.Run(vault, client, Remote,
                new SyncOptions(SyncMode.Intelligent, false) { StateDirectory = stateRoot }, default);
            Require(outcome.IsVerifiedCurrent && fixture.VaultAttempts == 0,
                "later synchronization reconciles uncertain publication by verification");
            vault.SetEntry(new(null, vault.Document.Identity, "Post-migration local edit", "", "", "", null));
            var published = await VaultSync.Run(vault, client, Remote,
                new SyncOptions(SyncMode.Intelligent, false) { Delay = static (_, _) => Task.CompletedTask }, default);
            Require(published.IsVerifiedCurrent && fixture.VaultPuts == 1 &&
                Snapshot.ComputeHash(fixture.Contents) == vault.SavedHash, "managed envelope publishes exact underlying KDBX");
            Snapshot.RequireVault(fixture.Contents);
            Require(File.ReadAllBytes(vault.Path).AsSpan(0, 4).SequenceEqual("SVE!"u8) &&
                File.ReadAllBytes(vault.RecoveryPath).AsSpan(0, 4).SequenceEqual("SVE!"u8) &&
                Directory.EnumerateFiles(migratedBaseline.DirectoryPath, "*.kdbx").All(path =>
                    File.ReadAllBytes(path).AsSpan(0, 4).SequenceEqual("SVE!"u8)),
                "active, previous and persistent baseline remain wrapped after publication");
        }

        await session.OpenProfileAsync(profiles, migrated, keys, manager, password, null, true, false, default);
        var currentExport = Path.Combine(folder, "authenticated-current.kdbx");
        await session.ExportCurrentAsync(currentExport);
        using (var remote = new DavFixture(File.ReadAllBytes(currentExport)))
            Require((await session.RefreshOnOpenAsync(Remote.AbsoluteUri, migrated.WebDavUser!, "synthetic", default, remote)).IsVerifiedCurrent,
                "managed restore only becomes available after current peer authentication");
        var restore = (await session.RecoveryAsync()).First(item => item.Hash == pending.Hash);
        await session.RestoreSnapshotAsync(restore, pending.Hash);
        Require(await session.LocalEncryptedHashAsync() == pending.Hash &&
            File.ReadAllBytes(staged).AsSpan(0, 4).SequenceEqual("SVE!"u8),
            "managed recovery restores exact logical ciphertext without removing the outer envelope");
        await session.LockAsync();

        var other = Path.Combine(Directory.CreateDirectory(Path.Combine(folder, "other")).FullName, "same.kdbx");
        File.Copy(source, other);
        var second = profiles.Save(new(Guid.NewGuid(), "Other profile", other, Remote.AbsoluteUri, "test"));
        var duplicate = await session.OpenProfileAsync(profiles, second, keys, manager, password, null, true, false, default);
        Require(duplicate.Path != opened.Path && Path.GetFileName(duplicate.Path) == Path.GetFileName(opened.Path),
            "duplicate filenames use independent managed directories");
        Console.WriteLine("Authenticated migration, interruption, restart, pending ciphertext, recovery and journal verification passed.");
    }

    private static void CheckNativeManagedKeyCredential()
    {
        var native = new WindowsManagedKeyCredentials();
        var localVault = new WindowsManagedKeyCredentials(vaultEnvelope: true);
        var profile = Guid.NewGuid();
        var record = Guid.NewGuid();
        var secret = RandomNumberGenerator.GetBytes(32);
        var distinct = RandomNumberGenerator.GetBytes(32);
        try
        {
            native.Write(profile, record, secret);
            localVault.Write(profile, record, distinct);
            var actual = new WindowsManagedKeyCredentials().Read(profile, record);
            try
            {
                Require(actual is not null && actual.SequenceEqual(secret) && native.Read(Guid.NewGuid(), record) is null,
                    "Windows Credential Manager generic local-machine record is scoped to the profile and record");
            }
            finally { if (actual is not null) CryptographicOperations.ZeroMemory(actual); }
            native.Delete(profile, record);
            var untouched = localVault.Read(profile, record);
            try
            {
                Require(untouched is not null && untouched.SequenceEqual(distinct) && !secret.SequenceEqual(distinct),
                    "removing Key A leaves the independently generated Key B intact");
            }
            finally { if (untouched is not null) CryptographicOperations.ZeroMemory(untouched); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(distinct);
            native.Delete(profile, record);
            localVault.Delete(profile, record);
        }
        Require(native.Read(profile, record) is null, "native credential deletion");
        Console.WriteLine("Synthetic Windows Credential Manager round trip passed.");
    }

    private static async Task CheckDiagnosticControls(string folder)
    {
        var logFolder = Path.Combine(folder, "logs");
        var log = new PilotLog(logFolder);
        const string marker = "DO-NOT-RECORD-SYNTHETIC-HEADER";
        try
        {
            PilotLog.Configure(DiagnosticLevel.Normal, 14);
            log.Begin().Write("managed_key_invalidated", ("severity", "warning"), ("reason", "attempt_limit"));
            log.Begin().Write("baseline_committed", ("sha256", new string('A', 64)));
            Require(log.Export().Contains("managed_key_invalidated") && !log.Export().Contains("baseline_committed"),
                "normal keeps the security warning and omits operational details");

            PilotLog.Configure(DiagnosticLevel.Detailed, 14);
            log.Begin().Write("baseline_committed", ("sha256", new string('B', 64)));
            Require(log.Export().Contains("baseline_committed") && !log.Export().Contains(new string('B', 64)),
                "detailed applies at runtime and omits verbose fields");

            PilotLog.Configure(DiagnosticLevel.Verbose, 14);
            using var client = new HttpClient(new DiagnosticHeaders(marker));
            await new Dav(client, Remote, log.Begin()).Get("verification_fixture", default);
            var exported = log.Export();
            Require(exported.Contains("http_response") && exported.Contains("GET") &&
                exported.Contains("0123456789abcdef-YYZ") && !exported.Contains(marker),
                "verbose includes a strictly shaped Ray identifier while dropping raw validators and invalid header values");

            var otherSession = Path.Combine(logFolder, "SpartaVault-sanitized-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.jsonl");
            File.WriteAllText(otherSession, "{\"session\":\"unrelated\",\"event\":\"different_session\"}");
            Require(PilotLog.EffectiveLevel == DiagnosticLevel.Verbose && log.Export().Contains("different_session") &&
                !log.Export(currentSessionOnly: true).Contains("different_session") &&
                log.Export(currentSessionOnly: true).Contains("http_response"), "session export scopes sanitized records");
            var unavailable = Path.Combine(folder, "unavailable-logs");
            File.WriteAllText(unavailable, "directory blocked by disposable file");
            new PilotLog(unavailable).Begin().Write("workspace_failed");
            Require(PilotLog.HasWriteFailure, "log failure visible without interrupting other work");
            log.Begin().Write("sync_mode");
            Require(!PilotLog.HasWriteFailure, "logging status clears after a successful write");

            var stale = Path.Combine(logFolder, "SpartaVault-sanitized-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.jsonl");
            File.WriteAllText(stale, "old record");
            File.SetLastWriteTimeUtc(stale, DateTime.UtcNow.AddDays(-16));
            log.EnforceRetention();
            Require(!File.Exists(stale), "diagnostic retention");
            var originalEvidence = Path.Combine(logFolder, "publication.json");
            File.WriteAllText(originalEvidence, "disposable evidence");
            log.Clear();
            Require(log.Export().Length == 0 && File.Exists(originalEvidence), "diagnostic clearing is separate from durable evidence");
        }
        finally { PilotLog.Configure(DiagnosticLevel.Normal, 14); }
        Console.WriteLine("Diagnostic runtime filtering, sanitized export, retention and evidence separation passed.");
    }

    private sealed class DiagnosticHeaders(string marker) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
            response.Headers.TryAddWithoutValidation("ETag", "\"" + marker + "\"");
            response.Headers.TryAddWithoutValidation("CF-Ray", "0123456789abcdef-YYZ");
            response.Headers.TryAddWithoutValidation("CF-Cache-Status", marker);
            return Task.FromResult(response);
        }
    }

    private sealed class MemoryCredentials : IManagedKeyCredentials
    {
        public Dictionary<(Guid Profile, Guid Record), byte[]> Records { get; } = [];
        public int Reads;
        public Guid? DeleteFailure;
        public void Write(Guid profile, Guid record, byte[] key) => Records[(profile, record)] = key.ToArray();
        public byte[]? Read(Guid profile, Guid record)
        {
            Reads++;
            return Records.GetValueOrDefault((profile, record))?.ToArray();
        }
        public void Delete(Guid profile, Guid record)
        {
            if (record == DeleteFailure)
            {
                DeleteFailure = null;
                throw new IOException("Synthetic credential cleanup interruption.");
            }
            Records.Remove((profile, record));
        }
    }
}
