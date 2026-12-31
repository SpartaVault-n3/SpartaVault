using System.Security.Cryptography;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// Sparta-managed local copies of WebDAV vaults: one private folder per profile holding the encrypted vault, its
/// envelope generations and fallbacks. Used when a WebDAV vault is opened, migrated or recovered.
/// </summary>
internal sealed partial class ManagedVaults(Func<string> root, IManagedKeyCredentials? storageKeys = null, string? legacyStateRoot = null,
    Func<string?>? preferredRoot = null)
{
    internal static ManagedVaults Default { get; } = new(() => ManagedStorage.Root("Vaults"), preferredRoot: () => PreferredRoot);
    private readonly IManagedKeyCredentials credentials = storageKeys ?? new WindowsManagedKeyCredentials(vaultEnvelope: true);

    /// <summary>
    /// 1.1 B1: the Sparta-owned folder chosen in Settings for new protected copies (null: the private AppData default).
    /// Existing profiles keep the root recorded in them; only an explicit move changes it.
    /// </summary>
    internal static string? PreferredRoot { get; set; }

    /// <summary>The stable private application folder (always the AppData default): journals and intents live here.</summary>
    internal string StableRoot => root();

    /// <summary>The root for a new protected copy, verified now; null stands for the default.</summary>
    internal string? NewCopyRoot() => preferredRoot?.Invoke() is { } chosen ? ManagedRootPolicy.VerifyRoot(chosen) : null;

    internal string RootFor(string? managedRoot) => managedRoot is null ? root() : ManagedRootPolicy.VerifyRoot(managedRoot);

    public string Destination(Guid directory, string? managedRoot = null) =>
        Path.Combine(ManagedStorage.Child(RootFor(managedRoot), directory), "vault.kdbx");

    /// <summary>The copy a profile names, after verifying its root again (B3: validation at every storage use).</summary>
    internal string Destination(VaultProfile profile) =>
        Destination(profile.ManagedVaultDirectory ?? throw new ArgumentException("Select a managed WebDAV profile."), profile.ManagedRoot);

    public LocalVaultEnvelope Provision(Guid directory, Guid profile, string? managedRoot = null)
    {
        var path = Destination(directory, managedRoot);
        if (ManagedStorage.ExistsRegular(path) && !LocalVaultEnvelope.IsProvisioned(Path.GetDirectoryName(path)!))
            throw new PilotFailure("vault_envelope_key_unavailable", "An existing local vault needs protection review before it can be replaced.");
        return LocalVaultEnvelope.Provision(Path.GetDirectoryName(path)!, profile, credentials);
    }

    internal Snapshot ReadStored(VaultProfile profile, CancellationToken token)
    {
        if (profile.ManagedVaultDirectory is null)
            return Vault.ReadFile(profile.VaultPath);
        var path = Destination(profile);
        if (!ManagedStorage.PathEquals(path, profile.VaultPath)) throw ManagedStorage.UnsafeStorage();
        var envelope = new VaultGenerations(Path.GetDirectoryName(path)!, profile.Id, credentials).Open(token);
        return envelope.Read(path, EnvelopePurpose.Active, "active", token);
    }

    internal Vault Open(ProfileStore profiles, VaultProfile profile, KdbxKey key, CancellationToken token, bool rotate = true, PilotOperation? log = null)
    {
        if (profile.ManagedVaultDirectory is not null)
        {
            RequireNoTransition(profile);
            var path = Destination(profile);
            if (!ManagedStorage.PathEquals(path, profile.VaultPath)) throw ManagedStorage.UnsafeStorage();
            using var held = new VaultRecovery(path, null).Lock();
            var envelope = new VaultGenerations(Path.GetDirectoryName(path)!, profile.Id, credentials).Open(token);
            var managed = Vault.Open(path, key, token, envelope, log);
            try
            {
                managed.SyncStatePath = profile.EffectiveSyncScope ?? "";
                // B3: a copy left behind by a committed move is removed only now, after this copy authenticated and
                // before any key rotation, so no retained data ever loses the key it needs.
                if (FinishRelocation(profile) && rotate) managed.RotateEnvelope(token);
                return managed;
            }
            catch { managed.Dispose(); throw; }
        }

        if (profile.Endpoint is null) return Vault.Open(profile.VaultPath, key, token, log: log);

        return profiles.UpdateStorage(profile, current =>
        {
            using var held = new VaultRecovery(current.VaultPath, null).Lock();
            using var source = File.OpenRead(current.VaultPath);
            var ciphertext = Snapshot.ReadBounded(source, token).GetAwaiter().GetResult();
            var snapshot = new Snapshot(ciphertext);
            // Authenticate before writing a migration intent or copying any state.
            using var document = Vault.Authenticate(snapshot, key, token, log, "local");
            var vault = CopyAuthenticated(current, snapshot, key, Convert.ToHexString(document.Identity.ToByteArray()), token, out var id, out var copyRoot);
            var updated = current with { VaultPath = vault.Path, ManagedVaultDirectory = id, OriginalVaultPath = current.VaultPath, ManagedRoot = copyRoot };
            return (updated, vault);
        });
    }

    internal IReadOnlyList<RecoveryItem> AvailableRecovery(VaultProfile profile)
    {
        var (path, generations) = RecoveryLocation(profile);
        var identity = generations.RecordedIdentity?.ToString("N") ?? "";
        return Enum.GetValues<RecoveryStore>().SelectMany(store => new VaultRecovery(path, null, store).List(identity))
            .OrderByDescending(item => item.LastWriteTime).ToArray();
    }

    internal void ExportRecovery(VaultProfile profile, RecoveryItem item, KdbxKey key, string destination,
        CancellationToken token)
    {
        var (path, generations) = RecoveryLocation(profile);
        var expected = generations.RecordedIdentity;
        var recoveryFolder = new VaultRecovery(path, null, item.Store).Folder;
        ManagedStorage.RequireRegular(recoveryFolder, directory: true);

        // Historical reads authenticate the selected recovery role and generation. Do not
        // invoke generation recovery, which can finish an interrupted active-file replacement.
        var envelope = LocalVaultEnvelope.Open(Path.GetDirectoryName(path)!, profile.Id, credentials);
        var recovery = new VaultRecovery(path, null, item.Store, envelope);
        var snapshot = recovery.ReadSnapshot(item.Hash) ??
            throw new PilotFailure("recovery_missing_or_changed", "The selected encrypted version is missing or changed.");
        using var authenticated = KdbxFile.Open(snapshot.Bytes, key, token);
        if (expected is null)
        {
            // A first-generation profile can establish its identity by reading the existing
            // active ciphertext directly, without opening a write session or rotating keys.
            var active = envelope.Read(path, EnvelopePurpose.Active, "active", token);
            using var activeDatabase = KdbxFile.Open(active.Bytes, key, token);
            expected = activeDatabase.Identity;
        }
        if (authenticated.Identity != expected)
            throw new PilotFailure("incompatible_database_identity", "This snapshot belongs to a different vault.");
        token.ThrowIfCancellationRequested();
        Vault.SaveEncryptedCopy(destination, snapshot);
    }

    /// <summary>Tests only: the named steps of a recovery.</summary>
    internal Action<string>? RecoveryStep { get; set; }

    internal Vault Recover(ProfileStore profiles, VaultProfile profile, KdbxKey key, RecoveryItem? historical,
        Snapshot? remote, CancellationToken token, PilotOperation? log = null, bool requireMissing = false)
    {
        return profiles.UpdateStorage(profile, current =>
        {
            if (requireMissing && current.ManagedVaultDirectory is null)
            {
                using var source = new VaultRecovery(current.VaultPath, null).Lock();
                RequireMissing(current.VaultPath);
                var download = remote ?? throw new ArgumentException("Download the WebDAV vault first.");
                using var authenticatedRemote = Vault.Authenticate(download, key, token, log, "remote");
                var copied = CopyAuthenticated(current, download, key,
                    Convert.ToHexString(authenticatedRemote.Identity.ToByteArray()), token, out var directory, out var copyRoot);
                return (current with { VaultPath = copied.Path, ManagedVaultDirectory = directory, OriginalVaultPath = current.VaultPath,
                    ManagedRoot = copyRoot }, copied);
            }

            var (path, generations) = RecoveryLocation(current);
            var recovery = new VaultRecovery(path, null);
            using var held = recovery.Lock();
            if (requireMissing)
            {
                // Resolve any committed local installation before deciding whether a copy exists.
                _ = generations.Open(token);
                RequireMissing(path);
            }
            Snapshot snapshot;
            if (historical is { } item)
            {
                // Resolve the selected history under the profile and role binding in its original
                // envelope. The active encryption key need not be available for that read.
                var envelope = generations.Open(token);
                snapshot = new VaultRecovery(path, null, item.Store, envelope).ReadSnapshot(item.Hash) ??
                    throw new PilotFailure("recovery_missing_or_changed", "The selected encrypted version is missing or changed.");
            }
            else snapshot = remote ?? throw new ArgumentException("Select a recovery source.");

            using var authenticated = Vault.Authenticate(snapshot, key, token, log, historical is null ? "remote" : "recovery");
            if (generations.RecordedIdentity is Guid expected && expected != authenticated.Identity ||
                generations.RecordedIdentity is null && historical is null && !requireMissing)
                throw new PilotFailure("recovery_identity_unavailable", "This source does not establish the identity of this local vault.");

            token.ThrowIfCancellationRequested();
            // Preserve the old outer ciphertext verbatim at activation. Its inner bytes
            // are unavailable, so the restore record identifies the installed encrypted recovery copy.
            // Written at the commit, not before: a recovery cancelled earlier must leave no record of a restore that never happened.
            var installed = generations.ActivateRecovery(snapshot, authenticated.Identity, historical is not null, token, requireMissing,
                committing: requireMissing ? null : () => recovery.RecordRestore(snapshot, (string?)null), RecoveryStep);
            var opened = Vault.Open(path, key, CancellationToken.None, installed, log);
            opened.SyncStatePath = current.EffectiveSyncScope ?? "";
            return (current, opened);
        });
    }

    private static void RequireMissing(string path)
    {
        if (ManagedStorage.ExistsRegular(path))
            throw new PilotFailure("local_copy_appeared", "A local copy is available. Reopen it to preserve local changes.");
    }

    private (string Path, VaultGenerations Generations) RecoveryLocation(VaultProfile profile)
    {
        if (profile.Endpoint is null || profile.ManagedVaultDirectory is null)
            throw new ArgumentException("Select a managed WebDAV profile.");
        RequireNoTransition(profile);
        var path = Destination(profile);
        if (!ManagedStorage.PathEquals(path, profile.VaultPath)) throw ManagedStorage.UnsafeStorage();
        return (path, new VaultGenerations(Path.GetDirectoryName(path)!, profile.Id, credentials));
    }

    internal void UseForLocalArtifacts(Vault vault, CancellationToken token)
    {
        var deviceRoot = root();
        var record = LocalRecord(deviceRoot, vault.Path, vault.Identity);
        var lockPath = record + ".lock";
        ManagedStorage.ExistsRegular(lockPath);
        using var gate = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var scope = ManagedStorage.ExistsRegular(record) ? VerifiedBaseline.ReadRecord<LocalScope>(record) : null;
        if (scope is null)
        {
            if (ManagedStorage.ExistsRegular(record)) throw new InvalidDataException("Local recovery mapping is invalid.");
            scope = new(1, Guid.NewGuid(), false);
            VerifiedBaseline.WriteRecord(record, scope);
        }
        if (scope.Version != 1 || scope.Id == Guid.Empty)
            throw new InvalidDataException("Local recovery mapping is invalid.");
        var directory = ManagedStorage.Child(deviceRoot, scope.Id);
        var envelope = scope.Migrated
            ? LocalVaultEnvelope.Open(directory, scope.Id, credentials)
            : LocalVaultEnvelope.Provision(directory, scope.Id, credentials);

        if (!scope.Migrated)
        {
            var recoveryAnchor = Path.Combine(directory, "local.kdbx");
            using var held = new VaultRecovery(vault.Path, null).Lock();
            foreach (var store in Enum.GetValues<RecoveryStore>())
                CopyRecovery(new VaultRecovery(vault.Path, null, store).Folder,
                    new VaultRecovery(recoveryAnchor, null, store, envelope).Folder, envelope, store, token);
            var previous = vault.Path + ".sparta080.previous.kdbx";
            if (ManagedStorage.ExistsRegular(previous))
                CopySnapshot(Vault.ReadFile(previous), recoveryAnchor + ".sparta080.previous.kdbx",
                    envelope, EnvelopePurpose.Previous, "previous", token);
            VerifiedBaseline.WriteRecord(record, scope with { Migrated = true });
        }

        vault.Envelope = envelope;
    }

    private static string LocalRecord(string deviceRoot, string path, string identity)
    {
        var index = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            Path.GetFullPath(path).ToUpperInvariant() + "\n" + identity)));
        return Path.Combine(deviceRoot, "local-" + index + ".json");
    }

    private (string Anchor, LocalVaultEnvelope? Envelope) ExistingRecovery(string deviceRoot, string path, string identity)
    {
        var record = LocalRecord(deviceRoot, path, identity);
        if (!ManagedStorage.ExistsRegular(record)) return (path, null);
        var layout = VerifiedBaseline.ReadRecord<LocalScope>(record);
        if (layout is not { Version: 1, Migrated: true } || layout.Id == Guid.Empty)
            throw new InvalidDataException("The local vault recovery mapping needs review.");
        var folder = ManagedStorage.Child(deviceRoot, layout.Id);
        return (Path.Combine(folder, "local.kdbx"), LocalVaultEnvelope.Open(folder, layout.Id, credentials));
    }

    private sealed record LocalScope(int Version, Guid Id, bool Migrated);

    private Vault CopyAuthenticated(VaultProfile profile, Snapshot snapshot, KdbxKey key, string identity, CancellationToken token, out Guid id,
        out string? copyRoot)
    {
        var storage = root();
        copyRoot = NewCopyRoot();
        var intentPath = Path.Combine(storage, profile.Id.ToString("N") + ".migration.json");
        var intent = ManagedStorage.ExistsRegular(intentPath) ? VerifiedBaseline.ReadRecord<Migration>(intentPath) : null;
        if (intent is null || intent.Version != 1 || intent.Profile != profile.Id || intent.Hash != snapshot.Hash ||
            !ManagedStorage.PathEquals(intent.Source, profile.VaultPath) || intent.Directory == Guid.Empty)
        {
            intent = new(1, profile.Id, Guid.NewGuid(), profile.VaultPath, snapshot.Hash);
            VerifiedBaseline.WriteRecord(intentPath, intent);
        }

        id = intent.Directory;
        var destination = Destination(id, copyRoot);
        var envelope = Provision(id, profile.Id, copyRoot);
        CopySnapshot(snapshot, destination, envelope, EnvelopePurpose.Active, "active", token);
        var evidence = ExistingRecovery(storage, profile.VaultPath, identity);
        using var archivedLock = evidence.Envelope is null ? null : new VaultRecovery(evidence.Anchor, null,
            envelope: evidence.Envelope).Lock();
        foreach (var store in Enum.GetValues<RecoveryStore>())
        {
            token.ThrowIfCancellationRequested();
            var before = new VaultRecovery(evidence.Anchor, null, store, evidence.Envelope).Folder;
            var after = new VaultRecovery(destination, null, store, envelope).Folder;
            CopyRecovery(before, after, envelope, store, token, evidence.Envelope);
        }
        var previous = evidence.Anchor + ".sparta080.previous.kdbx";
        if (ManagedStorage.ExistsRegular(previous))
            CopySnapshot(Vault.ReadFile(previous, evidence.Envelope, EnvelopePurpose.Previous, "previous"), destination + ".sparta080.previous.kdbx",
                envelope, EnvelopePurpose.Previous, "previous", token);

        var resource = VaultSync.ParseResource(profile.Endpoint!);
        CopySyncEvidence(new(profile.VaultPath, resource, identity, legacyStateRoot, null),
            new(profile.VaultPath, resource, identity, null, null, envelope), token);
        token.ThrowIfCancellationRequested();
        var migrated = Vault.Open(destination, key, token, envelope);
        migrated.SyncStatePath = profile.VaultPath;
        return migrated;
    }

    private static void CopySyncEvidence(VerifiedBaseline old, VerifiedBaseline current, CancellationToken token)
    {
        if (!Directory.Exists(old.DirectoryPath)) return;
        ManagedStorage.RequireRegular(old.DirectoryPath, directory: true);
        PrivateDirectory.Ensure(current.DirectoryPath);
        ManagedStorage.RequireRegular(current.DirectoryPath, directory: true);
        foreach (var path in Directory.EnumerateFiles(old.DirectoryPath))
        {
            token.ThrowIfCancellationRequested();
            var name = Path.GetFileName(path);
            var hash = Path.GetFileNameWithoutExtension(path);
            if (name.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) && VerifiedBaseline.ValidHash(hash))
            {
                ManagedStorage.RequireRegular(path);
                var snapshot = old.ReadBlob(hash);
                if (snapshot.Hash != hash) throw new InvalidDataException("Synchronization evidence hash differs.");
                current.StoreBlob(snapshot);
            }
            else if (name is "verified.json" or "publication.json" or "reconciliation.json" or "negative-strong.json" or "negative-weak.json" ||
                name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && (VerifiedBaseline.ValidHash(hash) ||
                    hash.StartsWith("two-input-", StringComparison.Ordinal) && VerifiedBaseline.ValidHash(hash[10..])))
                CopyRecord(path, Path.Combine(current.DirectoryPath, name), token);
        }
    }

    private static void CopyRecovery(string source, string destination, LocalVaultEnvelope envelope, RecoveryStore store,
        CancellationToken token, LocalVaultEnvelope? sourceEnvelope = null)
    {
        if (!Directory.Exists(source)) return;
        ManagedStorage.RequireRegular(source, directory: true);
        var files = Directory.EnumerateFiles(source).Where(IsRecoveryEvidence).ToArray();
        if (files.Length == 0) return;

        PrivateDirectory.Ensure(destination);
        ManagedStorage.RequireRegular(destination, directory: true);
        foreach (var path in files)
        {
            token.ThrowIfCancellationRequested();
            var target = Path.Combine(destination, Path.GetFileName(path));
            if (path.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
            {
                ManagedStorage.RequireRegular(path);
                var hash = Path.GetFileNameWithoutExtension(path);
                var snapshot = Vault.ReadFile(path, sourceEnvelope, EnvelopePurpose.Recovery, VaultRecovery.Binding(store, hash));
                if (snapshot.Hash != hash) throw new InvalidDataException("Recovery evidence hash differs.");
                CopySnapshot(snapshot, target, envelope, EnvelopePurpose.Recovery, VaultRecovery.Binding(store, hash), token);
            }
            else CopyRecord(path, target, token);
        }
    }

    private static bool IsRecoveryEvidence(string path)
    {
        if (Path.GetFileName(path) == "restore-review.json") return true;
        var extension = Path.GetExtension(path);
        return (extension is ".json" or ".kdbx") && VerifiedBaseline.ValidHash(Path.GetFileNameWithoutExtension(path));
    }

    private static void CopySnapshot(Snapshot snapshot, string destination, LocalVaultEnvelope envelope,
        EnvelopePurpose purpose, string binding, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!ManagedStorage.ExistsRegular(destination))
            Vault.WriteNewFile(destination, snapshot, envelope, purpose, binding, token);
        if (envelope.Read(destination, purpose, binding, token).Hash != snapshot.Hash)
            throw new InvalidDataException("Protected migration copy failed verification.");
    }

    private static void CopyRecord(string source, string destination, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ManagedStorage.RequireRegular(source);
        using var input = File.OpenRead(source);
        if (input.Length > 16_384) throw new InvalidDataException("Recovery evidence exceeds the supported size.");
        var digest = SHA256.HashData(input);
        if (!ManagedStorage.ExistsRegular(destination))
        {
            var stage = destination + ".migration";
            var mode = ManagedStorage.ExistsRegular(stage) ? FileMode.Truncate : FileMode.CreateNew;
            input.Position = 0;
            using (var output = new FileStream(stage, mode, FileAccess.Write, FileShare.None))
            {
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }
            Verify(stage, digest);
            File.Move(stage, destination);
        }
        Verify(destination, digest);
    }

    private static void Verify(string path, byte[] hash)
    {
        using var file = File.OpenRead(path);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), hash))
            throw new InvalidDataException("Copied recovery evidence failed verification.");
    }

    private sealed record Migration(int Version, Guid Profile, Guid Directory, string Source, string Hash);
}
