using System.Security.Cryptography;

namespace Sparta.Core;

/// <summary>1.1 B2: what cleanup of a converted vault's obsolete local recovery data would remove (no values, no paths shown).</summary>
public sealed record RecoveryCleanupPlan(int Folders, int Files, long Bytes, int Credentials, string? Refusal, int CopiedFirst = 0)
{
    public bool Allowed => Refusal is null && (Folders > 0 || Credentials > 0);
}

/// <summary>
/// 1.1 B (approved with corrections, see docs/design/DESIGN-110-STORAGE-LIFECYCLE.md): explicit, journaled moves of a
/// protected copy between verified roots (B1/B3), renaming the converted original as a backup (B2) and ownership-verified
/// cleanup of the original's obsolete recovery data (B2). Journals live in the stable private application folder
/// (<see cref="StableRoot"/>, never in a user-chosen root). Every step can be interrupted: <see cref="ResumeTransitions"/>
/// finishes or undoes it from the journal and the profile, which is the authority for where the active copy is.
/// </summary>
internal sealed partial class ManagedVaults
{
    /// <summary>Test hook: called with each transition name, so checks can interrupt at every journal transition.</summary>
    internal Action<string>? Fault { get; set; }

    private string Journals
    {
        get
        {
            var folder = Path.Combine(StableRoot, "journals");
            ManagedStorage.EnsureDirectory(folder, enforceAcl: true);
            return folder;
        }
    }

    private string RelocationJournal(Guid profile) => Path.Combine(Journals, profile.ToString("N") + ".relocation.json");
    private string RetirementJournal(Guid profile) => Path.Combine(Journals, profile.ToString("N") + ".retirement.json");
    private string CleanupJournal(Guid profile) => Path.Combine(Journals, profile.ToString("N") + ".cleanup.json");

    private void Step(string name) => Fault?.Invoke(name);

    // ---------------------------------------------------------------- relocation (B1, B3)

    private sealed record Relocation(int Version, Guid Profile, Guid Directory, string? SourceRoot, string? TargetRoot,
        string SyncScope, string ActiveHash, string State);

    /// <summary>
    /// Moves a profile's protected copy to <paramref name="targetRoot"/> (a verified Sparta root, or null for the default).
    /// The source stays authoritative until the destination's active vault is read back through its envelope with the
    /// recorded hash and the profile change is durably written; the source is then kept under a ".moved" name and removed
    /// only after the destination has been opened (see FinishRelocation). Keys are never deleted by a move.
    /// </summary>
    internal VaultProfile Relocate(ProfileStore profiles, VaultProfile profile, string? targetRoot, CancellationToken token)
    {
        if (profile.Endpoint is null || profile.ManagedVaultDirectory is not Guid directory)
            throw new ArgumentException("Select a managed WebDAV profile.");
        var journalPath = RelocationJournal(profile.Id);
        if (ManagedStorage.ExistsRegular(journalPath) || ManagedStorage.ExistsRegular(RetirementJournal(profile.Id)))
            throw TransitionPending();
        var name = directory.ToString("N");
        var sourceRoot = RootFor(profile.ManagedRoot);
        var destinationRoot = RootFor(targetRoot);
        if (ManagedStorage.PathEquals(sourceRoot, destinationRoot))
            throw new PilotFailure("local_copy_same_folder", "The protected local copy is already in this folder.");
        var source = Path.Combine(sourceRoot, name);
        if (!ManagedStorage.PathEquals(Path.Combine(source, "vault.kdbx"), profile.VaultPath)) throw ManagedStorage.UnsafeStorage();
        ManagedStorage.RequireRegular(source, directory: true);
        var target = Path.Combine(destinationRoot, name);
        var staging = target + ".relocating";
        if (Directory.Exists(target) || File.Exists(target) || Directory.Exists(staging) || File.Exists(staging))
            throw new PilotFailure("local_copy_destination_exists", "The chosen folder already holds a copy for this vault. Nothing was moved.");
        // Pin the synchronization identity before the copy's own path changes (verified baselines, publication journals).
        var scope = profile.EffectiveSyncScope ?? profile.VaultPath;

        string activeHash;
        using (new VaultRecovery(profile.VaultPath, null).Lock())
        using (ManagedRootPolicy.Hold(sourceRoot))
        using (ManagedRootPolicy.Hold(destinationRoot))
        using (ManagedRootPolicy.Hold(source))
        {
            activeHash = new VaultGenerations(source, profile.Id, credentials).Open(token)
                .Read(profile.VaultPath, EnvelopePurpose.Active, "active", token).Hash;
            VerifiedBaseline.WriteRecord(journalPath, new Relocation(1, profile.Id, directory, profile.ManagedRoot, targetRoot, scope, activeHash, "started"));
            Step("relocation_started");
            PrivateDirectory.Ensure(staging);
            CopyTree(source, staging, token);
            token.ThrowIfCancellationRequested();
            // Authenticate the destination: the active vault decrypts through the same envelope keys to the same bytes.
            if (new VaultGenerations(staging, profile.Id, credentials).Open(token)
                    .Read(Path.Combine(staging, "vault.kdbx"), EnvelopePurpose.Active, "active", token).Hash != activeHash)
                throw new InvalidDataException("The moved local copy failed verification.");
            Step("relocation_verified");
            Directory.Move(staging, target);
            VerifiedBaseline.WriteRecord(journalPath, new Relocation(1, profile.Id, directory, profile.ManagedRoot, targetRoot, scope, activeHash, "copied"));
            Step("relocation_copied");
        }
        var updated = profiles.UpdateStorage(profile, current =>
        {
            var moved = current with { VaultPath = Path.Combine(target, "vault.kdbx"), ManagedRoot = targetRoot, SyncScopeKey = scope };
            return (moved, moved);
        });
        Step("relocation_profile_updated");
        VerifiedBaseline.WriteRecord(journalPath, new Relocation(1, profile.Id, directory, profile.ManagedRoot, targetRoot, scope, activeHash, "committed"));
        Step("relocation_committed");
        RetainSource(source);
        Step("relocation_source_retained");
        return updated;
    }

    /// <summary>
    /// Completes or undoes interrupted moves and renames (called at start-up and before a new transition). Returns the
    /// profiles as they stand afterwards. A state that cannot be verified is left untouched and reported.
    /// </summary>
    internal IReadOnlyList<string> ResumeTransitions(ProfileStore profiles)
    {
        var problems = new List<string>();
        var folder = Journals;
        foreach (var path in Directory.EnumerateFiles(folder, "*.relocation.json"))
        {
            try { ResumeRelocation(profiles, path); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or PilotFailure)
            { problems.Add("relocation"); }
        }
        foreach (var path in Directory.EnumerateFiles(folder, "*.retirement.json"))
        {
            try { ResumeRetirement(profiles, path); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or PilotFailure)
            { problems.Add("retirement"); }
        }
        foreach (var path in Directory.EnumerateFiles(folder, "*.cleanup.json"))
        {
            try { ResumeCleanup(path); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or PilotFailure)
            { problems.Add("cleanup"); }
        }
        return problems;
    }

    private void ResumeRelocation(ProfileStore profiles, string path)
    {
        ManagedStorage.RequireRegular(path);
        var journal = VerifiedBaseline.ReadRecord<Relocation>(path) ?? throw new InvalidDataException("Relocation journal unreadable.");
        if (journal.Version != 1) throw new InvalidDataException("Relocation journal version.");
        var profile = profiles.List().FirstOrDefault(item => item.Id == journal.Profile) ?? throw new InvalidDataException("Profile missing.");
        var name = journal.Directory.ToString("N");
        var source = Path.Combine(RootFor(journal.SourceRoot), name);
        var target = Path.Combine(RootFor(journal.TargetRoot), name);
        var committed = profile.ManagedVaultDirectory == journal.Directory && profile.ManagedRoot == journal.TargetRoot &&
                        ManagedStorage.PathEquals(profile.VaultPath, Path.Combine(target, "vault.kdbx"));
        if (!committed)
        {
            // The profile still names the source: it is authoritative. Remove only the copy this move created.
            if (!ManagedStorage.PathEquals(profile.VaultPath, Path.Combine(source, "vault.kdbx")) || !Directory.Exists(source))
                throw new InvalidDataException("Neither copy is recorded as active.");
            DeleteOwnedTree(target + ".relocating");
            DeleteOwnedTree(target);
            File.Delete(path);
            return;
        }
        // The profile names the destination (the journal may not have recorded it): keep the source as a retained copy.
        if (journal.State != "committed")
            VerifiedBaseline.WriteRecord(path, journal with { State = "committed" });
        RetainSource(source);
    }

    /// <summary>
    /// Removes the copy a committed move left behind, once the moved copy has been authenticated by an open. False while a
    /// previous copy still exists: the caller then skips key rotation, so that copy keeps the key it needs.
    /// </summary>
    private bool FinishRelocation(VaultProfile profile)
    {
        var path = RelocationJournal(profile.Id);
        if (!ManagedStorage.ExistsRegular(path)) return true;
        var journal = VerifiedBaseline.ReadRecord<Relocation>(path);
        if (journal is not { Version: 1, State: "committed" } || journal.TargetRoot != profile.ManagedRoot) return false;
        var source = Path.Combine(RootFor(journal.SourceRoot), journal.Directory.ToString("N"));
        DeleteOwnedTree(source + ".moved");
        if (Directory.Exists(source)) return false; // not yet retained: ResumeTransitions renames it first
        File.Delete(path);
        Step("relocation_finished");
        return true;
    }

    internal bool RelocationSettled(VaultProfile profile) => !ManagedStorage.ExistsRegular(RelocationJournal(profile.Id));

    private void RequireNoTransition(VaultProfile profile)
    {
        var path = RelocationJournal(profile.Id);
        if (!ManagedStorage.ExistsRegular(path)) return;
        var journal = VerifiedBaseline.ReadRecord<Relocation>(path);
        if (journal is { Version: 1, State: "committed" } && journal.TargetRoot == profile.ManagedRoot) return;
        throw TransitionPending();
    }

    private static PilotFailure TransitionPending() => new("local_copy_move_pending",
        "A move of this vault's protected local copy did not finish. Restart Sparta to complete or undo it.");

    private static void RetainSource(string source)
    {
        if (!Directory.Exists(source)) return;
        ManagedStorage.RequireRegular(source, directory: true);
        if (Directory.Exists(source + ".moved")) throw new InvalidDataException("A retained copy already exists.");
        Directory.Move(source, source + ".moved");
    }

    private static void CopyTree(string source, string destination, CancellationToken token)
    {
        foreach (var directory in Directory.EnumerateDirectories(source))
        {
            ManagedStorage.RequireRegular(directory, directory: true);
            var child = Path.Combine(destination, Path.GetFileName(directory));
            PrivateDirectory.Ensure(child);
            CopyTree(directory, child, token);
        }
        foreach (var file in Directory.EnumerateFiles(source))
        {
            token.ThrowIfCancellationRequested();
            // Lock files are held by the operation itself and carry no state.
            if (file.EndsWith(".lock", StringComparison.OrdinalIgnoreCase)) continue;
            ManagedStorage.RequireRegular(file);
            var target = Path.Combine(destination, Path.GetFileName(file));
            byte[] digest;
            using (var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                digest = SHA256.HashData(input);
                input.Position = 0;
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }
            using var check = File.OpenRead(target);
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(check), digest))
                throw new InvalidDataException("A moved file failed verification.");
        }
    }

    // Deletes a folder Sparta created, refusing links anywhere inside it.
    private static void DeleteOwnedTree(string folder)
    {
        if (!Directory.Exists(folder)) return;
        ManagedStorage.RequireRegular(folder, directory: true);
        foreach (var child in Directory.EnumerateDirectories(folder, "*", SearchOption.AllDirectories))
            ManagedStorage.RequireRegular(child, directory: true);
        Directory.Delete(folder, recursive: true);
    }

    // ---------------------------------------------------------------- retirement of the original (B2)

    private sealed record Retirement(int Version, Guid Profile, string Original, string Retired, string Hash, string SyncScope, string State);

    /// <summary>The backup name for a converted original: Example.kdbx → Example_ImportedToWebDav.kdbx, never an existing file.</summary>
    internal static string RetiredName(string original)
    {
        var folder = Path.GetDirectoryName(original)!;
        var stem = Path.GetFileNameWithoutExtension(original);
        for (var index = 1; index < 100; index++)
        {
            var candidate = Path.Combine(folder, stem + "_ImportedToWebDav" + (index == 1 ? "" : $" ({index})") + ".kdbx");
            if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;
        }
        throw new PilotFailure("retired_name_unavailable", "Sparta could not find a free backup name next to the original file.");
    }

    /// <summary>
    /// Renames the converted original standalone vault as a backup, after verifying: the profile is a converted WebDAV vault
    /// whose publication was verified (LastVerified), the managed copy is open and authenticated (<paramref name="openPath"/>),
    /// and the original file is still byte-identical to the file conversion copied (the migration intent's hash). The
    /// rename never replaces a file; the profile then maps the backup's path to the managed vault.
    /// </summary>
    internal VaultProfile RetireOriginal(ProfileStore profiles, VaultProfile profile, string openPath, CancellationToken token)
    {
        if (profile.Endpoint is null || profile.ManagedVaultDirectory is null || profile.OriginalVaultPath is not { } original)
            throw new PilotFailure("retire_not_converted", "This vault was not converted from a local file.");
        if (profile.RetiredVaultPath is not null) throw new PilotFailure("retire_done", "The original file was already kept as a backup.");
        if (profile.LastVerified is null)
            throw new PilotFailure("retire_unverified", "Synchronize this vault first, so Sparta can confirm the WebDAV copy.");
        if (!ManagedStorage.PathEquals(openPath, profile.VaultPath))
            throw new PilotFailure("retire_requires_open", "Open this vault before keeping its original file as a backup.");
        if (ManagedStorage.ExistsRegular(RelocationJournal(profile.Id)) || ManagedStorage.ExistsRegular(RetirementJournal(profile.Id)))
            throw TransitionPending();
        if (!ManagedStorage.ExistsRegular(original))
            throw new PilotFailure("retire_original_missing", "The original file is no longer in its folder.");
        var hash = ConvertedSourceHash(profile) ??
            throw new PilotFailure("retire_evidence_missing", "Sparta has no record of converting this file, so it was left unchanged.");
        if (Vault.ReadFile(original).Hash != hash)
            throw new PilotFailure("retire_original_changed", "The original file changed after it was converted, so it was left unchanged.");
        token.ThrowIfCancellationRequested();
        var retired = RetiredName(original);
        var journalPath = RetirementJournal(profile.Id);
        var scope = profile.EffectiveSyncScope ?? original;
        VerifiedBaseline.WriteRecord(journalPath, new Retirement(1, profile.Id, original, retired, hash, scope, "started"));
        Step("retirement_started");
        File.Move(original, retired, overwrite: false);
        Step("retirement_renamed");
        return CompleteRetirement(profiles, journalPath);
    }

    private VaultProfile CompleteRetirement(ProfileStore profiles, string journalPath)
    {
        var journal = VerifiedBaseline.ReadRecord<Retirement>(journalPath) ?? throw new InvalidDataException("Retirement journal unreadable.");
        if (Vault.ReadFile(journal.Retired).Hash != journal.Hash) throw new InvalidDataException("The kept backup changed.");
        var profile = profiles.List().First(item => item.Id == journal.Profile);
        var updated = profile.RetiredVaultPath is null
            ? profiles.UpdateStorage(profile, current =>
            {
                var retired = current with { RetiredVaultPath = journal.Retired, SyncScopeKey = current.SyncScopeKey ?? journal.SyncScope };
                return (retired, retired);
            })
            : profile;
        Step("retirement_profile_updated");
        File.Delete(journalPath);
        return updated;
    }

    private void ResumeRetirement(ProfileStore profiles, string path)
    {
        ManagedStorage.RequireRegular(path);
        var journal = VerifiedBaseline.ReadRecord<Retirement>(path) ?? throw new InvalidDataException("Retirement journal unreadable.");
        var originalExists = File.Exists(journal.Original);
        var retiredExists = File.Exists(journal.Retired);
        if (originalExists && !retiredExists) { File.Delete(path); return; } // the rename never happened
        if (!originalExists && retiredExists) { CompleteRetirement(profiles, path); return; }
        throw new InvalidDataException("The original and its backup are both present or both missing.");
    }

    private string? ConvertedSourceHash(VaultProfile profile)
    {
        var intentPath = Path.Combine(StableRoot, profile.Id.ToString("N") + ".migration.json");
        if (!ManagedStorage.ExistsRegular(intentPath)) return null;
        var intent = VerifiedBaseline.ReadRecord<Migration>(intentPath);
        return intent is { Version: 1 } && intent.Profile == profile.Id && intent.Directory == profile.ManagedVaultDirectory &&
               profile.OriginalVaultPath is { } original && ManagedStorage.PathEquals(intent.Source, original)
            ? intent.Hash : null;
    }

    // ---------------------------------------------------------------- cleanup of obsolete recovery data (B2)

    private sealed record Cleanup(int Version, Guid Profile, List<string> Folders, Guid? Scope, List<Guid> Keys, string? Mapping, string State);

    /// <summary>
    /// Plans removal of the original standalone vault's obsolete recovery data: legacy recovery folders and fallback beside the
    /// original path, and its device-local recovery folder, mapping and the exact envelope key records that folder holds.
    /// Nothing is trusted by name or existence. Every data file is read and verified (its envelope where it has one, and its
    /// content hash); each must authenticate as a KDBX of <paramref name="vault"/> (current key, same identity) and be kept,
    /// byte for byte, in the managed copy's recovery stores, where it is read back and verified the same way. Snapshots this
    /// vault owns that the managed stores lack are listed to be copied into Recovery Center first. Any file that cannot be
    /// verified, any unknown file and any snapshot that does not authenticate refuses the whole cleanup.
    /// </summary>
    internal RecoveryCleanupPlan PlanCleanup(VaultProfile profile, Vault vault, CancellationToken token = default) =>
        BuildCleanup(profile, vault, token).Plan;

    internal void ExecuteCleanup(VaultProfile profile, Vault vault, RecoveryCleanupPlan confirmed, CancellationToken token)
    {
        var (plan, cleanup, missing) = BuildCleanup(profile, vault, token);
        if (plan != confirmed || !plan.Allowed || cleanup is null)
            throw new PilotFailure("cleanup_changed", plan.Refusal ?? "The recovery data changed. Review the cleanup again.");
        if (missing.Count > 0)
        {
            // Copy what only the old location holds into Recovery Center (each copy is read back and verified), then prove
            // preservation again from scratch before anything is removed.
            var managed = Destination(profile);
            var envelope = LocalVaultEnvelope.Open(Path.GetDirectoryName(managed)!, profile.Id, credentials);
            var current = new VaultRecovery(managed, null, RecoveryStore.Current, envelope);
            using (current.Lock())
                foreach (var snapshot in missing)
                {
                    token.ThrowIfCancellationRequested();
                    current.Preserve(snapshot, "original_before_webdav");
                }
            Step("cleanup_preserved");
            (plan, cleanup, missing) = BuildCleanup(profile, vault, token);
            if (!plan.Allowed || cleanup is null || missing.Count > 0 || plan.Folders != confirmed.Folders || plan.Credentials != confirmed.Credentials)
                throw new PilotFailure("cleanup_not_preserved", plan.Refusal ?? "Sparta could not confirm the copies in Recovery Center, so nothing was removed.");
        }
        token.ThrowIfCancellationRequested();
        var journalPath = CleanupJournal(profile.Id);
        VerifiedBaseline.WriteRecord(journalPath, cleanup);
        Step("cleanup_planned");
        ResumeCleanup(journalPath);
    }

    /// <summary>
    /// Plans the removal of recovery data left beside a local file after its vault moved to WebDAV. Deletes nothing.
    /// Every file must be recognized, readable and proven to belong to this vault, and copies missing from the new
    /// location are listed to be copied first. One doubtful file refuses the whole cleanup.
    /// </summary>
    private (RecoveryCleanupPlan Plan, Cleanup? Cleanup, List<Snapshot> Missing) BuildCleanup(VaultProfile profile, Vault vault, CancellationToken token)
    {
        static (RecoveryCleanupPlan, Cleanup?, List<Snapshot>) Refuse(string reason) => (new(0, 0, 0, 0, reason), null, []);
        if (profile.Endpoint is null || profile.ManagedVaultDirectory is null || profile.OriginalVaultPath is not { } original)
            return Refuse("This vault was not converted from a local file.");
        if (profile.RetiredVaultPath is null)
            return Refuse("Keep the original file as a backup first.");
        if (ConvertedSourceHash(profile) is null)
            return Refuse("Sparta has no record of converting this vault, so its recovery data cannot be attributed safely.");
        if (ManagedStorage.ExistsRegular(CleanupJournal(profile.Id)))
            return Refuse("A cleanup did not finish. Restart Sparta to complete it.");
        var managed = Destination(profile);
        if (!ManagedStorage.PathEquals(vault.Path, managed))
            return Refuse("Open this vault from its protected copy first.");

        const string Unverifiable = "Some recovery data in the old location could not be verified, so nothing was removed.";
        const string NotOwned = "Some recovery copies in the old location do not open with this vault's current master password and " +
            "key file, so Sparta cannot confirm they belong to it. Nothing was removed.";
        LocalVaultEnvelope managedEnvelope;
        try { managedEnvelope = LocalVaultEnvelope.Open(Path.GetDirectoryName(managed)!, profile.Id, credentials); }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is System.Security.Cryptography.CryptographicException or PilotFailure)
        { return Refuse("The protected copy's recovery stores could not be read, so nothing was removed."); }

        // Content hashes proven to be kept in the managed stores (read, envelope-authenticated, hash-checked, owned).
        var preserved = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        bool Preserved(string hash)
        {
            if (preserved.TryGetValue(hash, out var known)) return known;
            var found = false;
            foreach (var store in Enum.GetValues<RecoveryStore>())
            {
                try
                {
                    if (new VaultRecovery(managed, null, store, managedEnvelope).ReadSnapshot(hash) is { } kept && vault.OwnsSnapshot(kept, token))
                    { found = true; break; }
                }
                catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is System.Security.Cryptography.CryptographicException or PilotFailure) { }
            }
            return preserved[hash] = found;
        }

        var folders = new List<string>();
        var missing = new List<Snapshot>();
        var files = 0;
        long bytes = 0;
        // One data file: verified content, then owned and kept (or owned and to be copied first).
        string? Data(Snapshot? snapshot)
        {
            if (snapshot is null) return Unverifiable;
            try { Snapshot.RequireVault(snapshot.Bytes); }
            catch (InvalidDataException) { return Unverifiable; }
            if (Preserved(snapshot.Hash)) return null;
            if (!vault.OwnsSnapshot(snapshot, token)) return NotOwned;
            if (missing.All(item => item.Hash != snapshot.Hash)) missing.Add(snapshot);
            return null;
        }
        static bool Metadata(string name) =>
            name.EndsWith(".lock", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && !name.Contains(".kdbx", StringComparison.OrdinalIgnoreCase);
        // A recovery store folder: only snapshots named by their content hash, and their metadata; nothing nested.
        string? Store(VaultRecovery recovery)
        {
            var folder = recovery.Folder;
            if (!Directory.Exists(folder)) return null;
            ManagedStorage.RequireRegular(folder, directory: true);
            if (Directory.EnumerateDirectories(folder).Any()) return Unverifiable;
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                ManagedStorage.RequireRegular(file);
                var name = Path.GetFileName(file);
                if (name.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
                {
                    var hash = Path.GetFileNameWithoutExtension(name);
                    Snapshot? snapshot = null;
                    try { snapshot = VerifiedBaseline.ValidHash(hash) ? recovery.ReadSnapshot(hash) : null; }
                    catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is System.Security.Cryptography.CryptographicException or PilotFailure) { }
                    if (Data(snapshot) is { } refusal) return refusal;
                }
                else if (!Metadata(name)) return Unverifiable;
                token.ThrowIfCancellationRequested();
                files++;
                bytes += new FileInfo(file).Length;
            }
            folders.Add(folder);
            return null;
        }
        string? Fallback(string path, LocalVaultEnvelope? envelope)
        {
            if (!File.Exists(path)) return null;
            ManagedStorage.RequireRegular(path);
            Snapshot? snapshot = null;
            try { snapshot = Vault.ReadFile(path, envelope, EnvelopePurpose.Previous, "previous"); }
            catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is System.Security.Cryptography.CryptographicException or PilotFailure) { }
            if (Data(snapshot) is { } refusal) return refusal;
            files++;
            bytes += new FileInfo(path).Length;
            return null;
        }

        try
        {
            // Legacy stores and fallback beside the original path (the file itself was renamed and is not touched).
            foreach (var store in Enum.GetValues<RecoveryStore>())
                if (Store(new VaultRecovery(original, null, store)) is { } refusal) return Refuse(refusal);
            var legacyPrevious = original + ".sparta080.previous.kdbx";
            if (Fallback(legacyPrevious, null) is { } previousRefusal) return Refuse(previousRefusal);
            if (File.Exists(legacyPrevious)) folders.Add(legacyPrevious);

            // The device-local recovery scope for the original (path and identity), when one exists.
            Guid? scope = null;
            string? mapping = null;
            var keys = new List<Guid>();
            var record = LocalRecord(StableRoot, original, vault.Identity);
            if (ManagedStorage.ExistsRegular(record))
            {
                var layout = VerifiedBaseline.ReadRecord<LocalScope>(record);
                if (layout is not { Version: 1, Migrated: true } || layout.Id == Guid.Empty || layout.Id == profile.Id)
                    return Refuse("The original's recovery mapping could not be verified, so nothing was removed.");
                var folder = Path.Combine(StableRoot, layout.Id.ToString("N"));
                if (Directory.Exists(folder))
                {
                    ManagedStorage.RequireRegular(folder, directory: true);
                    var envelope = LocalVaultEnvelope.Open(folder, layout.Id, credentials);
                    var anchor = Path.Combine(folder, "local.kdbx");
                    var storeFolders = Enum.GetValues<RecoveryStore>().ToDictionary(store => new VaultRecovery(anchor, null, store).Folder,
                        store => store, StringComparer.OrdinalIgnoreCase);
                    foreach (var directory in Directory.EnumerateDirectories(folder))
                        if (!storeFolders.ContainsKey(directory)) return Refuse(Unverifiable);
                    foreach (var store in Enum.GetValues<RecoveryStore>())
                        if (Store(new VaultRecovery(anchor, null, store, envelope)) is { } refusal) return Refuse(refusal);
                    var previous = anchor + ".sparta080.previous.kdbx";
                    foreach (var file in Directory.EnumerateFiles(folder))
                    {
                        var name = Path.GetFileName(file);
                        if (string.Equals(file, previous, StringComparison.OrdinalIgnoreCase))
                        {
                            if (Fallback(previous, envelope) is { } refusal) return Refuse(refusal);
                        }
                        else if (Metadata(name)) { files++; bytes += new FileInfo(file).Length; }
                        else return Refuse(Unverifiable);
                    }
                    keys.AddRange(LocalVaultEnvelope.OwnedKeyIds(folder, layout.Id));
                    folders.Add(folder);
                }
                scope = layout.Id;
                mapping = record;
            }
            var plan = new RecoveryCleanupPlan(folders.Count, files, bytes, keys.Count, null, missing.Count);
            return (plan, new Cleanup(1, profile.Id, folders, scope, keys, mapping, "planned"), missing);
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is System.Security.Cryptography.CryptographicException or PilotFailure)
        {
            return Refuse(Unverifiable);
        }
    }
    // Order: ciphertext first (renamed, then deleted), then its keys, then the mapping, so no key is ever removed while
    // ciphertext that needs it remains. Re-running after an interruption repeats only the remaining steps.
    private void ResumeCleanup(string path)
    {
        ManagedStorage.RequireRegular(path);
        var cleanup = VerifiedBaseline.ReadRecord<Cleanup>(path) ?? throw new InvalidDataException("Cleanup journal unreadable.");
        foreach (var target in cleanup.Folders)
        {
            if (File.Exists(target)) { File.Delete(target); continue; }
            var retiring = target + ".retiring";
            if (Directory.Exists(target)) Directory.Move(target, retiring);
            Step("cleanup_folder_retired");
            DeleteOwnedTree(retiring);
        }
        Step("cleanup_folders_deleted");
        if (cleanup.Scope is Guid scope)
            foreach (var key in cleanup.Keys) credentials.Delete(scope, key);
        Step("cleanup_keys_deleted");
        if (cleanup.Mapping is { } mapping && File.Exists(mapping)) File.Delete(mapping);
        File.Delete(path);
    }
}
