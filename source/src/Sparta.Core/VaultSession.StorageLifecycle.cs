using Sparta.Kdbx;

namespace Sparta.Core;

// VaultSession, part: 1.1 B storage lifecycle (folder for protected copies, moves, retiring the converted original).
public sealed partial class VaultSession
{
    private bool retiredBackupView;

    /// <summary>B1: verifies a folder chosen in Settings and returns Sparta's own subfolder inside it (created if needed).</summary>
    public static string PrepareLocalCopyFolder(string parent)
    {
        try { return ManagedRootPolicy.Prepare(parent); }
        catch (PilotFailure failure) { throw new VaultOperationException(failure.Code, failure.Message); }
    }

    /// <summary>B1: the folder chosen for new protected copies (null: the private default). Set from preferences.</summary>
    public static void UseLocalCopyFolder(string? root) => ManagedVaults.PreferredRoot = root;

    /// <summary>B1: the folder that holds a profile's protected copy, for display.</summary>
    public static string LocalCopyLocation(VaultProfile profile) => Path.GetDirectoryName(Path.GetDirectoryName(profile.VaultPath)!)!;

    /// <summary>B3: completes or undoes interrupted moves, renames and cleanups. Run before profiles are shown.</summary>
    public static IReadOnlyList<string> ResumeStorageTransitions(ProfileStore profiles) => ManagedVaults.Default.ResumeTransitions(profiles);

    /// <summary>
    /// B1: moves a profile's protected copy to <paramref name="targetRoot"/> (from PrepareLocalCopyFolder; null for the
    /// default). The vault must be locked. Returns the updated profile.
    /// </summary>
    public Task<VaultProfile> MoveLocalCopyAsync(ProfileStore profiles, VaultProfile profile, string? targetRoot, CancellationToken token = default) =>
        Run(() =>
        {
            if (active is { } open && ManagedStorage.PathEquals(open.Path, profile.VaultPath))
                throw new PilotFailure("local_copy_in_use", "Lock this vault before moving its local copy.");
            ManagedVaults.Default.ResumeTransitions(profiles);
            var current = profiles.List().FirstOrDefault(item => item.Id == profile.Id) ?? throw new PilotFailure("vault_profile_changed", "The vault profile changed. Select it again.");
            return ManagedVaults.Default.Relocate(profiles, current, targetRoot, token);
        }, token);

    /// <summary>B2: renames the converted original file as a backup (the vault must be open). Returns the updated profile.</summary>
    public Task<VaultProfile> RetireOriginalVaultAsync(ProfileStore profiles, VaultProfile profile, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            return ManagedVaults.Default.RetireOriginal(profiles, profile, vault.Path, token);
        }, token);

    /// <summary>B2: what removing the original's obsolete recovery data would remove, or why it is refused.</summary>
    public Task<RecoveryCleanupPlan> PlanRecoveryCleanupAsync(VaultProfile profile, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            if (!ManagedStorage.PathEquals(vault.Path, profile.VaultPath))
                return new RecoveryCleanupPlan(0, 0, 0, 0, "Open this vault first.");
            return ManagedVaults.Default.PlanCleanup(profile, vault, token);
        }, token);

    /// <summary>B2: removes exactly what <paramref name="confirmed"/> listed, after the user confirmed it.</summary>
    public Task CleanUpRecoveryAsync(VaultProfile profile, RecoveryCleanupPlan confirmed, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            if (!ManagedStorage.PathEquals(vault.Path, profile.VaultPath))
                throw new PilotFailure("cleanup_requires_open", "Open this vault first.");
            ManagedVaults.Default.ExecuteCleanup(profile, vault, confirmed, token);
            return true;
        }, token);

    /// <summary>
    /// B2: opens the backup kept from a converted vault, read-only: edits are refused and nothing is ever saved to it.
    /// </summary>
    public Task<VaultSummary> OpenRetiredBackupAsync(VaultProfile profile, string password, string? keyFile, bool usePassword,
        CancellationToken token = default) =>
        RunOpen(token =>
        {
            if (profile.RetiredVaultPath is not { } backup || !ManagedStorage.ExistsRegular(backup))
                throw new PilotFailure("backup_missing", "The kept backup is no longer in its folder.");
            SaveBeforeSwitch(token);
            var key = ReadCredentials(password, keyFile, usePassword, token);
            try
            {
                var opened = Vault.Open(backup, key, token);
                try
                {
                    opened.ReadOnlyView = true;
                    var summary = AdoptOpened(opened, token, SessionRestrictions.None);
                    retiredBackupView = true;
                    return summary with { CanEdit = false };
                }
                catch { opened.Dispose(); throw; }
            }
            catch { key.Dispose(); throw; }
        }, token);

    public bool IsRetiredBackupView => retiredBackupView;
}
