using Sparta.Kdbx;

namespace Sparta.Core;

// VaultSession, part: 1.1 D1 Windows Hello (proving the full credentials before enrollment, opening with a released key).
public sealed partial class VaultSession
{
    /// <summary>
    /// D1: the full credentials must unlock the vault that is open as <paramref name="profile"/>. Returns a caller-owned
    /// copy of its composite key for wrapping (the caller clears it).
    /// </summary>
    internal Task<byte[]> HelloEnrollmentKeyAsync(VaultProfile profile, string password, string? keyFile, bool usePassword,
        ManagedKeys? managedKeys, bool useManagedKey, CancellationToken token) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            if (!ManagedStorage.PathEquals(vault.Path, profile.VaultPath))
                throw new PilotFailure("hello_requires_open", "Open this vault before turning on Windows Hello.");
            KdbxKey Verified(KdbxKey key) => vault.Unlocks(key, token) ? key
                : throw new PilotFailure("incorrect_database_credentials", "The master password or key file is incorrect.");
            KdbxKey key;
            if (useManagedKey && managedKeys is not null)
                key = managedKeys.Authenticate(profile.Id, password, usePassword, Verified, token);
            else
            {
                key = ReadCredentials(password, keyFile, usePassword, token);
                try { Verified(key); }
                catch { key.Dispose(); throw; }
            }
            using (key) return key.CopyComposite();
        }, token);

    /// <summary>1.1.8: whether a key released by Windows Hello unlocks the open vault (reauthentication before a
    /// plaintext export). The caller keeps and clears the key.</summary>
    internal Task<bool> VerifyKeyAsync(KdbxKey key, CancellationToken token) =>
        Run(() => Authenticated(RequireVault().Unlocks(key, token)), token);

    /// <summary>1.1.8: whether the full credentials unlock the open vault (reauthentication before a plaintext export).
    /// Nothing changes and no key is kept.</summary>
    public Task<bool> VerifyCredentialsAsync(string password, string? keyFile, bool usePassword, ManagedKeys? managedKeys = null,
        Guid? profile = null, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            if (keyFile is null && managedKeys is not null && profile is Guid id && managedKeys.Status(id).Configured)
            {
                try { using var _ = managedKeys.Authenticate(id, password, usePassword, key => vault.Unlocks(key, token) ? key : throw new KdbxAuthenticationException(), token); return Authenticated(true); }
                catch (KdbxAuthenticationException) { return Authenticated(false); }
                catch (PilotFailure failure) when (failure.Code is "incorrect_database_credentials" or "managed_key_unavailable") { return Authenticated(false); }
            }
            using var supplied = ReadCredentials(password, keyFile, usePassword, token);
            return Authenticated(vault.Unlocks(supplied, token));
        }, token);

    /// <summary>
    /// D1: opens a remembered vault with a key released by Windows Hello (same path as a password unlock). Null when the user cancels in
    /// Windows Hello. The opening begins before the prompt, so a lock or cancel ends the wait at once and refuses whatever arrives later.
    /// The key belongs to this method from its release until a vault owns it, also while <paramref name="released"/> runs.
    /// </summary>
    internal Task<VaultSummary?> OpenProfileWithHelloAsync(ProfileStore profiles, VaultProfile profile, Func<CancellationToken, Task<KdbxKey?>> release,
        Action? released, ManagedVaults managedVaults, SessionRestrictions restrictions, CancellationToken token) =>
        Opening<VaultSummary?>(async stop =>
        {
            // Resumes on the caller's thread: Windows Hello and the callback need it.
            var key = await release(stop);
            if (key is null) return null;
            try
            {
                stop.ThrowIfCancellationRequested();
                released?.Invoke();
                return await Run(() => OpenWithReleasedKey(profiles, profile, key, managedVaults, restrictions, stop), stop).ConfigureAwait(false);
            }
            catch { key.Dispose(); throw; }
        }, token);

    private VaultSummary OpenWithReleasedKey(ProfileStore profiles, VaultProfile profile, KdbxKey key, ManagedVaults managedVaults,
        SessionRestrictions restrictions, CancellationToken token)
    {
        SaveBeforeSwitch(token);
        var log = new PilotLog(PilotLog.DefaultFolder).Begin();
        log.Write("hello_open_started", ("profile_id", profile.Id.ToString("N")));
        // 1.1.8: a read-only session does not rotate the local envelope (it would rewrite the local copy).
        var vault = managedVaults.Open(profiles, profile, key, token, rotate: !restrictions.ReadOnly, log: log);
        try
        {
            if (protectLocalArtifacts && vault.Envelope is null) managedVaults.UseForLocalArtifacts(vault, token);
            return AdoptOpened(vault, token, restrictions, profile, log.Id);
        }
        catch { vault.Dispose(); throw; }
    }
}
