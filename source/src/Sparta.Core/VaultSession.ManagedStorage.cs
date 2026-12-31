using System.Security.Cryptography;
using Sparta.Kdbx;

namespace Sparta.Core;

// VaultSession, part: managed local copies of WebDAV vaults (open, migrate, recover a missing copy).
public sealed partial class VaultSession
{
    public Task<VaultSummary> OpenProfileAsync(ProfileStore profiles, VaultProfile profile, ManagedKeys managedKeys,
        string password, string? original, bool usePassword, bool useManagedKey, CancellationToken token = default,
        SessionRestrictions? restrictions = null) =>
        OpenProfileAsync(profiles, profile, managedKeys, ManagedVaults.Default, password, original, usePassword, useManagedKey, token, restrictions);

    internal Task<VaultSummary> OpenProfileAsync(ProfileStore profiles, VaultProfile profile, ManagedKeys managedKeys,
        ManagedVaults managedVaults, string password, string? original, bool usePassword, bool useManagedKey, CancellationToken token,
        SessionRestrictions? restrictions = null) =>
        RunOpen(token =>
        {
            var chosen = restrictions ?? SessionRestrictions.None;
            SaveBeforeSwitch(token);
            // 1.1.8: a read-only session does not rotate the local envelope either (it would rewrite the local copy).
            var readOnly = chosen.ReadOnly;
            var log = new PilotLog(PilotLog.DefaultFolder).Begin();
            log.Write("managed_open_started", ("profile_id", profile.Id.ToString("N")), ("local_exists", File.Exists(profile.VaultPath)));
            Vault Open(KdbxKey key)
            {
                var vault = managedVaults.Open(profiles, profile, key, token, rotate: !useManagedKey && !readOnly, log: log);
                try
                {
                    if (protectLocalArtifacts && vault.Envelope is null) managedVaults.UseForLocalArtifacts(vault, token);
                    return vault;
                }
                catch { vault.Dispose(); throw; }
            }
            if (useManagedKey)
            {
                var authenticated = managedKeys.Authenticate(profile.Id, password, usePassword, Open, token);
                try
                {
                    // B3: no rotation while a moved-away copy still exists (it needs the current keys).
                    if (!readOnly && profile.ManagedVaultDirectory is not null && managedVaults.RelocationSettled(profile))
                    {
                        using var held = authenticated.Recovery().Lock();
                        authenticated.RotateEnvelope(token);
                    }
                    return AdoptOpened(authenticated, token, chosen, profile, log.Id);
                }
                catch { authenticated.Dispose(); throw; }
            }
            var key = ReadCredentials(password, original, usePassword, token);
            try
            {
                var opened = Open(key);
                try { return AdoptOpened(opened, token, chosen, profile, log.Id); }
                catch { opened.Dispose(); throw; }
            }
            catch { key.Dispose(); throw; }
        }, token);

    public Task<IReadOnlyList<RecoveryItem>> ManagedRecoveryVersionsAsync(VaultProfile profile, CancellationToken token = default) =>
        Run(() => ManagedVaults.Default.AvailableRecovery(profile), token);

    public Task<VaultSummary> RecoverManagedProfileAsync(ProfileStore profiles, VaultProfile profile, string password,
        string? original, bool usePassword, RecoveryItem? historical, RemoteVaultDownload? remote, CancellationToken token = default,
        bool requireMissing = false, ManagedKeys? managedKey = null, SessionRestrictions? restrictions = null) =>
        RecoverManagedProfileAsync(profiles, profile, ManagedVaults.Default, password, original, usePassword, historical, remote, token,
            requireMissing, managedKey, restrictions);

    // 1.2.0 WP1, the commit boundary: until ManagedVaults.Recover returns, a cancel or lock leaves the existing copy and its records as
    // they were. Once it returned, the recovered copy is this computer's copy: it is adopted and reported even when a cancel came in the
    // meantime. A lock closes it next.
    internal Task<VaultSummary> RecoverManagedProfileAsync(ProfileStore profiles, VaultProfile profile, ManagedVaults managedVaults, string password,
        string? original, bool usePassword, RecoveryItem? historical, RemoteVaultDownload? remote, CancellationToken token = default,
        bool requireMissing = false, ManagedKeys? managedKey = null, SessionRestrictions? restrictions = null) =>
        RunOpen(token =>
        {
            // 1.1.8: recovery installs another local copy, so a read-only open never recovers; a local-only open never
            // uses a copy from the server.
            RequireRecoveryAllowed(restrictions ?? SessionRestrictions.None, fromServer: remote is not null);
            if (requireMissing && remote is null || (historical is null) == (remote is null) || remote is not null &&
                (!ReferenceEquals(remote.Owner, this) || remote.Endpoint != VaultSync.ParseResource(profile.Endpoint!).AbsoluteUri))
                throw new ArgumentException("Select an authenticated recovery source for this profile.");
            SaveBeforeSwitch(token);
            var log = remote?.Log ?? new PilotLog(PilotLog.DefaultFolder).Begin();
            Vault Recover(KdbxKey key) =>
                managedVaults.Recover(profiles, profile, key, historical, remote?.Encrypted, token, log, requireMissing);
            Vault recovered;
            if (managedKey is not null)
                recovered = managedKey.Authenticate(profile.Id, password, usePassword, Recover, token);
            else
            {
                var key = ReadCredentials(password, original, usePassword, token);
                try { recovered = Recover(key); }
                catch { key.Dispose(); throw; }
            }
            try
            {
                var saved = requireMissing && profile.ManagedVaultDirectory is null
                    ? profiles.List().Single(item => item.Id == profile.Id) : profile;
                log.Write(requireMissing ? "managed_copy_downloaded" : "managed_recovery_installed",
                    ("generation_after_sha256", recovered.SavedHash), ("profile_id", profile.Id.ToString("N")));
                return AdoptOpened(recovered, CancellationToken.None, SessionRestrictions.None, saved, log.Id);
            }
            catch { recovered.Dispose(); throw; }
        }, token);

    public Task EnrollManagedKeyAsync(ProfileStore profiles, VaultProfile profile, ManagedKeys managedKeys,
        string original, string password, bool usePassword, CancellationToken token = default) =>
        Run(() =>
        {
            profiles.UpdateStorage(profile, current =>
            {
                using var held = new VaultRecovery(current.VaultPath, null).Lock();
                var snapshot = ManagedVaults.Default.ReadStored(current, token);
                var bytes = ReadKeyFile(original, token);
                try
                {
                    using var key = KdbxKey.Create(password.AsSpan(), usePassword, bytes);
                    using var authenticated = KdbxFile.Open(snapshot.Bytes, key, token);
                    token.ThrowIfCancellationRequested();
                    managedKeys.Enroll(current.Id, bytes, usePassword);
                    return (current, true);
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            });
            return true;
        }, token);
}
