using System.Security.Cryptography;
using System.Text;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// 1.1 D1: the Windows Hello key operations Core needs. The app implements it with KeyCredentialManager; checks use a
/// software stand-in. Only <see cref="CreateAsync"/> may create a key, and it must refuse a key that is not TPM-attested.
/// </summary>
public interface IHelloKeyProvider
{
    /// <summary>Windows Hello is set up for this user and usable in this session.</summary>
    Task<bool> IsAvailableAsync();

    /// <summary>
    /// Creates (or replaces) the Hello key with this name after user verification, and returns its public key with the raw
    /// attestation Windows produced for it. The provider does not judge the attestation: Core verifies it
    /// (<see cref="HelloAttestation"/>) and deletes the key when it fails. Throws <see cref="VaultOperationException"/>
    /// "hello_cancelled" when the user cancels, "hello_attestation_unavailable" when Windows reports no attestation (no TPM,
    /// software key, or temporarily unavailable), "hello_unavailable" otherwise; in each case after deleting the key.
    /// </summary>
    Task<HelloKeyCreation> CreateAsync(string name);

    /// <summary>
    /// Signs <paramref name="data"/> (RSA PKCS#1 v1.5, SHA-256) after user verification. Returns null when the user cancels.
    /// Throws "hello_key_missing" when the key no longer exists (Hello or TPM reset), "hello_unavailable" otherwise.
    /// </summary>
    Task<byte[]?> SignAsync(string name, byte[] data);

    /// <summary>
    /// Deletes the key. Returns normally only when Windows accepted the deletion or the key did not exist; any other failure
    /// throws. Callers confirm with <see cref="ExistsAsync"/>.
    /// </summary>
    Task DeleteAsync(string name);

    /// <summary>
    /// False only when Windows positively reports that no key with this name exists. Any other answer, including an error,
    /// is true: deletion is confirmed only by a definite NotFound.
    /// </summary>
    Task<bool> ExistsAsync(string name);
}

/// <summary>
/// Windows Hello status of one vault on this device. <paramref name="RevocationPending"/>: Windows Hello unlock is off (its
/// wrapped key is gone) but deletion of the Hello key itself has not been confirmed yet; Sparta retries it.
/// </summary>
public sealed record HelloEnrollment(bool Enrolled, DateTimeOffset? Since, bool RevocationPending = false);

/// <summary>
/// 1.1 D1: per-vault Windows Hello quick unlock. The vault's 32-byte composite key (never the password or key-file contents)
/// is encrypted with ChaCha20-Poly1305 under a key derived (HKDF-SHA256) from a deterministic RSA signature that only this
/// user's TPM-backed Hello key can produce after user verification. The record is also protected with DPAPI for this
/// Windows user. Hello approval alone releases nothing: without the TPM signature the record cannot be decrypted.
/// Nothing is cached: every unlock asks Windows Hello again. Password and key file always remain the way in.
/// </summary>
public sealed class HelloUnlock(Func<string> folder, IHelloKeyProvider provider)
{
    private const int Version = 1;
    private const string Purpose = "SpartaVault.Hello.v1";

    private sealed record Record(int Version, Guid Profile, Guid Enrollment, string KeyName, string Salt, string Nonce,
        string Ciphertext, string Tag, string PublicKey, DateTimeOffset Created);

    public static HelloUnlock ForApp(IHelloKeyProvider provider) =>
        new(() => Path.Combine(ManagedVaults.Default.StableRoot, "hello"), provider);

    public IHelloKeyProvider Provider => provider;

    /// <summary>Where managed copies live (the app default; checks use a temporary store).</summary>
    internal ManagedVaults Managed { get; init; } = ManagedVaults.Default;

    /// <summary>Verifies a creation's attestation; null when it proves a TPM-protected key, else the reason. Checks substitute it.</summary>
    internal Func<HelloKeyCreation, string?> VerifyAttestation { get; init; } = creation => HelloAttestation.Verify(creation);

    private string RecordPath(Guid profile) => Path.Combine(folder(), profile.ToString("N") + ".hello");
    private string RevocationPath(Guid profile) => Path.Combine(folder(), profile.ToString("N") + ".revoking");

    private sealed record Revocation(int Version, Guid Profile, string KeyName, DateTimeOffset Since);

    public HelloEnrollment Status(Guid profile)
    {
        if (File.Exists(RevocationPath(profile))) return new(false, null, RevocationPending: true);
        var path = RecordPath(profile);
        return File.Exists(path) ? new(true, File.GetCreationTimeUtc(path)) : new(false, null);
    }

    /// <summary>Vaults whose Hello key deletion is still unconfirmed.</summary>
    public IReadOnlyList<Guid> PendingRevocations() =>
        Directory.Exists(folder())
            ? Directory.EnumerateFiles(folder(), "*.revoking")
                .Select(path => Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out var id) ? id : Guid.Empty)
                .Where(id => id != Guid.Empty).ToArray()
            : [];

    /// <summary>Retries every unconfirmed revocation; returns the vaults still pending.</summary>
    public async Task<IReadOnlyList<Guid>> RetryPendingRevocationsAsync()
    {
        var remaining = new List<Guid>();
        foreach (var profile in PendingRevocations())
        {
            try { await RevokeAsync(profile); }
            catch (VaultOperationException error) when (error.Code == "hello_revocation_pending") { remaining.Add(profile); }
        }
        return remaining;
    }

    /// <summary>
    /// Turns on Hello for the open vault <paramref name="profile"/>. The full credentials must unlock it again (a managed key
    /// copy counts only with <paramref name="useManagedKey"/>). Windows Hello asks twice: to create the key and to sign.
    /// </summary>
    public async Task EnrollAsync(VaultSession session, VaultProfile profile, string password, string? keyFile, bool usePassword,
        ManagedKeys? managedKeys, bool useManagedKey, CancellationToken token = default)
    {
        if (!await provider.IsAvailableAsync())
            throw new VaultOperationException("hello_unavailable", "Windows Hello is not set up or not available in this session.");
        // An unfinished revocation is completed first (it throws while the old key cannot be confirmed deleted).
        if (Status(profile.Id).RevocationPending) await RevokeAsync(profile.Id);
        var composite = await session.HelloEnrollmentKeyAsync(profile, password, keyFile, usePassword, managedKeys, useManagedKey, token);
        var enrollment = Guid.NewGuid();
        // One Hello key per vault, named by the profile: creating replaces an earlier one, and turning Hello off can always delete it.
        var name = KeyName(profile.Id);
        byte[]? signature = null, wrapKey = null;
        var created = false;
        try
        {
            // The earlier enrollment (if any) cannot outlive its replaced key: remove it first (fail closed).
            var path = RecordPath(profile.Id);
            if (File.Exists(path)) File.Delete(path);
            // From here until the record is written, a failure leaves a key to delete: journal that first.
            WriteRevocation(profile.Id);
            created = true;
            var creation = await provider.CreateAsync(name);
            var publicKey = creation.PublicKey;
            if (VerifyAttestation(creation) is { } unverified)
                throw new VaultOperationException("hello_not_hardware_backed",
                    "Sparta could not verify that Windows keeps this Windows Hello key in the computer's TPM (" + unverified +
                    "), so Windows Hello unlock stays off.");
            token.ThrowIfCancellationRequested();
            var salt = RandomNumberGenerator.GetBytes(32);
            signature = await provider.SignAsync(name, Challenge(salt, profile.Id, enrollment)) ??
                throw new VaultOperationException("hello_cancelled", "Windows Hello was cancelled. Windows Hello unlock is still off.");
            if (!Verifies(publicKey, Challenge(salt, profile.Id, enrollment), signature))
                throw new VaultOperationException("hello_signature_invalid", "Windows Hello returned a signature Sparta could not verify.");
            wrapKey = Derive(signature, salt, profile.Id, enrollment);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[composite.Length];
            var tag = new byte[16];
            using (var cipher = new ChaCha20Poly1305(wrapKey))
                cipher.Encrypt(nonce, composite, ciphertext, tag, Associated(profile.Id, enrollment));
            Write(new Record(Version, profile.Id, enrollment, name, Convert.ToBase64String(salt), Convert.ToBase64String(nonce),
                Convert.ToBase64String(ciphertext), Convert.ToBase64String(tag), Convert.ToBase64String(publicKey), DateTimeOffset.UtcNow));
            File.Delete(RevocationPath(profile.Id));
            created = false;
        }
        catch
        {
            // Failure after the journal: delete the new key and confirm. The original error is the one reported; an
            // unconfirmed deletion stays journaled and is retried.
            if (created) await TryRevokeAsync(profile.Id);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(composite);
            if (signature is not null) CryptographicOperations.ZeroMemory(signature);
            if (wrapKey is not null) CryptographicOperations.ZeroMemory(wrapKey);
        }
    }

    /// <summary>Revokes and reports whether deletion of the Hello key was confirmed (false: still pending, retried later).</summary>
    private async Task<bool> TryRevokeAsync(Guid profile)
    {
        try { await RevokeAsync(profile); return true; }
        catch (VaultOperationException error) when (error.Code == "hello_revocation_pending") { return false; }
    }

    private const string PendingNote = " Sparta could not yet confirm that Windows deleted this vault's Windows Hello key and will try again.";

    /// <summary>
    /// Unlocks <paramref name="profile"/> with Windows Hello. Returns null when the user cancels (use the password instead).
    /// When the Hello key is gone, the record is unusable or the vault's credentials changed, Hello is turned off for this
    /// vault and a <see cref="VaultOperationException"/> explains that the password and key file are needed.
    /// </summary>
    /// <param name="released">Called when Windows Hello released the key, before the vault is opened.</param>
    /// <param name="restrictions">Read-only or local-only, for this opening alone.</param>
    public async Task<VaultSummary?> UnlockAsync(VaultSession session, ProfileStore profiles, VaultProfile profile, CancellationToken token = default,
        Action? released = null, SessionRestrictions? restrictions = null)
    {
        try
        {
            return await session.OpenProfileWithHelloAsync(profiles, profile, stop => ReleaseKeyAsync(profile, stop), released, Managed,
                restrictions ?? SessionRestrictions.None, token);
        }
        catch (VaultOperationException error) when (error.Code == "incorrect_database_credentials")
        {
            var confirmed = await TryRevokeAsync(profile.Id);
            throw new VaultOperationException("hello_credentials_changed",
                "The vault's master password or key file changed since Windows Hello was turned on, so Windows Hello unlock was turned off. " +
                "Unlock with the current master password and key file, then turn it on again." + (confirmed ? "" : PendingNote));
        }
    }

    /// <summary>
    /// 1.1.8: reauthentication with Windows Hello before a plaintext export. True when Windows Hello released this vault's
    /// key and it unlocks the open vault; false when it does not (use the master password); null when the user cancelled.
    /// Nothing is opened or changed, and the released key is cleared.
    /// </summary>
    public async Task<bool?> VerifyAsync(VaultSession session, VaultProfile profile, CancellationToken token = default)
    {
        using var key = await ReleaseKeyAsync(profile, token);
        if (key is null) return null;
        return await session.VerifyKeyAsync(key, token);
    }

    /// <summary>Tests only: sees the key that Windows Hello released.</summary>
    internal Action<KdbxKey>? KeyReleased { get; set; }

    // Windows Hello signs the enrollment challenge; the signature derives the key that unwraps the vault's composite key.
    // 1.2.0 WP1: Windows cannot take its prompt back, so a cancel or lock stops waiting for it. An answer that comes later is cleared
    // and releases nothing.
    private async Task<KdbxKey?> ReleaseKeyAsync(VaultProfile profile, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        Record record;
        try { record = ReadRecord(profile.Id) ?? throw new VaultOperationException("hello_not_enrolled", "Windows Hello is not turned on for this vault."); }
        catch (Exception error) when (error is CryptographicException or InvalidDataException or FormatException or System.Text.Json.JsonException)
        {
            var confirmed = await TryRevokeAsync(profile.Id);
            throw new VaultOperationException("hello_record_invalid",
                "Sparta could not read its Windows Hello data for this vault and turned Windows Hello unlock off. Unlock with your master password and key file." +
                (confirmed ? "" : PendingNote));
        }
        if (!await provider.IsAvailableAsync().WaitAsync(token))
            throw new VaultOperationException("hello_unavailable", "Windows Hello is not available right now. Unlock with your master password and key file.");
        var salt = Convert.FromBase64String(record.Salt);
        var challenge = Challenge(salt, record.Profile, record.Enrollment);
        byte[]? signature;
        Task<byte[]?>? signing = null;
        try
        {
            signing = provider.SignAsync(record.KeyName, challenge);
            signature = await signing.WaitAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            _ = signing?.ContinueWith(static late =>
            {
                if (late.IsCompletedSuccessfully && late.Result is { } unused) CryptographicOperations.ZeroMemory(unused);
                _ = late.Exception; // Observed: nobody waits for it any more.
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            throw;
        }
        catch (VaultOperationException error) when (error.Code == "hello_key_missing")
        {
            var confirmed = await TryRevokeAsync(profile.Id);
            throw new VaultOperationException("hello_reset",
                "The Windows Hello key for this vault no longer exists on this device (Windows Hello or the TPM was reset). " +
                "Windows Hello unlock is turned off. Unlock with your master password and key file, then turn it on again." +
                (confirmed ? "" : PendingNote));
        }
        if (signature is null) return null;
        byte[]? wrapKey = null;
        var composite = new byte[32];
        try
        {
            token.ThrowIfCancellationRequested();
            if (!Verifies(Convert.FromBase64String(record.PublicKey), challenge, signature))
                throw new CryptographicException();
            wrapKey = Derive(signature, salt, record.Profile, record.Enrollment);
            var ciphertext = Convert.FromBase64String(record.Ciphertext);
            if (ciphertext.Length != 32) throw new CryptographicException();
            using (var cipher = new ChaCha20Poly1305(wrapKey))
                cipher.Decrypt(Convert.FromBase64String(record.Nonce), ciphertext, Convert.FromBase64String(record.Tag), composite,
                    Associated(record.Profile, record.Enrollment));
        }
        catch (CryptographicException)
        {
            var confirmed = await TryRevokeAsync(profile.Id);
            throw new VaultOperationException("hello_record_invalid",
                "Windows Hello did not release this vault's key, so Windows Hello unlock was turned off. Unlock with your master password and key file." +
                (confirmed ? "" : PendingNote));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signature);
            if (wrapKey is not null) CryptographicOperations.ZeroMemory(wrapKey);
        }
        try
        {
            var key = KdbxKey.FromComposite(composite);
            KeyReleased?.Invoke(key);
            return key;
        }
        finally { CryptographicOperations.ZeroMemory(composite); }
    }

    /// <summary>
    /// Turns Hello off for this vault. Journaled and safe to repeat: (1) a revocation record is written, (2) the wrapped key is
    /// deleted, so Windows Hello can no longer unlock the vault, (3) the Hello key is deleted, (4) Windows must then report
    /// that the key does not exist, and only then (5) the revocation record is removed. Returns only when deletion is
    /// confirmed; otherwise throws "hello_revocation_pending" and the record stays for <see cref="RetryPendingRevocationsAsync"/>.
    /// </summary>
    public async Task RevokeAsync(Guid profile)
    {
        WriteRevocation(profile);
        var path = RecordPath(profile);
        if (File.Exists(path)) File.Delete(path);
        var name = KeyName(profile);
        Exception? failure = null;
        try { await provider.DeleteAsync(name); }
        catch (Exception error) { failure = error; }
        bool exists;
        try { exists = await provider.ExistsAsync(name); }
        catch (Exception error) { failure ??= error; exists = true; }
        if (exists)
            throw new VaultOperationException("hello_revocation_pending",
                "Windows Hello unlock is off for this vault, but Sparta could not confirm that Windows deleted its Windows Hello key" +
                (failure is null ? "" : $" ({failure.GetType().Name})") + ". Sparta will try again; you can also retry in Vault Settings > Authentication.");
        File.Delete(RevocationPath(profile));
    }

    private void WriteRevocation(Guid profile)
    {
        if (File.Exists(RevocationPath(profile))) return;
        PrivateDirectory.Ensure(folder());
        VerifiedBaseline.WriteAtomic(RevocationPath(profile),
            System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new Revocation(1, profile, KeyName(profile), DateTimeOffset.UtcNow)));
    }

    private static string KeyName(Guid profile) => $"SpartaVault.Hello.{profile:N}";

    private static byte[] Challenge(byte[] salt, Guid profile, Guid enrollment)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.ASCII.GetBytes(Purpose + ".Challenge"));
        hash.AppendData(salt);
        hash.AppendData(profile.ToByteArray());
        hash.AppendData(enrollment.ToByteArray());
        return hash.GetHashAndReset();
    }

    private static byte[] Derive(byte[] signature, byte[] salt, Guid profile, Guid enrollment) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, signature, 32, salt, Encoding.ASCII.GetBytes($"{Purpose}.WrapKey|{profile:N}|{enrollment:N}"));

    private static byte[] Associated(Guid profile, Guid enrollment) => Encoding.ASCII.GetBytes($"{Purpose}.Composite|{profile:N}|{enrollment:N}");

    private static bool Verifies(byte[] publicKey, byte[] challenge, byte[] signature)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKey, out _);
            return rsa.KeySize >= 2048 && rsa.VerifyData(challenge, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException) { return false; }
    }

    private static byte[] Entropy(Guid profile) => Encoding.ASCII.GetBytes($"{Purpose}.Record|{profile:N}");

    private Record? ReadRecord(Guid profile)
    {
        var path = RecordPath(profile);
        if (!File.Exists(path)) return null;
        ManagedStorage.RequireRegular(path);
        if (new FileInfo(path).Length > 16384) throw new InvalidDataException();
        var bytes = File.ReadAllBytes(path);
        var json = ProtectedData.Unprotect(bytes, Entropy(profile), DataProtectionScope.CurrentUser);
        try
        {
            var record = System.Text.Json.JsonSerializer.Deserialize<Record>(json);
            return record is { Version: Version } && record.Profile == profile && record.KeyName == KeyName(profile) ? record : throw new InvalidDataException();
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    private void Write(Record record)
    {
        var json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(record);
        try
        {
            PrivateDirectory.Ensure(folder());
            VerifiedBaseline.WriteAtomic(RecordPath(record.Profile), ProtectedData.Protect(json, Entropy(record.Profile), DataProtectionScope.CurrentUser));
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }
}
