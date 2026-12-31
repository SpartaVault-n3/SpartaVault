using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Sparta.Core;

/// <summary>What a local envelope protects: the active vault, a fallback or a recovery copy.</summary>
internal enum EnvelopePurpose : byte { Active = 1, Previous = 2, Recovery = 3, Baseline = 4 }

/// <summary>Authenticates local KDBX envelopes. The inner KDBX bytes remain the synchronization representation.</summary>
internal sealed class LocalVaultEnvelope
{
    private const byte Version = 1;
    private const byte ChaCha20Poly1305Id = 1;
    private const int HeaderSize = 88;
    private const int TagSize = 16;
    private const int NonceOffset = 40;
    private readonly Guid profile;
    private readonly Guid keyId;
    private readonly IManagedKeyCredentials credentials;
    private string? generationDirectory;
    private bool stagingGeneration;
    internal Guid KeyId => keyId;
    internal Guid ProfileId => profile;
    internal VaultGenerations Generations => new(Directory, profile, credentials);

    private LocalVaultEnvelope(string directory, Guid profile, Guid keyId, IManagedKeyCredentials credentials)
    {
        Directory = directory;
        this.profile = profile;
        this.keyId = keyId;
        this.credentials = credentials;
    }

    internal string Directory { get; }
    internal string SyncRoot => Path.Combine(Directory, "sync-state");
    private string CounterPath => Path.Combine(generationDirectory ?? Directory, "envelope-nonce.json");
    private static string KeyPath(string directory) => Path.Combine(directory, "envelope-key.json");

    internal static bool IsProvisioned(string directory) => ManagedStorage.ExistsRegular(KeyPath(directory));

    /// <summary>
    /// 1.1 B2: the exact Credential Manager records (profile, key id) that the envelopes in <paramref name="directory"/>
    /// and its generation folders name for <paramref name="profile"/>. Cleanup deletes only these, never by prefix.
    /// </summary>
    internal static IReadOnlyList<Guid> OwnedKeyIds(string directory, Guid profile)
    {
        var keys = new List<Guid>();
        foreach (var path in System.IO.Directory.EnumerateFiles(directory, "envelope-key.json", SearchOption.AllDirectories))
        {
            ManagedStorage.RequireRegular(path);
            if (VerifiedBaseline.ReadRecord<KeyRecord>(path) is { Version: Version } record && record.Profile == profile && record.KeyId != Guid.Empty)
                keys.Add(record.KeyId);
            else throw new InvalidDataException("An envelope key record could not be verified.");
        }
        return keys.Distinct().ToArray();
    }

    public static LocalVaultEnvelope Provision(string directory, Guid profile, IManagedKeyCredentials credentials, Guid? generation = null)
    {
        RequireSupport();
        if (profile == Guid.Empty) throw new ArgumentException("A vault profile is required.");
        var path = KeyPath(directory);
        using var locked = Hold(Path.Combine(directory, "envelope-setup.lock"));
        KeyRecord state;
        if (ManagedStorage.ExistsRegular(path))
        {
            state = VerifiedBaseline.ReadRecord<KeyRecord>(path) ?? throw MissingKey();
            if (state is not { Version: Version } || state.Profile != profile || state.KeyId == Guid.Empty) throw MissingKey();
            if (state.Active) return new(directory, profile, state.KeyId, credentials);
        }
        else
        {
            if (ManagedStorage.ExistsRegular(Path.Combine(directory, "envelope-nonce.json"))) throw MissingKey();
            state = new(Version, profile, generation ?? Guid.NewGuid(), false);
            VerifiedBaseline.WriteRecord(path, state);
        }

        var id = state.KeyId;
        var envelope = new LocalVaultEnvelope(directory, profile, id, credentials);
        // No caller may write ciphertext until setup is marked active. An interrupted
        // setup may finish with the same credential, but used or unverifiable state is refused.
        if (System.IO.Directory.EnumerateFiles(directory, "*.kdbx", SearchOption.TopDirectoryOnly).Any())
            throw MissingKey();
        var existing = credentials.Read(profile, id);
        var hasCounter = ManagedStorage.ExistsRegular(envelope.CounterPath);
        if (existing is null && hasCounter) throw MissingKey();
        var key = existing ?? RandomNumberGenerator.GetBytes(32);
        try
        {
            if (key.Length != 32) throw MissingKey();
            var expected = new NonceState(Version, id, 0, LedgerTag(key, id, 0));
            if (hasCounter && VerifiedBaseline.ReadRecord<NonceState>(envelope.CounterPath) != expected)
                throw MissingNonce();
            if (existing is null) credentials.Write(profile, id, key);
            if (!hasCounter) VerifiedBaseline.WriteRecord(envelope.CounterPath, expected);
            VerifiedBaseline.WriteRecord(path, state with { Active = true });
            return envelope;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static LocalVaultEnvelope Open(string directory, Guid profile, IManagedKeyCredentials credentials)
    {
        RequireSupport();
        var path = KeyPath(directory);
        if (!ManagedStorage.ExistsRegular(path)) throw MissingKey();
        var state = VerifiedBaseline.ReadRecord<KeyRecord>(path);
        if (profile == Guid.Empty || state is not { Active: true, Version: Version } || state.Profile != profile || state.KeyId == Guid.Empty)
            throw MissingKey();
        return new(directory, profile, state.KeyId, credentials);
    }

    internal static LocalVaultEnvelope ForGeneration(string directory, string nonceDirectory, Guid profile,
        Guid generation, IManagedKeyCredentials credentials, bool staging = false)
    {
        var metadata = Open(nonceDirectory, profile, credentials);
        if (metadata.KeyId != generation) throw MissingKey();
        return new LocalVaultEnvelope(directory, profile, generation, credentials)
        {
            generationDirectory = nonceDirectory,
            stagingGeneration = staging
        };
    }

    internal void AssertWritable()
    {
        if (!stagingGeneration) Generations.AssertWritable(keyId);
    }

    internal Snapshot Read(string path, EnvelopePurpose purpose, string binding, CancellationToken token = default)
    {
        ManagedStorage.RequireRegular(path);
        using var file = File.OpenRead(path);
        return Read(file, purpose, binding, token);
    }

    internal Snapshot Read(Stream file, EnvelopePurpose purpose, string binding, CancellationToken token = default)
    {
        RequireSupport();
        token.ThrowIfCancellationRequested();
        Span<byte> header = stackalloc byte[HeaderSize];
        Span<byte> tag = stackalloc byte[TagSize];
        if (file.Length is < (HeaderSize + TagSize + 1) or > (HeaderSize + TagSize + Snapshot.MaxBytes))
            throw BadEnvelope();
        file.ReadExactly(header);
        var bytes = BinaryPrimitives.ReadInt32LittleEndian(header[52..56]);
        Span<byte> expected = stackalloc byte[HeaderSize];
        var readKeyId = purpose == EnvelopePurpose.Active ? keyId : new Guid(header[8..24]);
        if (readKeyId == Guid.Empty) throw BadEnvelope();
        FillHeader(expected, purpose, binding, bytes, readKeyId);
        header.Slice(NonceOffset, 12).CopyTo(expected.Slice(NonceOffset, 12));
        if (!header.SequenceEqual(expected) || bytes != file.Length - HeaderSize - TagSize ||
            !header.Slice(NonceOffset, 4).SequenceEqual("SVE1"u8))
            throw BadEnvelope();

        file.ReadExactly(tag);
        var ciphertext = new byte[bytes];
        file.ReadExactly(ciphertext);
        token.ThrowIfCancellationRequested();
        var plaintext = new byte[bytes];
        var key = ReadKey(readKeyId);
        try
        {
            using var cipher = new ChaCha20Poly1305(key);
            cipher.Decrypt(header.Slice(NonceOffset, 12), ciphertext, tag, plaintext, header);
            token.ThrowIfCancellationRequested();
            Snapshot.RequireVault(plaintext);
            return new Snapshot(plaintext);
        }
        catch (AuthenticationTagMismatchException) { CryptographicOperations.ZeroMemory(plaintext); throw BadEnvelope(); }
        catch { CryptographicOperations.ZeroMemory(plaintext); throw; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal void Write(Stream file, Snapshot snapshot, EnvelopePurpose purpose, string binding, CancellationToken token = default,
        Action<string>? step = null)
    {
        step?.Invoke("verify_envelope_generation");
        RequireSupport();
        token.ThrowIfCancellationRequested();
        using var generationLock = stagingGeneration ? null : Generations.Lock();
        AssertWritable();
        Snapshot.RequireVault(snapshot.Bytes);
        if (snapshot.Bytes.Length > Snapshot.MaxBytes) throw BadEnvelope();
        Span<byte> header = stackalloc byte[HeaderSize];
        Span<byte> tag = stackalloc byte[TagSize];
        FillHeader(header, purpose, binding, snapshot.Bytes.Length, keyId);
        var key = ReadKey(keyId);
        try
        {
            step?.Invoke("reserve_encryption_nonce");
            ReserveNonce(key, header.Slice(NonceOffset, 12));
            token.ThrowIfCancellationRequested();
            step?.Invoke("encrypt_local_envelope");
            var ciphertext = new byte[snapshot.Bytes.Length];
            using var cipher = new ChaCha20Poly1305(key);
            cipher.Encrypt(header.Slice(NonceOffset, 12), snapshot.Bytes, ciphertext, tag, header);
            token.ThrowIfCancellationRequested();
            step?.Invoke("write_staged_ciphertext");
            file.Write(header);
            file.Write(tag);
            file.Write(ciphertext);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private void FillHeader(Span<byte> header, EnvelopePurpose purpose, string binding, int bytes, Guid recordKey)
    {
        "SVE!"u8.CopyTo(header);
        header[4] = Version;
        header[5] = ChaCha20Poly1305Id;
        header[6] = (byte)purpose;
        header[7] = 0;
        recordKey.TryWriteBytes(header[8..24]);
        profile.TryWriteBytes(header[24..40]);
        // Nonce starts after both GUIDs.
        BinaryPrimitives.WriteInt32LittleEndian(header[52..56], bytes);
        SHA256.HashData(Encoding.UTF8.GetBytes(binding), header[56..]);
    }

    private void ReserveNonce(ReadOnlySpan<byte> key, Span<byte> nonce)
    {
        using var locked = Hold(Path.Combine(generationDirectory ?? Directory, "envelope-nonce.lock"));
        if (!ManagedStorage.ExistsRegular(CounterPath)) throw MissingNonce();
        var state = VerifiedBaseline.ReadRecord<NonceState>(CounterPath);
        if (state is null || state.Version != Version || state.KeyId != keyId || state.Next == ulong.MaxValue ||
            !VerifiedBaseline.ValidHash(state.Authentication) || !CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(state.Authentication), Convert.FromHexString(LedgerTag(key, keyId, state.Next))))
            throw MissingNonce();
        // Reserve the value on disk before the cipher sees it. A cancelled, failed or
        // uncommitted write loses its number. Rolling back data never rolls back this ledger.
        var next = state.Next + 1;
        VerifiedBaseline.WriteRecord(CounterPath, state with { Next = next, Authentication = LedgerTag(key, keyId, next) });
        "SVE1"u8.CopyTo(nonce);
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], state.Next);
    }

    private static string LedgerTag(ReadOnlySpan<byte> key, Guid id, ulong next)
    {
        Span<byte> macKey = stackalloc byte[32];
        Span<byte> data = stackalloc byte[24];
        id.TryWriteBytes(data);
        BinaryPrimitives.WriteUInt64BigEndian(data[16..], next);
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, macKey, salt: default, info: "SpartaVault080/LocalVaultEnvelope/NonceLedger/v1"u8);
            Span<byte> tag = stackalloc byte[32];
            HMACSHA256.HashData(macKey, data, tag);
            return Convert.ToHexString(tag);
        }
        finally { CryptographicOperations.ZeroMemory(macKey); }
    }

    private byte[] ReadKey(Guid recordKey)
    {
        var key = credentials.Read(profile, recordKey) ?? throw MissingKey();
        if (key.Length == 32) return key;
        CryptographicOperations.ZeroMemory(key);
        throw MissingKey();
    }

    internal static FileStream Hold(string path)
    {
        ManagedStorage.ExistsRegular(path);
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None); }
        catch (IOException error) when ((error.HResult & 0xffff) is 32 or 33)
        {
            throw new PilotFailure("vault_envelope_in_use", "Another Sparta process is using this vault's protection state. Retry when it finishes.");
        }
    }

    private static void RequireSupport()
    {
        if (!ChaCha20Poly1305.IsSupported)
            throw new PilotFailure("vault_envelope_unsupported",
                "This Windows runtime does not support ChaCha20-Poly1305. Use a supported Windows 11 system. Existing vault data was retained.");
    }

    private static PilotFailure MissingKey() => new("vault_envelope_key_unavailable",
        "The local vault encryption key is unavailable. Use the original Windows account and keep the local encrypted data for recovery review.");
    private static PilotFailure MissingNonce() => new("vault_envelope_nonce_unavailable",
        "Sparta could not verify the vault's encryption ledger. Keep the encrypted data and contact support before saving.");
    private static PilotFailure BadEnvelope() => new("vault_envelope_invalid",
        "The protected local file did not authenticate for this vault and operation. The encrypted file was retained.");

    private sealed record KeyRecord(int Version, Guid Profile, Guid KeyId, bool Active);
    private sealed record NonceState(int Version, Guid KeyId, ulong Next, string Authentication);
}
