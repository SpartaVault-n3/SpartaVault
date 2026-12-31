using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Sparta.Kdbx;

/// <summary>
/// Block-level KDBX cryptography: HMAC-SHA-256 block authentication, AES-256-CBC or ChaCha20 payload encryption, and
/// the inner stream cipher for protected values.
/// </summary>
internal sealed class KdbxCryptography : IDisposable
{
    private static readonly byte[] SalsaNonce = Convert.FromHexString("E830094B97205D2A");
    private readonly byte[] cipherKey;
    private readonly byte[] authenticator;

    internal KdbxCryptography(KdbxSettings settings, KdbxKey key, byte[] salt, byte[] seed, CancellationToken cancellationToken)
    {
        var derived = key.Derive(settings, salt, cancellationToken);
        Span<byte> combined = stackalloc byte[65];
        try
        {
            seed.CopyTo(combined);
            derived.CopyTo(combined[32..64]);
            combined[64] = 1;
            cipherKey = SHA256.HashData(combined[..64]);
            authenticator = SHA512.HashData(combined);
        }
        finally
        {
            KdbxKey.Clear(derived);
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    /// <summary>
    /// Turns the composite key into the transformed key with the vault's own KDF: AES-KDF (older vaults) or Argon2. This is
    /// the deliberately slow step, so its parameters are checked against the limits before any work or memory is spent.
    /// The caller owns and clears the result.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5358",
        Justification = "AES-KDF is defined by KeePass as repeated single-block AES. It derives a key and encrypts no data.")]
    internal static byte[] Transform(KdbxSettings settings, ReadOnlySpan<byte> key, byte[] salt, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        KdbxParameters.Validate(settings, salt.Length);
        if (settings.Derivation == KdbxDerivation.Aes)
        {
            using var aes = Aes.Create();
            aes.Key = salt;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            using var transform = aes.CreateEncryptor();
            var a = key.ToArray();
            var b = new byte[32];
            try
            {
                for (ulong round = 0; round < settings.Rounds; round++)
                {
                    if ((round & 0xFFF) == 0)
                        cancellationToken.ThrowIfCancellationRequested();
                    if (transform.TransformBlock(a, 0, a.Length, b, 0) != a.Length)
                        throw new CryptographicException("AES key transformation failed.");
                    (a, b) = (b, a);
                }
                return SHA256.HashData(a);
            }
            finally { KdbxKey.Clear(a); KdbxKey.Clear(b); }
        }

        var secret = key.ToArray();
        var output = new byte[32];
        try
        {
            var args = new Argon2Parameters.Builder(settings.Derivation == KdbxDerivation.Argon2id
                ? Argon2Parameters.Argon2id : Argon2Parameters.Argon2d)
                .WithVersion((int)settings.ArgonVersion)
                .WithIterations((int)settings.Rounds)
                .WithMemoryAsKB((int)(settings.MemoryBytes / 1024))
                .WithParallelism((int)settings.Parallelism)
                .WithSalt(salt)
                .Build();
            var generator = new Argon2BytesGenerator();
            generator.Init(args);
            generator.GenerateBytes(secret, output);
            cancellationToken.ThrowIfCancellationRequested();
            return output;
        }
        catch { KdbxKey.Clear(output); throw; }
        finally { KdbxKey.Clear(secret); }
    }

    private byte[] BlockKey(ulong index)
    {
        Span<byte> data = stackalloc byte[72];
        try
        {
            BinaryPrimitives.WriteUInt64LittleEndian(data, index);
            authenticator.CopyTo(data[8..]);
            return SHA512.HashData(data);
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    internal byte[] HeaderTag(ReadOnlySpan<byte> data)
    {
        var key = BlockKey(ulong.MaxValue);
        try { return HMACSHA256.HashData(key, data); }
        finally { KdbxKey.Clear(key); }
    }

    internal byte[] BlockTag(ulong index, ReadOnlySpan<byte> data)
    {
        var key = BlockKey(index);
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
            Span<byte> prefix = stackalloc byte[12];
            BinaryPrimitives.WriteUInt64LittleEndian(prefix, index);
            BinaryPrimitives.WriteInt32LittleEndian(prefix[8..], data.Length);
            hmac.AppendData(prefix);
            hmac.AppendData(data);
            return hmac.GetHashAndReset();
        }
        finally { KdbxKey.Clear(key); }
    }

    internal byte[] Cipher(KdbxCipher cipher, byte[] iv, byte[] data, bool encrypt)
    {
        if (cipher == KdbxCipher.ChaCha20)
            return Apply(CreateStream(3, cipherKey, iv), data);
        using var aes = Aes.Create();
        aes.Key = cipherKey;
        return encrypt ? aes.EncryptCbc(data, iv, PaddingMode.PKCS7) : aes.DecryptCbc(data, iv, PaddingMode.PKCS7);
    }

    internal static IStreamCipher ProtectedStream(uint algorithm, byte[] seed)
    {
        var expanded = algorithm == 2 ? SHA256.HashData(seed) : SHA512.HashData(seed);
        var key = expanded.AsSpan(0, 32).ToArray();
        try
        {
            return CreateStream(algorithm, key, algorithm == 2 ? SalsaNonce : expanded.AsSpan(32, 12).ToArray());
        }
        finally { KdbxKey.Clear(expanded); KdbxKey.Clear(key); }
    }

    internal static IStreamCipher CreateStream(uint algorithm, byte[] key, byte[] nonce)
    {
        IStreamCipher cipher = algorithm switch
        {
            2 => new Salsa20Engine(),
            3 => new ChaCha7539Engine(),
            _ => throw new KdbxCompatibilityException("Unsupported protected-field stream cipher.")
        };
        cipher.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        return cipher;
    }

    internal static byte[] Apply(IStreamCipher cipher, byte[] data)
    {
        var result = new byte[data.Length];
        cipher.ProcessBytes(data, 0, data.Length, result, 0);
        return result;
    }

    public void Dispose()
    {
        KdbxKey.Clear(cipherKey);
        KdbxKey.Clear(authenticator);
    }
}
