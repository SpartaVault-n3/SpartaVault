using System.Buffers.Binary;
using System.Text;

namespace Sparta.Kdbx;

/// <summary>Supported payload ciphers.</summary>
public enum KdbxCipher { Aes256, ChaCha20 }
/// <summary>Supported key derivation functions.</summary>
public enum KdbxDerivation { Aes, Argon2d, Argon2id }

/// <summary>Encryption and key-derivation settings for a new or re-encrypted vault.</summary>
public sealed record KdbxSettings(KdbxCipher Cipher, KdbxDerivation Derivation, bool Compressed,
    ulong Rounds, ulong MemoryBytes = 0, uint Parallelism = 0, uint ArgonVersion = 0)
{
    public const uint MaximumArgonMemoryKiB = 256 * 1024;
    public const uint MaximumArgonIterations = 32;
    public const uint MaximumArgonParallelism = 16;

    public KdbxSettings ValidateForCreation()
    {
        if (Derivation is not (KdbxDerivation.Argon2id or KdbxDerivation.Argon2d))
            throw new KdbxCompatibilityException("Choose Argon2id or Argon2d for a new vault.");
        KdbxParameters.Validate(this, 32);
        return this;
    }

    public Task<TimeSpan> BenchmarkAsync(CancellationToken cancellationToken = default) => Task.Run(() =>
    {
        ValidateForCreation();
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var derived = KdbxCryptography.Transform(this, new byte[32], new byte[32], cancellationToken);
        try { return timer.Elapsed; }
        finally { KdbxKey.Clear(derived); }
    }, cancellationToken);

    public static KdbxSettings Default { get; } = new(KdbxCipher.Aes256, KdbxDerivation.Argon2id, true,
        4, 64 * 1024 * 1024, 2, 0x13);
}

/// <summary>Reads and validates header parameters (cipher and KDF identifiers, Argon2 and AES-KDF settings) within the limits.</summary>
internal static class KdbxParameters
{
    private static readonly byte[] AesUuid = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");
    private static readonly byte[] ArgonD = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
    private static readonly byte[] ArgonId = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");
    internal static readonly byte[] AesCipher = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
    internal static readonly byte[] ChaChaCipher = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    internal static (KdbxSettings Settings, byte[] Salt) Read(byte[] field, KdbxCipher cipher, bool compressed)
    {
        using var stream = new MemoryStream(field, writable: false);
        using var reader = new BinaryReader(stream, Utf8);
        if (reader.ReadUInt16() != 0x100)
            throw new KdbxCompatibilityException("The key derivation parameter dictionary version is unsupported.");
        var values = new Dictionary<string, (byte Type, byte[] Data)>(StringComparer.Ordinal);
        for (var type = reader.ReadByte(); type != 0; type = reader.ReadByte())
        {
            var name = Utf8.GetString(ReadSized(reader, 64));
            if (values.Count >= 12 || !values.TryAdd(name, (type, ReadSized(reader, 4096))))
                throw new InvalidDataException("Duplicate or excessive key derivation parameters.");
        }
        if (stream.Position != stream.Length)
            throw new InvalidDataException("Trailing key derivation data.");

        var uuid = Take("$UUID", 0x42, 16);
        var derivation = uuid.AsSpan().SequenceEqual(AesUuid) ? KdbxDerivation.Aes :
            uuid.AsSpan().SequenceEqual(ArgonD) ? KdbxDerivation.Argon2d :
            uuid.AsSpan().SequenceEqual(ArgonId) ? KdbxDerivation.Argon2id :
            throw new KdbxCompatibilityException("The vault uses an unsupported key derivation function.");
        var salt = Take("S", 0x42);
        var settings = derivation == KdbxDerivation.Aes
            ? new KdbxSettings(cipher, derivation, compressed, U64("R"))
            : new KdbxSettings(cipher, derivation, compressed, U64("I"), U64("M"), U32("P"), U32("V"));
        if (values.Count != 0)
            throw new KdbxCompatibilityException("Unrecognized key derivation parameters. The encrypted vault was preserved.");
        Validate(settings, salt.Length);
        return (settings, salt);

        byte[] Take(string name, byte type, int? length = null)
        {
            if (!values.Remove(name, out var value) || value.Type != type ||
                length.HasValue && value.Data.Length != length.Value)
                throw new InvalidDataException("Invalid key derivation parameter.");
            return value.Data;
        }
        ulong U64(string name) => BinaryPrimitives.ReadUInt64LittleEndian(Take(name, 5, 8));
        uint U32(string name) => BinaryPrimitives.ReadUInt32LittleEndian(Take(name, 4, 4));
    }

    internal static byte[] Write(KdbxSettings settings, byte[] salt)
    {
        Validate(settings, salt.Length);
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Utf8);
        writer.Write((ushort)0x100);
        Field(0x42, "$UUID", settings.Derivation switch
        {
            KdbxDerivation.Aes => AesUuid,
            KdbxDerivation.Argon2d => ArgonD,
            KdbxDerivation.Argon2id => ArgonId,
            _ => throw new ArgumentOutOfRangeException(nameof(settings))
        });
        if (settings.Derivation == KdbxDerivation.Aes)
        {
            Field(0x42, "S", salt);
            Field(5, "R", UInt64(settings.Rounds));
        }
        else
        {
            Field(4, "V", UInt32(settings.ArgonVersion));
            Field(0x42, "S", salt);
            Field(5, "I", UInt64(settings.Rounds));
            Field(5, "M", UInt64(settings.MemoryBytes));
            Field(4, "P", UInt32(settings.Parallelism));
        }
        writer.Write((byte)0);
        return stream.ToArray();

        void Field(byte type, string name, byte[] value)
        {
            writer.Write(type);
            writer.Write(name.Length);
            writer.Write(Utf8.GetBytes(name));
            writer.Write(value.Length);
            writer.Write(value);
        }
    }

    /// <summary>
    /// The KDF limits. A file's own parameters are applied before it can be authenticated, so a hostile file could
    /// otherwise ask for unlimited memory or time (CWE-400).
    /// </summary>
    internal static void Validate(KdbxSettings settings, int saltLength)
    {
        if (!Enum.IsDefined(settings.Cipher) || !Enum.IsDefined(settings.Derivation))
            throw new KdbxCompatibilityException("Unsupported cipher or key derivation method.");
        if (settings.Derivation == KdbxDerivation.Aes)
        {
            if (saltLength != 32 || settings.Rounds > 20_000_000 || settings.MemoryBytes != 0 ||
                settings.Parallelism != 0 || settings.ArgonVersion != 0)
                throw new KdbxCompatibilityException("AES-KDF parameters exceed the supported policy.");
        }
        else if (saltLength is < 8 or > 1024 || settings.ArgonVersion is not (0x10 or 0x13) ||
            settings.Rounds is < 1 or > KdbxSettings.MaximumArgonIterations ||
            settings.Parallelism is < 1 or > KdbxSettings.MaximumArgonParallelism ||
            settings.MemoryBytes < settings.Parallelism * 8192UL || settings.MemoryBytes > KdbxSettings.MaximumArgonMemoryKiB * 1024UL ||
            settings.MemoryBytes % 1024 != 0 || settings.Rounds * settings.MemoryBytes > 2UL * 1024 * 1024 * 1024)
        {
            throw new KdbxCompatibilityException("Argon2 parameters exceed the supported policy. The vault settings were not changed.");
        }
    }

    internal static byte[] ReadSized(BinaryReader reader, int limit)
    {
        var size = reader.ReadInt32();
        if (size < 0 || size > limit)
            throw new InvalidDataException("Invalid KDBX field length.");
        return ReadExact(reader, size);
    }

    internal static byte[] ReadExact(BinaryReader reader, int size)
    {
        if (reader.BaseStream.Length - reader.BaseStream.Position < size)
            throw new EndOfStreamException();
        var data = new byte[size];
        reader.BaseStream.ReadExactly(data);
        return data;
    }

    internal static byte[] UInt32(uint value)
    {
        var result = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(result, value);
        return result;
    }

    internal static byte[] UInt64(ulong value)
    {
        var result = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(result, value);
        return result;
    }
}
