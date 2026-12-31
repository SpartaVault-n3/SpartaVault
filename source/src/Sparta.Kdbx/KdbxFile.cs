using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Sparta.Kdbx;

/// <summary>Reads and writes authenticated KDBX 4.0 and 4.1 files.</summary>
public static class KdbxFile
{
    private const uint Signature1 = 0x9AA2D903;
    private const uint Signature2 = 0xB54BFB67;
    private static readonly byte[] HeaderTerminator = [13, 10, 13, 10];

    internal static void RequireSupportedFormat(ReadOnlySpan<byte> header)
    {
        if (UnsupportedFormat(header) is { } message)
            throw new KdbxCompatibilityException(message);
        if (header.Length < 12 || BinaryPrimitives.ReadUInt32LittleEndian(header) != Signature1 ||
            BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) != Signature2)
            throw new InvalidDataException("Unrecognized KDBX file signature.");
        if (BinaryPrimitives.ReadUInt32LittleEndian(header[8..]) is not (0x00040000 or 0x00040001))
            throw new KdbxCompatibilityException(VersionMessage(BinaryPrimitives.ReadUInt32LittleEndian(header[8..])));
    }

    /// <summary>
    /// Describes a recognized KeePass format that cannot be opened (KeePass 1.x KDB, KDBX 2.x/3.x or a later KDBX major
    /// version), from the unencrypted signature and version only. Null when the header is KDBX 4.0/4.1 or not a KeePass file.
    /// </summary>
    public static string? UnsupportedFormat(ReadOnlySpan<byte> header)
    {
        if (header.Length < 8 || BinaryPrimitives.ReadUInt32LittleEndian(header) != Signature1) return null;
        var second = BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
        if (second == 0xB54BFB65)
            return "This is a KeePass 1.x database (.kdb). Sparta Vault opens KDBX 4 only. Open it in KeePass 2 or KeePassXC, " +
                "which converts it to KDBX 4, then open the converted file here.";
        if (second is not (Signature2 or 0xB54BFB66) || header.Length < 12) return null;
        var version = BinaryPrimitives.ReadUInt32LittleEndian(header[8..]);
        return second == Signature2 && version is 0x00040000 or 0x00040001 ? null : VersionMessage(version);
    }

    private static string VersionMessage(uint version)
    {
        var major = version >> 16;
        var name = $"KDBX {major}.{version & 0xFFFF}";
        return major > 4
            ? $"This vault uses {name}, a newer format than Sparta Vault supports. It opens KDBX 4.0 and 4.1. The file was not changed."
            : $"This vault uses {name}, an older format that Sparta Vault does not support. It opens KDBX 4.0 and 4.1 only. " +
              "To convert it, open it in KeePassXC or KeePass 2, choose the KDBX 4 format or the Argon2 key derivation in its " +
              "database security settings, save it, then open the saved file here. The file was not changed.";
    }

    public static KdbxDocument Open(byte[] encrypted, KdbxKey key, CancellationToken cancellationToken = default) =>
        Open(encrypted, key, cancellationToken, null);

    internal static KdbxDocument Open(byte[] encrypted, KdbxKey key, CancellationToken cancellationToken, Action<string, long>? observe)
    {
        ArgumentNullException.ThrowIfNull(encrypted);
        ArgumentNullException.ThrowIfNull(key);
        cancellationToken.ThrowIfCancellationRequested();
        if (encrypted.Length > KdbxLimits.FileBytes)
            throw new InvalidDataException("Encrypted vault exceeds 64 MiB.");
        try { return Read(encrypted, key, cancellationToken, observe); }
        catch (EndOfStreamException) { throw new InvalidDataException("The KDBX file ended unexpectedly."); }
        catch (System.Text.DecoderFallbackException) { throw new InvalidDataException("Invalid KDBX text encoding."); }
    }

    /// <summary>
    /// Derives and caches the transformed key for <paramref name="encrypted"/> without authenticating or decrypting
    /// it, so a later <see cref="Open(byte[], KdbxKey, CancellationToken)"/> skips the KDF. Invalid input is ignored:
    /// the authenticated open reports it.
    /// </summary>
    internal static void PrepareKey(byte[] encrypted, KdbxKey key, CancellationToken ct)
    {
        try
        {
            if (encrypted.Length > KdbxLimits.FileBytes) return;
            using var source = new MemoryStream(encrypted, writable: false);
            using var reader = new BinaryReader(source);
            if (reader.ReadUInt32() != Signature1 || reader.ReadUInt32() != Signature2 ||
                reader.ReadUInt32() is not (0x00040000 or 0x00040001))
                return;
            var fields = ReadHeader(reader);
            var cipherId = RequireField(fields, 2, 16);
            var cipher = cipherId.SequenceEqual(KdbxParameters.AesCipher) ? KdbxCipher.Aes256 :
                cipherId.SequenceEqual(KdbxParameters.ChaChaCipher) ? KdbxCipher.ChaCha20 : (KdbxCipher?)null;
            var compression = BinaryPrimitives.ReadUInt32LittleEndian(RequireField(fields, 3, 4));
            if (cipher is null || compression > 1) return;
            var (settings, salt) = KdbxParameters.Read(RequireField(fields, 11), cipher.Value, compression == 1);
            KdbxKey.Clear(key.Derive(settings, salt, ct));
        }
        catch (Exception error) when (error is InvalidDataException or EndOfStreamException or KdbxCompatibilityException or
            System.Text.DecoderFallbackException) { }
    }

    /// <summary>
    /// Opens a file in the order that keeps untrusted data out: header limits and checksum, key derivation, the
    /// header's authentication, then each block's authentication. Only bytes that passed all of them are decrypted,
    /// decompressed (within a limit) and parsed.
    /// </summary>
    private static KdbxDocument Read(byte[] encrypted, KdbxKey key, CancellationToken ct, Action<string, long>? observe)
    {
        using var source = new MemoryStream(encrypted, writable: false);
        using var reader = new BinaryReader(source);
        if (UnsupportedFormat(encrypted) is { } unsupported)
            throw new KdbxCompatibilityException(unsupported);
        if (reader.ReadUInt32() != Signature1 || reader.ReadUInt32() != Signature2)
            throw new InvalidDataException("Unrecognized KDBX file signature.");
        var version = reader.ReadUInt32();
        if (version is not (0x00040000 or 0x00040001))
            throw new KdbxCompatibilityException(VersionMessage(version));

        var fields = ReadHeader(reader);
        var headerBytes = encrypted.AsSpan(0, (int)source.Position);
        var suppliedHash = KdbxParameters.ReadExact(reader, 32);
        var suppliedTag = KdbxParameters.ReadExact(reader, 32);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(headerBytes), suppliedHash))
            throw new InvalidDataException("The KDBX header checksum does not match.");

        var cipherId = RequireField(fields, 2, 16);
        var cipher = cipherId.SequenceEqual(KdbxParameters.AesCipher) ? KdbxCipher.Aes256 :
            cipherId.SequenceEqual(KdbxParameters.ChaChaCipher) ? KdbxCipher.ChaCha20 :
            throw new KdbxCompatibilityException("The vault uses an unsupported cipher.");
        var compression = BinaryPrimitives.ReadUInt32LittleEndian(RequireField(fields, 3, 4));
        if (compression > 1)
            throw new KdbxCompatibilityException("The vault uses unsupported compression.");
        var masterSeed = RequireField(fields, 4, 32);
        var iv = RequireField(fields, 7, cipher == KdbxCipher.Aes256 ? 16 : 12);
        var (settings, salt) = KdbxParameters.Read(RequireField(fields, 11), cipher, compression == 1);
        observe?.Invoke("key_derivation", 0);
        var kdfStart = System.Diagnostics.Stopwatch.GetTimestamp();
        using var crypto = new KdbxCryptography(settings, key, salt, masterSeed, ct);
        observe?.Invoke("header_authentication", (long)System.Diagnostics.Stopwatch.GetElapsedTime(kdfStart).TotalMilliseconds);
        if (!CryptographicOperations.FixedTimeEquals(crypto.HeaderTag(headerBytes), suppliedTag))
            throw new KdbxAuthenticationException();

        observe?.Invoke("payload_authentication", 0);
        using var payload = new MemoryStream();
        for (ulong index = 0; ; index++)
        {
            ct.ThrowIfCancellationRequested();
            var supplied = KdbxParameters.ReadExact(reader, 32);
            var block = KdbxParameters.ReadSized(reader, KdbxLimits.BlockBytes);
            if (!CryptographicOperations.FixedTimeEquals(crypto.BlockTag(index, block), supplied))
                throw new InvalidDataException("Encrypted KDBX payload authentication failed.");
            if (block.Length == 0)
                break;
            payload.Write(block);
        }
        if (source.Position != source.Length)
            throw new InvalidDataException("Trailing data after the authenticated KDBX payload.");

        observe?.Invoke("payload_decryption", 0);
        var plain = crypto.Cipher(cipher, iv, payload.ToArray(), encrypt: false);
        try
        {
            observe?.Invoke("model_validation", 0);
            using var encoded = new MemoryStream(plain, writable: false);
            if (!settings.Compressed)
                return KdbxXml.Read(encoded, version, settings, fields.GetValueOrDefault((byte)12), ct);
            using var zip = new GZipStream(encoded, CompressionMode.Decompress);
            using var expanded = new ClearingMemoryStream(KdbxLimits.PayloadBytes,
                () => new InvalidDataException("The KDBX payload exceeds its resource limit."));
            CopyBounded(zip, expanded, ct);
            expanded.Position = 0;
            return KdbxXml.Read(expanded, version, settings, fields.GetValueOrDefault((byte)12), ct);
        }
        finally { KdbxKey.Clear(plain); }
    }

    /// <summary>
    /// Encrypts a model with a new seed, salt and nonce each time. Plaintext exists only in buffers that are cleared
    /// before returning.
    /// </summary>
    public static byte[] Save(KdbxDocument document, KdbxKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(key);
        cancellationToken.ThrowIfCancellationRequested();
        var settings = document.Settings;
        var seed = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(settings.Cipher == KdbxCipher.Aes256 ? 16 : 12);
        var salt = RandomNumberGenerator.GetBytes(32);
        using var output = Bounded(KdbxLimits.FileBytes);
        using var writer = new BinaryWriter(output);
        writer.Write(Signature1);
        writer.Write(Signature2);
        writer.Write(document.FormatVersion);
        WriteField(writer, 2, settings.Cipher == KdbxCipher.Aes256 ? KdbxParameters.AesCipher : KdbxParameters.ChaChaCipher);
        WriteField(writer, 3, KdbxParameters.UInt32(settings.Compressed ? 1U : 0U));
        WriteField(writer, 4, seed);
        WriteField(writer, 7, iv);
        WriteField(writer, 11, KdbxParameters.Write(settings, salt));
        if (document.PublicCustomData is { } custom)
            WriteField(writer, 12, custom);
        WriteField(writer, 0, HeaderTerminator);
        using var crypto = new KdbxCryptography(settings, key, salt, seed, cancellationToken);
        var header = output.ToArray();
        writer.Write(SHA256.HashData(header));
        writer.Write(crypto.HeaderTag(header));
        using var plain = Bounded(KdbxLimits.PayloadBytes);
        using var compressed = Bounded(KdbxLimits.FileBytes);
        byte[]? encoded = null;
        try
        {
            KdbxXml.Write(plain, document, cancellationToken);
            if (settings.Compressed)
            {
                using (var zip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
                    zip.Write(plain.GetBuffer().AsSpan(0, (int)plain.Length));
                encoded = compressed.ToArray();
            }
            else
                encoded = plain.ToArray();
            var cipher = crypto.Cipher(settings.Cipher, iv, encoded, encrypt: true);
            var index = 0UL;
            for (var offset = 0; offset < cipher.Length; )
            {
                cancellationToken.ThrowIfCancellationRequested();
                var length = Math.Min(1024 * 1024, cipher.Length - offset);
                WriteBlock(cipher.AsSpan(offset, length), index++);
                offset += length;
            }
            WriteBlock([], index);
            return output.ToArray();
        }
        finally { KdbxKey.Clear(encoded); }

        static ClearingMemoryStream Bounded(int limit) =>
            new(limit, () => new InvalidDataException("The serialized KDBX exceeds its resource limit."));

        void WriteBlock(ReadOnlySpan<byte> block, ulong index)
        {
            writer.Write(crypto.BlockTag(index, block));
            writer.Write(block.Length);
            writer.Write(block);
        }
    }

    internal static void WriteField(BinaryWriter writer, byte type, byte[] data)
    {
        writer.Write(type);
        writer.Write(data.Length);
        writer.Write(data);
    }

    private static Dictionary<byte, byte[]> ReadHeader(BinaryReader reader)
    {
        var fields = new Dictionary<byte, byte[]>();
        while (reader.BaseStream.Position <= KdbxLimits.HeaderBytes - sizeof(byte) - sizeof(int))
        {
            var type = reader.ReadByte();
            var data = KdbxParameters.ReadSized(reader, KdbxLimits.HeaderBytes - (int)reader.BaseStream.Position - sizeof(int));
            if (type == 0)
            {
                if (!data.SequenceEqual(HeaderTerminator))
                    throw new InvalidDataException("Invalid KDBX header terminator.");
                return fields;
            }
            if (type is not (2 or 3 or 4 or 7 or 11 or 12))
                throw new KdbxCompatibilityException("The vault contains an unsupported header field.");
            if (!fields.TryAdd(type, data))
                throw new InvalidDataException("Duplicate KDBX header field.");
        }
        throw new InvalidDataException("The KDBX header is too large.");
    }

    private static byte[] RequireField(Dictionary<byte, byte[]> fields, byte type, int? length = null)
    {
        if (!fields.TryGetValue(type, out var value) || length.HasValue && value.Length != length.Value)
            throw new InvalidDataException("Missing or invalid KDBX header field.");
        return value;
    }

    /// <summary>
    /// Copies decompressed plaintext into <paramref name="output"/>, whose own limit stops a compressed file that expands
    /// without end. The pooled array held plaintext, so it is cleared before other code can rent it.
    /// </summary>
    internal static void CopyBounded(Stream input, ClearingMemoryStream output, CancellationToken cancellationToken)
    {
        var bytes = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int size;
            while ((size = input.Read(bytes, 0, bytes.Length)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                output.Write(bytes, 0, size);
            }
        }
        finally { ArrayPool<byte>.Shared.Return(bytes, clearArray: true); }
    }
}
