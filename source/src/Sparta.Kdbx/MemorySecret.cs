using System.Security.Cryptography;

namespace Sparta.Kdbx;

// Process-scoped keys keep protected fields out of the ordinary XML tree as plaintext.
// The separate equality token is keyed and remains in process memory.
internal static class MemorySecret
{
    private static readonly byte[] EncryptionKey = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] EqualityKey = RandomNumberGenerator.GetBytes(32);

    internal static string Seal(ReadOnlySpan<byte> plaintext)
    {
        var envelope = new byte[60 + plaintext.Length];
        var nonce = envelope.AsSpan(0, 12);
        RandomNumberGenerator.Fill(nonce);
        var equality = envelope.AsSpan(28, 32);
        HMACSHA256.HashData(EqualityKey, plaintext, equality);
        using var aes = new AesGcm(EncryptionKey, 16);
        aes.Encrypt(nonce, plaintext, envelope.AsSpan(60), envelope.AsSpan(12, 16), equality);
        return Convert.ToBase64String(envelope);
    }

    internal static byte[] Open(string text)
    {
        var envelope = Convert.FromBase64String(text);
        if (envelope.Length < 60)
            throw new InvalidDataException("Invalid protected memory value.");
        var plaintext = new byte[envelope.Length - 60];
        try
        {
            using var aes = new AesGcm(EncryptionKey, 16);
            aes.Decrypt(envelope.AsSpan(0, 12), envelope.AsSpan(60), envelope.AsSpan(12, 16), plaintext, envelope.AsSpan(28, 32));
            return plaintext;
        }
        catch { KdbxKey.Clear(plaintext); throw; }
    }

    /// <summary>The equality token of a plaintext value, matching <see cref="EqualityToken"/> of the same value once sealed.</summary>
    internal static string PlainEqualityToken(string plaintext)
    {
        var bytes = KdbxParameters.Utf8.GetBytes(plaintext);
        try { return Convert.ToHexString(HMACSHA256.HashData(EqualityKey, bytes)); }
        finally { KdbxKey.Clear(bytes); }
    }

    /// <summary>Whether a sealed value holds no characters, read from the envelope length without decrypting it.</summary>
    internal static bool IsEmpty(string text) => Convert.FromBase64String(text).Length == 60;

    /// <summary>
    /// For comparison only: a fresh sealed value holding the same text with CRLF and lone CR read as LF, or null when the
    /// value holds no CR. The plaintext exists only in two owned buffers that are cleared before returning. UTF-8 never
    /// uses 0x0D or 0x0A inside a multi-byte sequence, so the bytes are rewritten without decoding them into a string.
    /// </summary>
    internal static string? SealWithUnifiedLineBreaks(string text)
    {
        var plaintext = Open(text);
        byte[]? unified = null;
        try
        {
            if (plaintext.AsSpan().IndexOf((byte)'\r') < 0) return null;
            unified = new byte[plaintext.Length];
            var length = 0;
            for (var index = 0; index < plaintext.Length; index++)
            {
                if (plaintext[index] != '\r') { unified[length++] = plaintext[index]; continue; }
                unified[length++] = (byte)'\n';
                if (index + 1 < plaintext.Length && plaintext[index + 1] == '\n') index++;
            }
            return Seal(unified.AsSpan(0, length));
        }
        finally
        {
            KdbxKey.Clear(plaintext);
            if (unified is not null) KdbxKey.Clear(unified);
        }
    }

    internal static string EqualityToken(string text)
    {
        var envelope = Convert.FromBase64String(text);
        return Convert.ToHexString(envelope.AsSpan(28, 32));
    }
}
