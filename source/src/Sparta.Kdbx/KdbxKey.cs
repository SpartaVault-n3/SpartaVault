using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Sparta.Kdbx;

/// <summary>A disposable 256-bit composite key. Treat it as a vault credential.</summary>
public sealed class KdbxKey : IDisposable
{
    private byte[]? material;
    private readonly object derivationGate = new();
    // Session-only transformed keys, keyed by KDF parameters and salt. Each value is derivable from this composite
    // key alone, so the cache grants no capability the key does not already hold. Zeroed on Dispose; never persisted.
    private readonly List<(KdbxSettings Parameters, byte[] Salt, byte[] Derived)> derivations = [];
    private const int DerivationCacheLimit = 8;
    private static long derivationCount;
    private static long derivationTicks;

    private KdbxKey(byte[] material) => this.material = material;

    internal ReadOnlySpan<byte> Material => material ?? throw new ObjectDisposedException(nameof(KdbxKey));

    /// <summary>Test switch: when false every open and save derives its key afresh (the pre-0.95-sync behaviour).</summary>
    internal static bool CacheDerivations { get; set; } = true;

    /// <summary>Process-wide count and total duration of key derivations actually computed (cache misses).</summary>
    public static (long Count, TimeSpan Elapsed) DerivationStatistics =>
        (Interlocked.Read(ref derivationCount), TimeSpan.FromTicks(Interlocked.Read(ref derivationTicks)));

    /// <summary>Tests only: whether the composite key and every derived key are gone.</summary>
    internal bool Wiped { get { lock (derivationGate) return material is null && derivations.Count == 0; } }

    internal int CachedDerivationCount { get { lock (derivationGate) return derivations.Count; } }

    /// <summary>Returns a caller-owned copy of the transformed key for these KDF parameters and salt.</summary>
    internal byte[] Derive(KdbxSettings settings, byte[] salt, CancellationToken cancellationToken)
    {
        var parameters = settings with { Cipher = KdbxCipher.Aes256, Compressed = false };
        lock (derivationGate)
        {
            ObjectDisposedException.ThrowIf(material is null, this);
            foreach (var cached in derivations)
                if (cached.Parameters == parameters && cached.Salt.AsSpan().SequenceEqual(salt))
                    return cached.Derived.ToArray();
        }
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var derived = KdbxCryptography.Transform(settings, Material, salt, cancellationToken);
        Interlocked.Increment(ref derivationCount);
        Interlocked.Add(ref derivationTicks, System.Diagnostics.Stopwatch.GetElapsedTime(started).Ticks);
        if (!CacheDerivations) return derived;
        lock (derivationGate)
        {
            if (material is null)
            {
                Clear(derived);
                throw new ObjectDisposedException(nameof(KdbxKey));
            }
            if (derivations.Count >= DerivationCacheLimit)
            {
                Clear(derivations[0].Derived);
                derivations.RemoveAt(0);
            }
            derivations.Add((parameters, salt.ToArray(), derived.ToArray()));
        }
        return derived;
    }

    public static KdbxKey Create(ReadOnlySpan<char> password, bool usePassword = true, ReadOnlySpan<byte> keyFile = default)
    {
        if (!usePassword && keyFile.IsEmpty)
            throw new ArgumentException("A password or key file is required.");
        if (password.Length > 16_384 || keyFile.Length > KdbxLimits.KeyFileBytes)
            throw new InvalidDataException("Credentials exceed the supported size.");

        Span<byte> components = stackalloc byte[64];
        byte[]? passwordBytes = null;
        byte[]? keyBytes = null;
        try
        {
            var count = 0;
            if (usePassword)
            {
                passwordBytes = new byte[Encoding.UTF8.GetByteCount(password)];
                Encoding.UTF8.GetBytes(password, passwordBytes);
                SHA256.HashData(passwordBytes, components);
                count = 32;
            }
            if (!keyFile.IsEmpty)
            {
                keyBytes = ReadKeyFile(keyFile);
                keyBytes.CopyTo(components[count..]);
                count += 32;
            }
            return new KdbxKey(SHA256.HashData(components[..count]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(components);
            Clear(passwordBytes);
            Clear(keyBytes);
        }
    }

    /// <summary>1.1 D1: rebuilds a key from a 32-byte composite released by Windows Hello. The caller clears its copy.</summary>
    internal static KdbxKey FromComposite(ReadOnlySpan<byte> composite) =>
        composite.Length == 32 ? new KdbxKey(composite.ToArray()) : throw new InvalidDataException("Invalid composite key.");

    /// <summary>1.1 D1: a caller-owned copy of the composite key, to be wrapped for Windows Hello and then cleared.</summary>
    internal byte[] CopyComposite() => Material.ToArray();

    /// <summary>
    /// The 32 bytes a key file stands for, tried in KeePass's order: 32 raw bytes, 64 hexadecimal digits, a KeePass XML
    /// key file, or the hash of any other file. A damaged XML key file is an error, because hashing it instead would
    /// look like a wrong password.
    /// </summary>
    private static byte[] ReadKeyFile(ReadOnlySpan<byte> file)
    {
        if (file.Length == 32)
            return file.ToArray();
        if (file.Length == 64 && file.IndexOfAnyExcept("0123456789abcdefABCDEF"u8) < 0)
            return Convert.FromHexString(Encoding.ASCII.GetString(file));

        var copy = file.ToArray();
        try
        {
            using var stream = new MemoryStream(copy, writable: false);
            var settings = KdbxXml.ReaderSettings(KdbxLimits.KeyFileBytes);
            XDocument? xml = null;
            var recognizedKey = false;
            try
            {
                using (var bounded = XmlReader.Create(stream, settings))
                {
                    if (bounded.MoveToContent() == XmlNodeType.Element && bounded.LocalName == "KeyFile")
                    {
                        recognizedKey = true;
                        do
                        {
                            if (bounded.Depth > 8)
                                throw new InvalidDataException("The XML key file is nested too deeply.");
                        } while (bounded.Read());
                        stream.Position = 0;
                        using var reader = XmlReader.Create(stream, settings);
                        xml = XDocument.Load(reader);
                    }
                }
            }
            catch (XmlException) when (!recognizedKey && !LooksLikeKeyXml(file)) { }
            if (xml?.Root?.Name == "KeyFile")
            {
                var metadata = SingleChild(xml.Root, "Meta");
                var section = SingleChild(xml.Root, "Key");
                var version = SingleChild(metadata, "Version")?.Value;
                var data = SingleChild(section, "Data");
                if (data is null || data.HasElements)
                    throw new InvalidDataException("Invalid XML key file.");
                var key = version switch
                {
                    "1.00" or "1.0" => Convert.FromBase64String(data.Value),
                    "2.0" or "2.00" => Convert.FromHexString(string.Concat(data.Value.Where(c => !char.IsWhiteSpace(c)))),
                    _ => throw new InvalidDataException("Unsupported XML key-file version.")
                };
                if (key.Length == 32)
                {
                    if (version is "1.0" or "1.00")
                        return key;
                    var hash = (string?)data.Attribute("Hash");
                    if (hash is { Length: 8 } && Convert.ToHexString(SHA256.HashData(key).AsSpan(0, 4))
                        .Equals(hash, StringComparison.OrdinalIgnoreCase))
                        return key;
                }
                Clear(key);
                throw new InvalidDataException("Invalid XML key file or checksum.");
            }
            if (recognizedKey || LooksLikeKeyXml(file))
                throw new InvalidDataException("Invalid XML key file.");
            return SHA256.HashData(file);
        }
        catch (FormatException) { throw new InvalidDataException("Invalid key-file encoding."); }
        catch (XmlException) { throw new InvalidDataException("Malformed XML key file."); }
        finally { Clear(copy); }
    }

    private static XElement? SingleChild(XElement? parent, string name)
    {
        var items = parent?.Elements(name).Take(2).ToArray();
        if (items is { Length: > 1 })
            throw new InvalidDataException("The XML key file contains a duplicate field.");
        return items?.FirstOrDefault();
    }

    private static bool LooksLikeKeyXml(ReadOnlySpan<byte> source) =>
        source[..Math.Min(source.Length, 512)].IndexOf("<KeyFile"u8) >= 0;

    internal static void Clear(byte[]? data)
    {
        if (data is not null)
            CryptographicOperations.ZeroMemory(data);
    }

    public void Dispose()
    {
        lock (derivationGate)
        {
            foreach (var cached in derivations)
                Clear(cached.Derived);
            derivations.Clear();
            Clear(Interlocked.Exchange(ref material, null));
        }
    }
}
