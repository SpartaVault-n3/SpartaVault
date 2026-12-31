using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Sparta.Core;

/// <summary>Generator settings: style, length, character classes, word count and separators.</summary>
public sealed record PasswordOptions(int Length = 24, bool Upper = true, bool Lower = true,
    bool Digits = true, bool Symbols = true, bool ExcludeAmbiguous = false, string? ApprovedSymbols = null, string Excluded = "",
    PasswordStyle Style = PasswordStyle.Characters, int WordCount = 6, bool CapitalizeWords = false, bool AddNumber = false,
    string WordList = PasswordTools.EnglishWords, bool MixSeparators = true);

/// <summary>D-095-13: random characters, or a passphrase of random words joined by hyphens.</summary>
public enum PasswordStyle { Characters, Words }

/// <summary>
/// Password and passphrase generation (random characters or EFF words), entropy figures for the generator meter, and
/// TOTP code calculation. Used by Quick Generator, the entry editor and one-time codes.
/// </summary>
public static class PasswordTools
{
    private const string Ambiguous = "0Oo1lI|";
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public const string StandardSymbols = "!#$%&()*+,-.:;<=>?@[]^_{|}~";
    public const string EnglishWords = "en";
    public const int MinimumWords = 4, MaximumWords = 12;
    /// <summary>Passphrase separators: hyphen alone, or each separator drawn from these three.</summary>
    public const string Separators = ".-_";

    public static void Validate(PasswordOptions options)
    {
        if (options.Style == PasswordStyle.Words) WordsFor(options);
        else Classes(options);
    }

    /// <summary>Word lists bundled with Sparta, by code: plain lowercase ASCII words without hyphens.</summary>
    public static IReadOnlyList<(string Code, string Name)> WordLists { get; } = [(EnglishWords, "English (EFF large list)")];

    private static readonly Lazy<string[]> English = new(() => LoadWords("eff_large_wordlist.txt"));
    internal static string[] EnglishList => English.Value;

    internal static string[] LoadWords(string resource)
    {
        using var stream = typeof(PasswordTools).Assembly.GetManifestResourceStream("Sparta.Core.Resources." + resource)
            ?? throw new InvalidOperationException("The word list is missing from this build.");
        using var reader = new StreamReader(stream, System.Text.Encoding.ASCII);
        var words = new List<string>(7776);
        while (reader.ReadLine() is { } line)
            if (line.Trim() is { Length: > 0 } word)
                words.Add(word.All(char.IsAsciiLetterLower) ? word : throw new InvalidDataException("The word list contains an invalid word."));
        if (words.Count < 4096 || words.Distinct(StringComparer.Ordinal).Count() != words.Count)
            throw new InvalidDataException("The word list is too short or contains duplicates.");
        return [.. words];
    }

    private static string[] WordsFor(PasswordOptions options)
    {
        if (options.WordCount is < MinimumWords or > MaximumWords)
            throw new ArgumentOutOfRangeException(nameof(options), $"Choose from {MinimumWords} to {MaximumWords} words.");
        return options.WordList switch
        {
            EnglishWords => English.Value,
            _ => throw new ArgumentException("Choose a word list.")
        };
    }

    /// <summary>Entropy of one generated value, in bits, for the strength hint.</summary>
    public static double EntropyBits(PasswordOptions options)
    {
        if (options.Style == PasswordStyle.Words)
        {
            var words = WordsFor(options);
            var bits = options.WordCount * Math.Log2(words.Length);
            if (options.MixSeparators) bits += (options.WordCount - 1) * Math.Log2(Separators.Length);
            return options.AddNumber ? bits + Math.Log2(10 * options.WordCount) : bits;
        }
        return options.Length * Math.Log2(string.Concat(Classes(options)).Length);
    }

    private static List<string> Classes(PasswordOptions options)
    {
        if (options.Length is < 12 or > 128)
            throw new ArgumentOutOfRangeException(nameof(options), "Choose a length between 12 and 128.");
        List<string> classes = [];
        if (options.Upper) classes.Add(Trim("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        if (options.Lower) classes.Add(Trim("abcdefghijklmnopqrstuvwxyz"));
        if (options.Digits) classes.Add(Trim("0123456789"));
        var symbols = options.ApprovedSymbols ?? StandardSymbols;
        if (symbols.Any(c => c < '!' || c > '~' || char.IsAsciiLetterOrDigit(c)))
            throw new ArgumentException("Use printable punctuation for approved special characters.");
        if (options.Symbols) classes.Add(Trim(symbols));
        if (classes.Any(group => group.Length == 0))
            throw new ArgumentException("Exclusions leave an enabled class empty. Adjust the exclusions or disable that class.");
        if (classes.Count == 0)
            throw new ArgumentException("Select at least one character class.");
        return classes;

        string Trim(string alphabet) => new string(alphabet.Distinct().Where(c => !options.Excluded.Contains(c) &&
            (!options.ExcludeAmbiguous || !Ambiguous.Contains(c))).ToArray());
    }

    /// <summary>The only index source of generated values: the operating system's cryptographic random generator.</summary>
    internal static readonly Func<int, int> CryptographicIndex = RandomNumberGenerator.GetInt32;

    public static string Generate(PasswordOptions options) => Generate(options, CryptographicIndex);

    /// <summary>
    /// Generation with an explicit uniform index source (0 to n - 1). Production always passes
    /// <see cref="CryptographicIndex"/>; the regression suite passes scripted or seeded sources to test the algorithm
    /// deterministically.
    /// </summary>
    internal static string Generate(PasswordOptions options, Func<int, int> index)
    {
        if (options.Style == PasswordStyle.Words) return Passphrase(options, index);
        var classes = Classes(options);
        var alphabet = string.Concat(classes);
        Span<char> output = stackalloc char[options.Length];
        try
        {
            // Uniformly sample from all strings meeting the requested classes.
            do
            {
                for (var i = 0; i < output.Length; i++)
                    output[i] = alphabet[index(alphabet.Length)];
            }
            while (!HasAll(output, classes));
            return new string(output);
        }
        finally { output.Clear(); }


    }

    // Each word is drawn uniformly and independently; the number, when requested, is one digit appended to one word.
    // With mixed separators each separator is drawn independently from ". - _" (about 1.6 bits each); list words are
    // letters only, so separators never appear inside a word.
    private static string Passphrase(PasswordOptions options, Func<int, int> index)
    {
        var list = WordsFor(options);
        var words = new string[options.WordCount];
        for (var i = 0; i < words.Length; i++)
        {
            var word = list[index(list.Length)];
            words[i] = options.CapitalizeWords ? char.ToUpperInvariant(word[0]) + word[1..] : word;
        }
        if (options.AddNumber)
        {
            var target = index(words.Length);
            words[target] += (char)('0' + index(10));
        }
        if (!options.MixSeparators) return string.Join('-', words);
        var phrase = new System.Text.StringBuilder(words[0]);
        for (var i = 1; i < words.Length; i++)
            phrase.Append(Separators[index(Separators.Length)]).Append(words[i]);
        return phrase.ToString();
    }

    private static bool HasAll(ReadOnlySpan<char> output, List<string> classes)
    {
        foreach (var alphabet in classes)
            if (output.IndexOfAny(alphabet) < 0)
                return false;
        return true;
    }

    /// <summary>
    /// The RFC 6238 code for <paramref name="time"/>: an HMAC of the period number, from which four bytes chosen by the last
    /// digit of the digest are read and reduced to the requested number of digits.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5350",
        Justification = "RFC 6238 uses HMAC-SHA-1 by default and most websites require it. HMAC does not depend on collision resistance.")]
    public static string Totp(ReadOnlySpan<byte> secret, DateTimeOffset time, int digits = 6,
        int period = 30, HashAlgorithmName? hash = null)
    {
        if (digits is < 6 or > 8 || period is < 5 or > 300 || time.ToUnixTimeSeconds() < 0 ||
            secret.Length is < 1 or > 128)
            throw new ArgumentException("Unsupported TOTP parameters.");
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(counter, (ulong)(time.ToUnixTimeSeconds() / period));
        var algorithm = hash ?? HashAlgorithmName.SHA1;
        var digest = algorithm == HashAlgorithmName.SHA1 ? HMACSHA1.HashData(secret, counter) :
            algorithm == HashAlgorithmName.SHA256 ? HMACSHA256.HashData(secret, counter) :
            algorithm == HashAlgorithmName.SHA512 ? HMACSHA512.HashData(secret, counter) :
            throw new ArgumentException("Unsupported TOTP hash.");
        try
        {
            var offset = digest[^1] & 0xF;
            var number = BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(offset, 4)) & 0x7FFFFFFF;
            return (number % (digits == 6 ? 1_000_000 : digits == 7 ? 10_000_000 : 100_000_000))
                .ToString(new string('0', digits), System.Globalization.CultureInfo.InvariantCulture);
        }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    internal static string FromOtpUri(string value, DateTimeOffset time) => ReadOtpUri(value, time).Code;

    internal static TotpCode ReadOtpUri(string value, DateTimeOffset time)
    {
        var uri = ParseOtpUri(value);
        try
        {
            var code = Totp(uri.Seed, time, uri.Digits, uri.Period, uri.Hash);
            return new(code, DateTimeOffset.FromUnixTimeSeconds((time.ToUnixTimeSeconds() / uri.Period + 1) * uri.Period), uri.Period);
        }
        finally { CryptographicOperations.ZeroMemory(uri.Seed); }
    }

    /// <summary>An otpauth TOTP URI's decoded seed (the caller clears it), parameters and the issuer and account it names.</summary>
    internal readonly record struct OtpUri(byte[] Seed, int Digits, int Period, HashAlgorithmName Hash, string Account);

    internal static OtpUri ParseOtpUri(string value)
    {
        if (value.Length > 2048 || !Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            uri.Scheme != "otpauth" || uri.Host != "totp" || uri.Fragment.Length != 0)
            throw new ArgumentException("This entry has no supported TOTP token.");
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            if (parts.Length != 2 || !values.TryAdd(parts[0], Uri.UnescapeDataString(parts[1])))
                throw new ArgumentException("Invalid TOTP token parameters.");
        }
        var secret = values.GetValueOrDefault("secret") ?? throw new ArgumentException("TOTP token is missing a secret.");
        // Secrets are often shown in groups ("ABCD EFGH"); spaces and hyphens are not Base32 characters.
        var seed = DecodeBase32(new string(secret.Where(character => !char.IsWhiteSpace(character) && character != '-').ToArray()));
        try
        {
            var digits = values.TryGetValue("digits", out var digitsString) ? int.Parse(digitsString, System.Globalization.CultureInfo.InvariantCulture) : 6;
            var period = values.TryGetValue("period", out var periodString) ? int.Parse(periodString, System.Globalization.CultureInfo.InvariantCulture) : 30;
            var hash = new HashAlgorithmName(values.GetValueOrDefault("algorithm", "SHA1").ToUpperInvariant());
            var label = Uri.UnescapeDataString(uri.AbsolutePath.Trim('/')).Trim();
            var issuer = values.GetValueOrDefault("issuer", "").Trim();
            var account = issuer.Length > 0 && !label.StartsWith(issuer, StringComparison.OrdinalIgnoreCase)
                ? label.Length > 0 ? $"{issuer}: {label}" : issuer : label;
            return new(seed, digits, period, hash, account.Length > 200 ? account[..200] : account);
        }
        catch { CryptographicOperations.ZeroMemory(seed); throw; }
    }

    /// <summary>1.1.8: RFC 4648 Base32 without padding (the form otpauth URIs use).</summary>
    internal static string EncodeBase32(ReadOnlySpan<byte> data)
    {
        var output = new char[(data.Length * 8 + 4) / 5];
        int buffer = 0, bits = 0, count = 0;
        foreach (var value in data)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                output[count++] = Base32Alphabet[(buffer >> bits) & 31];
            }
            buffer &= (1 << bits) - 1;
        }
        if (bits > 0) output[count++] = Base32Alphabet[(buffer << (5 - bits)) & 31];
        return new string(output, 0, count);
    }

    internal static byte[] DecodeBase32(string input)
    {
        var encoded = input.TrimEnd('=');
        if (encoded.Length is < 2 or > 205)
            throw new ArgumentException("Invalid TOTP secret size.");
        var output = new byte[encoded.Length * 5 / 8];
        var buffer = 0;
        var bits = 0;
        var count = 0;
        try
        {
            foreach (var character in encoded)
            {
                var value = Base32Alphabet.IndexOf(char.ToUpperInvariant(character));
                if (value < 0) throw new ArgumentException("Invalid TOTP secret encoding.");
                buffer = (buffer << 5) | value;
                bits += 5;
                if (bits < 8) continue;
                bits -= 8;
                output[count++] = (byte)(buffer >> bits);
                buffer &= (1 << bits) - 1;
            }
            // 1.1.2: leftover bits after the last whole byte are ignored, as other authenticators (and Strongbox, KeePassXC)
            // do; a length no Base32 encoding produces (5 to 7 leftover bits) is still rejected.
            if (bits is 5 or 6 or 7)
                throw new ArgumentException("Invalid TOTP secret padding.");
            return output;
        }
        catch { CryptographicOperations.ZeroMemory(output); throw; }
    }
}
