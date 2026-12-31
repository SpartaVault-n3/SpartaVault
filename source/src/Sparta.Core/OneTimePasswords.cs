using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// 1.1 A2: the TOTP sources an entry holds, in the forms KeePass-compatible clients write, read without changing them:
/// <list type="bullet">
/// <item>an <c>otpauth://totp/</c> URI in the <c>otp</c> field (KeePassXC, Strongbox, Sparta's 1Password import) or in any
/// other field (earlier imports kept additional 1Password TOTP fields as custom fields);</item>
/// <item>KeePass 2.47+ native fields: <c>TimeOtp-Secret-Base32</c>, <c>-Secret-Hex</c>, <c>-Secret-Base64</c> or
/// <c>-Secret</c> (UTF-8), with optional <c>TimeOtp-Length</c>, <c>TimeOtp-Period</c> and <c>TimeOtp-Algorithm</c>;</item>
/// <item>the legacy <c>TOTP Seed</c> field with an optional <c>TOTP Settings</c> field ("period;digits").</item>
/// </list>
/// A source that decodes is listed once, however many forms carry the same secret and parameters. A source that does not
/// decode, or uses an unsupported kind (HOTP, Steam), is listed as unsupported. Listing never returns secrets, and the
/// decoded seed is cleared after use.
/// </summary>
internal static class OneTimePasswords
{
    private static readonly string[] NativeSecrets = ["TimeOtp-Secret-Base32", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base64", "TimeOtp-Secret"];
    private static readonly string[] NativeSettings = ["TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm"];
    private const string LegacySeed = "TOTP Seed", LegacySettings = "TOTP Settings";

    /// <summary>Field names that hold TOTP secrets or their parameters; the entry view lists them only as one-time passwords.</summary>
    internal static bool IsSourceField(XElement entry, string name) =>
        name == "otp" || NativeSecrets.Contains(name) || NativeSettings.Contains(name) || name is LegacySeed or LegacySettings ||
        KdbxDocument.Field(entry, name).TrimStart().StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase);

    /// <summary>Fields whose value contains a TOTP secret (not merely its parameters): never sent to the UI as text.</summary>
    internal static bool IsSecretField(XElement entry, string name) =>
        name == "otp" || NativeSecrets.Contains(name) || name == LegacySeed ||
        KdbxDocument.Field(entry, name).TrimStart().StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase);

    /// <summary>The secret-bearing fields of one TOTP source (an otpauth field, KeePass's native secret, or the legacy seed).</summary>
    internal static IEnumerable<string> SecretFields(XElement entry, string field) =>
        field.StartsWith("TimeOtp-", StringComparison.Ordinal) ? NativeSecrets.Where(name => EntryTemplates.ValueElement(entry, name) is not null) : [field];

    internal static IReadOnlyList<OneTimePasswordField> Find(XElement entry, DateTimeOffset now)
    {
        var result = new List<OneTimePasswordField>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var names = entry.Elements("String").Select(item => item.Element("Key")?.Value ?? "").ToArray();
        // 1.1.2: an otp field is a source whatever it holds (an otpauth URI, KeeOTP's "key=...&step=...&size=..." or a bare
        // Base32 secret, which Strongbox and KeePassXC accept), so it never disappears from the entry view; one Sparta cannot
        // read is listed as unsupported. Standard fields are excluded here and handled below.
        var candidates = names.Where(name => name is not ("Title" or "UserName" or "Password" or "URL" or "Notes") &&
                (name == "otp" && KdbxDocument.Field(entry, name).Trim().Length > 0 ||
                 KdbxDocument.Field(entry, name).TrimStart().StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)))
            .OrderBy(name => name == "otp" ? 0 : 1).ThenBy(name => Array.IndexOf(names, name))
            .Concat(NativeSecrets.Where(names.Contains).Take(1))
            .Concat(names.Contains(LegacySeed) ? [LegacySeed] : [])
            // Strongbox also shows a code for an otpauth URI kept as the password or in the notes.
            .Concat(KdbxDocument.Field(entry, "Password").Trim().StartsWith("otpauth://totp/", StringComparison.OrdinalIgnoreCase) ? ["Password"] : [])
            .Concat(NotesUri(entry) is not null ? ["Notes"] : []);
        foreach (var field in candidates)
        {
            var label = field switch
            {
                "otp" => "One-time password",
                _ when field.StartsWith("TimeOtp-", StringComparison.Ordinal) => "One-time password (KeePass)",
                LegacySeed => "One-time password (TOTP Seed)",
                "Password" => "One-time password (in Password)",
                "Notes" => "One-time password (in Notes)",
                _ => field
            };
            Parameters? parameters = null;
            try { parameters = Read(entry, field); }
            catch (Exception error) when (error is ArgumentException or FormatException or OverflowException) { }
            if (parameters is null)
            {
                result.Add(new(field, label, "", false, Unprotected(entry, field)));
                continue;
            }
            try
            {
                // The same secret and parameters in several forms (an otp URI and KeePass's native fields) is one source.
                if (!seen.Add(parameters.Fingerprint())) continue;
                PasswordTools.Totp(parameters.Seed, now, parameters.Digits, parameters.Period, parameters.Hash);
                result.Add(new(field, label, parameters.Account, true, Unprotected(entry, field)));
            }
            catch (ArgumentException) { result.Add(new(field, label, parameters.Account, false, Unprotected(entry, field))); }
            finally { parameters.Dispose(); }
        }
        return result;
    }

    // The password and notes follow the vault's own protection settings; only TOTP fields offer "Protect secret".
    private static bool Unprotected(XElement entry, string field) => field is not ("Password" or "Notes") &&
        SecretFields(entry, field).Any(name => EntryTemplates.ValueElement(entry, name) is { } value && !KdbxDocument.IsProtected(value));

    internal static TotpCode Code(XElement entry, string field, DateTimeOffset time)
    {
        if (!Find(entry, time).Any(source => source.Field == field && source.Supported))
            throw new ArgumentException("This entry has no supported TOTP token in that field.");
        using var parameters = Read(entry, field) ?? throw new ArgumentException("This entry has no supported TOTP token.");
        var code = PasswordTools.Totp(parameters.Seed, time, parameters.Digits, parameters.Period, parameters.Hash);
        return new(code, DateTimeOffset.FromUnixTimeSeconds((time.ToUnixTimeSeconds() / parameters.Period + 1) * parameters.Period), parameters.Period);
    }

    /// <summary>A decoded one-time password source. Disposing it clears the secret.</summary>
    private sealed class Parameters(byte[] seed, int digits, int period, HashAlgorithmName hash, string account) : IDisposable
    {
        public byte[] Seed { get; } = seed;
        public int Digits { get; } = digits;
        public int Period { get; } = period;
        public HashAlgorithmName Hash { get; } = hash;
        public string Account { get; } = account;
        // A digest of the secret and parameters, so equal sources are recognised without keeping the secret. The seed is
        // hashed in place (no concatenated copy of it is allocated); the parameters are not secret.
        public string Fingerprint()
        {
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            digest.AppendData(Seed);
            digest.AppendData(Encoding.UTF8.GetBytes($"|{Digits}|{Period}|{Hash.Name}"));
            return Convert.ToHexString(digest.GetHashAndReset());
        }
        public void Dispose() => CryptographicOperations.ZeroMemory(Seed);
    }

    private static Parameters? Read(XElement entry, string field)
    {
        if (field.StartsWith("TimeOtp-", StringComparison.Ordinal))
        {
            var text = KdbxDocument.Field(entry, field).Trim();
            var seed = field switch
            {
                "TimeOtp-Secret-Base32" => PasswordTools.DecodeBase32(Compact(text)),
                "TimeOtp-Secret-Hex" => Convert.FromHexString(Compact(text)),
                "TimeOtp-Secret-Base64" => Convert.FromBase64String(text),
                _ => Encoding.UTF8.GetBytes(text)
            };
            // Every failure after decoding (a malformed length, period or algorithm) clears the seed before it propagates.
            try
            {
                var length = Number(KdbxDocument.Field(entry, "TimeOtp-Length"), 6);
                var period = Number(KdbxDocument.Field(entry, "TimeOtp-Period"), 30);
                var hash = KdbxDocument.Field(entry, "TimeOtp-Algorithm").Trim().ToUpperInvariant() switch
                {
                    "" or "HMAC-SHA-1" => HashAlgorithmName.SHA1,
                    "HMAC-SHA-256" => HashAlgorithmName.SHA256,
                    "HMAC-SHA-512" => HashAlgorithmName.SHA512,
                    _ => throw new ArgumentException("Unsupported TOTP algorithm.")
                };
                return Valid(new(seed, length, period, hash, ""));
            }
            catch { CryptographicOperations.ZeroMemory(seed); throw; }
        }
        if (field == LegacySeed)
        {
            var seed = PasswordTools.DecodeBase32(Compact(KdbxDocument.Field(entry, LegacySeed)));
            try
            {
                var settings = KdbxDocument.Field(entry, LegacySettings).Split(';', StringSplitOptions.TrimEntries);
                if (settings.Length > 1 && settings[1] == "S") throw new ArgumentException("Steam codes are not supported.");
                var period = settings.Length > 0 && settings[0].Length > 0 ? Number(settings[0], 30) : 30;
                var digits = settings.Length > 1 && settings[1].Length > 0 ? Number(settings[1], 6) : 6;
                return Valid(new(seed, digits, period, HashAlgorithmName.SHA1, ""));
            }
            catch { CryptographicOperations.ZeroMemory(seed); throw; }
        }
        var value = field == "Notes" ? NotesUri(entry) ?? "" : KdbxDocument.Field(entry, field).Trim();
        if (field == "otp" && !value.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
            return Valid(ReadOtpField(value));
        var uri = PasswordTools.ParseOtpUri(value);
        return Valid(new(uri.Seed, uri.Digits, uri.Period, uri.Hash, uri.Account));
    }

    /// <summary>
    /// 1.1.8 (CSV export, OTPAuth column): the entry's first supported TOTP source as an otpauth URI. A URI stored in the
    /// entry is returned exactly as written; another form (a bare or KeeOTP otp value, KeePass native fields, the legacy
    /// seed) is written as a standard URI with its secret, algorithm, digits and period. Null when the entry has no
    /// supported source. The decoded seed is cleared; the returned string necessarily holds the secret.
    /// </summary>
    internal static string? ExportUri(XElement entry, string title, string userName)
    {
        var source = Find(entry, DateTimeOffset.UtcNow).FirstOrDefault(item => item.Supported);
        if (source is null) return null;
        var stored = source.Field == "Notes" ? NotesUri(entry) ?? "" : KdbxDocument.Field(entry, source.Field).Trim();
        if (stored.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) return stored;
        using var parameters = Read(entry, source.Field);
        if (parameters is null) return null;
        var label = Uri.EscapeDataString(title.Length > 0 && userName.Length > 0 ? $"{title}:{userName}" : title.Length > 0 ? title : userName);
        var algorithm = parameters.Hash == HashAlgorithmName.SHA256 ? "SHA256" : parameters.Hash == HashAlgorithmName.SHA512 ? "SHA512" : "SHA1";
        var secret = PasswordTools.EncodeBase32(parameters.Seed);
        var issuer = title.Length > 0 ? "&issuer=" + Uri.EscapeDataString(title) : "";
        return $"otpauth://totp/{label}?secret={secret}{issuer}&algorithm={algorithm}&digits={parameters.Digits}&period={parameters.Period}";
    }

    // The first otpauth TOTP URI in the notes (Strongbox reads one there); the notes themselves are shown as notes.
    private static string? NotesUri(XElement entry)
    {
        var notes = KdbxDocument.Field(entry, "Notes");
        var start = notes.IndexOf("otpauth://totp/", StringComparison.OrdinalIgnoreCase);
        if (start < 0) return null;
        var end = start;
        while (end < notes.Length && !char.IsWhiteSpace(notes[end])) end++;
        return notes[start..end];
    }

    /// <summary>1.1.2: an otp field without a URI: KeeOTP's query form (key, step, size, otpHashMode; KeeOtp2 adds type and
    /// encoding) or a bare Base32 secret with the default parameters (6 digits, 30 seconds, SHA-1).</summary>
    private static Parameters ReadOtpField(string value)
    {
        if (!value.Contains("key=", StringComparison.OrdinalIgnoreCase))
            return new(PasswordTools.DecodeBase32(Compact(value)), 6, 30, HashAlgorithmName.SHA1, "");
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in value.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            if (parts.Length != 2 || !values.TryAdd(parts[0].Trim(), Uri.UnescapeDataString(parts[1].Trim())))
                throw new ArgumentException("Invalid TOTP token parameters.");
        }
        if (!values.TryGetValue("key", out var key) ||
            values.TryGetValue("type", out var kind) && !kind.Equals("totp", StringComparison.OrdinalIgnoreCase) ||
            values.TryGetValue("encoding", out var encoding) && !encoding.Equals("base32", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Unsupported TOTP token.");
        var seed = PasswordTools.DecodeBase32(Compact(key));
        try
        {
            var hash = (values.GetValueOrDefault("otpHashMode") ?? "Sha1").ToUpperInvariant() switch
            {
                "SHA1" => HashAlgorithmName.SHA1,
                "SHA256" => HashAlgorithmName.SHA256,
                "SHA512" => HashAlgorithmName.SHA512,
                _ => throw new ArgumentException("Unsupported TOTP algorithm.")
            };
            return new(seed, Number(values.GetValueOrDefault("size") ?? "", 6), Number(values.GetValueOrDefault("step") ?? "", 30), hash, "");
        }
        catch { CryptographicOperations.ZeroMemory(seed); throw; }
    }

    /// <summary>1.1.2: whether a value typed as an entry's TOTP (otp field) gives codes, checked before it is saved. The
    /// decoded seed is cleared at once.</summary>
    internal static bool IsSupportedOtpValue(string value)
    {
        try
        {
            var text = value.Trim();
            using var parameters = text.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
                ? FromUri(PasswordTools.ParseOtpUri(text)) : Valid(ReadOtpField(text));
            PasswordTools.Totp(parameters.Seed, DateTimeOffset.UtcNow, parameters.Digits, parameters.Period, parameters.Hash);
            return true;
        }
        catch (Exception error) when (error is ArgumentException or FormatException or OverflowException) { return false; }

        static Parameters FromUri(PasswordTools.OtpUri uri) => Valid(new(uri.Seed, uri.Digits, uri.Period, uri.Hash, uri.Account));
    }

    private static Parameters Valid(Parameters parameters)
    {
        if (parameters.Digits is < 6 or > 8 || parameters.Period is < 5 or > 300 || parameters.Seed.Length is < 1 or > 128)
        {
            parameters.Dispose();
            throw new ArgumentException("Unsupported TOTP parameters.");
        }
        return parameters;
    }

    private static string Compact(string value) => new(value.Where(character => !char.IsWhiteSpace(character) && character != '-').ToArray());

    private static int Number(string value, int fallback) =>
        value.Trim().Length == 0 ? fallback : int.Parse(value.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture);
}
