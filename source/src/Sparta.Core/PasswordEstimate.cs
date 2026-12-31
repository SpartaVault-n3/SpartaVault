namespace Sparta.Core;

/// <summary>
/// Estimates how many guesses a typed password would take, in bits, for the master password meter. Unlike
/// <see cref="PasswordTools.EntropyBits"/>, which knows how a generated value was made, this looks for what attackers try
/// first: dictionary words (the bundled EFF list and very common passwords, also with capitals and look-alike digits),
/// keyboard runs, repeats, sequences and years. The password is split into the cheapest such pieces; anything else costs
/// the full character pool. Conservative by design: it may underrate an unusual password, never knowingly overrate one.
/// Runs locally on the string only; nothing is stored or logged.
/// </summary>
public static class PasswordEstimate
{
    private const int AnalyzedLength = 256;
    private static readonly double WordBits = Math.Log2(7776);
    private static readonly string[] Common =
    [
        "password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "administrator", "iloveyou", "monkey", "dragon",
        "master", "sunshine", "princess", "football", "baseball", "soccer", "shadow", "superman", "batman", "trustno",
        "sparta", "spartan", "vault", "secret", "login", "changeme", "starwars", "whatever", "hello", "freedom", "default",
        "keepass", "summer", "winter", "spring", "autumn", "love", "god", "jesus", "michael", "jordan", "access", "master"
    ];
    private static readonly string[] Rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qwertzuiop", "azertyuiop"];
    private static readonly Lazy<HashSet<string>> Words = new(() =>
        new HashSet<string>(PasswordTools.EnglishList.Concat(Common), StringComparer.Ordinal));

    /// <summary>
    /// Estimates in bits how hard a password is to guess: the cheapest way to build it from left to right out of words,
    /// repeats, sequences, keyboard rows, years and single characters. cost[i] is the cheapest cost of the first i
    /// characters. Only a prefix is analyzed, so a very long password cannot make this slow.
    /// </summary>
    public static double Bits(string password)
    {
        if (string.IsNullOrEmpty(password)) return 0;
        var text = password.Length > AnalyzedLength ? password[..AnalyzedLength] : password;
        var pool = (text.Any(char.IsAsciiLetterLower) ? 26 : 0) + (text.Any(char.IsAsciiLetterUpper) ? 26 : 0) +
            (text.Any(char.IsAsciiDigit) ? 10 : 0) + (text.Any(c => c is >= '!' and <= '~' && !char.IsAsciiLetterOrDigit(c)) ? 33 : 0) +
            (text.Any(c => c > '~' || c == ' ') ? 100 : 0);
        var charBits = Math.Log2(Math.Max(pool, 10));
        var lower = text.ToLowerInvariant();
        var plain = new string(lower.Select(Unleet).ToArray());
        var n = text.Length;
        var cost = new double[n + 1];
        Array.Fill(cost, double.PositiveInfinity);
        cost[0] = 0;
        for (var start = 0; start < n; start++)
        {
            if (double.IsPositiveInfinity(cost[start])) continue;
            // A separator between two words (a passphrase) is cheap; elsewhere it is an ordinary symbol.
            Offer(start + 1, IsSeparator(text[start]) && start > 0 && start + 1 < n && char.IsLetter(text[start - 1]) &&
                char.IsLetter(text[start + 1]) ? 2 : charBits);
            for (var end = start + 3; end <= Math.Min(n, start + 24); end++)
            {
                var piece = plain[start..end];
                var substituted = piece != lower[start..end];
                if ((!substituted || piece.Length >= 4) && Words.Value.Contains(piece))
                    Offer(end, (Common.Contains(piece) ? 4 : WordBits) + Capitals(text[start..end]) +
                        (substituted ? 1 : 0));
            }
            var run = 1;
            while (start + run < n && text[start + run] == text[start]) run++;
            for (var length = 3; length <= run; length++) Offer(start + length, charBits + Math.Log2(length));
            var step = start + 1 < n ? text[start + 1] - text[start] : 0;
            if (step is 1 or -1)
            {
                var sequence = 2;
                while (start + sequence < n && text[start + sequence] - text[start + sequence - 1] == step) sequence++;
                for (var length = 3; length <= sequence; length++) Offer(start + length, charBits + Math.Log2(length) + 1);
            }
            foreach (var row in Rows)
                for (var length = 4; length <= Math.Min(row.Length, n - start); length++)
                    if (row.Contains(lower.Substring(start, length), StringComparison.Ordinal))
                        Offer(start + length, 6 + Math.Log2(length));
            if (start + 4 <= n && (lower[start..(start + 2)] is "19" or "20") && lower.Substring(start + 2, 2).All(char.IsAsciiDigit))
                Offer(start + 4, 7);

            void Offer(int end, double bits) => cost[end] = Math.Min(cost[end], cost[start] + bits);
        }
        // A whole password repeated (abcabc) adds about one bit, not its full length again.
        var total = cost[n];
        for (var unit = 1; unit <= n / 2; unit++)
            if (n % unit == 0 && string.Concat(Enumerable.Repeat(text[..unit], n / unit)) == text)
            {
                total = Math.Min(total, cost[unit] + Math.Log2(n / unit) + 1);
                break;
            }
        return total + (password.Length - text.Length) * charBits;

        static char Unleet(char c) => c switch
        {
            '@' or '4' => 'a', '3' => 'e', '1' or '!' => 'i', '0' => 'o', '$' or '5' => 's', '7' => 't', '8' => 'b', '9' => 'g', _ => c
        };
        static bool IsSeparator(char c) => c is ' ' or '.' or '-' or '_' or ',' or ';' or ':' or '/' or '+';
        static double Capitals(string piece) =>
            piece.Any(char.IsUpper) ? piece.All(c => !char.IsLetter(c) || char.IsUpper(c)) || char.IsUpper(piece[0]) &&
                piece.Skip(1).All(c => !char.IsUpper(c)) ? 1 : 3 : 0;
    }
}
