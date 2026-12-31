using System.Security.Cryptography;
using Sparta.Core;

internal static partial class CoreChecks
{
    // UX-095-15: the master password estimate rates what attackers try first low (common passwords, look-alike digits,
    // keyboard runs, repeats, sequences, years) and random generated values by their real strength. Bands (app): Weak < 45,
    // Fair < 60, Good < 72, Strong < 85, Very strong < 100, Excellent.
    //
    // 1.0 stabilization (Lead-Eng task 4): until 1.0.0-rc.1 this check asserted that each of 200 freshly generated values
    // per kind reached a band. The estimator is conservative by design and rates a random value that happens to contain a
    // dictionary word, a common password or a keyboard run lower, so those assertions failed in about 6% of suite runs
    // (measured with 200,000 cryptographically generated samples per kind: 16 characters below Strong 0.028-0.034%, six
    // words outside Strong/Very strong 0.003%, four words outside Fair/Good 0.001%). The checks are now deterministic and
    // separate: fixed estimator vectors, the generator algorithm with scripted indices, the cryptographic index source, the
    // character-set constraints, and the score distribution of a seeded index source. Neither the generator nor the
    // estimator changed.
    // The estimator prices a dictionary word at log2(7776), the full EFF list size; the bundled list has 7,772 words (the four
    // hyphenated EFF words are left out), which the generator's own entropy figure uses.
    private static readonly double Eff = Math.Log2(7776);

    internal static void Check095MasterPasswordEstimate()
    {
        // Fixed estimator vectors (exact values pin the documented rules; any change to the estimator fails here).
        Require(PasswordEstimate.Bits("") == 0, "an empty password has no strength");
        foreach (var weak in new[] { "Password123!", "P@ssw0rd2024", "qwertyuiop", "aaaaaaaaaaaaaaaaaaaa", "abcdefghijklmnop",
                     "123456789012", "Sparta2026!", "letmeinletmein" })
            Require(PasswordEstimate.Bits(weak) < 45, "predictable master passwords are Weak");
        foreach (var (text, bits, rule) in new[]
                 {
                     ("dragon", 4.0, "a common password costs 4 bits"),
                     ("Dragon", 5.0, "a leading capital adds 1 bit"),
                     ("dr@gon", 5.0, "a look-alike substitution adds 1 bit"),
                     ("2026", 7.0, "a year costs 7 bits"),
                     ("P@ssw0rd2024", 13.0, "common password with substitutions and a year"),
                     ("letmeinletmein", 6.0, "a repeated common password adds about one bit"),
                     ("qwertyuiop", 6 + Math.Log2(10), "a keyboard run costs 6 + log2(length) bits"),
                     ("abcdefghijklmnop", Math.Log2(26) + Math.Log2(16) + 1, "a sequence costs one symbol + log2(length) + 1"),
                     ("tR7#vQ9!mK2$wP4&", 16 * Math.Log2(95), "a random value without patterns costs its full pool per character"),
                     // Generated 16-character values that contain a keyboard run (hjkl) or dictionary words (tar, tart):
                     // rated below Strong on purpose. These are what the former randomized assertion occasionally drew.
                     ("EO*xW-lhjkLq1RuE", 82.26841169164044, "a keyboard run inside a random value is rated as such"),
                     ("byf5CTARtaRZ*oYO", 81.62336858691528, "words inside a random value are rated as such"),
                 })
            Require(Math.Abs(PasswordEstimate.Bits(text) - bits) < 1e-9, "estimator rule: " + rule);
        Require(PasswordEstimate.Bits("tR7#vQ9!") < PasswordEstimate.Bits("tR7#vQ9!mK2$") &&
            PasswordEstimate.Bits("abcabcabcabc") < PasswordEstimate.Bits("abc") + 6, "length helps; repetition does not");
        var list = PasswordTools.EnglishList;
        var plainWords = string.Join('-', list[..4]);
        Require(!list[..4].Any(word => word is "dragon") && Math.Abs(PasswordEstimate.Bits(plainWords) - (4 * Eff + 3 * 2)) < 1e-9,
            "a four-word EFF passphrase costs log2(7776) per word and 2 bits per separator");
        Require(PasswordEstimate.Bits(string.Join('.', list[0], "dragon", list[2], list[3])) < PasswordEstimate.Bits(plainWords),
            "a common password among passphrase words is rated lower");

        CheckPasswordGenerator();
        CheckPasswordScoreDistribution();
        Console.WriteLine("PASS 0.95 UX-095-15: master password estimate rates predictable passwords Weak and random ones by strength.");
    }

    // The generator algorithm with scripted indices, its character-set constraints and its cryptographic index source.
    private static void CheckPasswordGenerator()
    {
        const string upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", lower = "abcdefghijklmnopqrstuvwxyz", digits = "0123456789";
        var alphabet = upper + lower + digits + PasswordTools.StandardSymbols;
        var bounds = new List<int>();
        Func<int, int> Script(params int[] indices)
        {
            var next = 0;
            return n => { bounds.Add(n); var value = indices[next++]; Require(value >= 0 && value < n, "scripted index in range"); return value; };
        }

        // Each character is the alphabet at the drawn index, uniformly over all enabled classes.
        var scripted = Script(0, 26, 52, 62, 1, 27, 53, 63, 2, 28, 54, 64);
        Require(PasswordTools.Generate(new(12), scripted) == "Aa0!Bb1#Cc2$" && bounds.Count == 12 && bounds.All(n => n == alphabet.Length),
            "generator: characters come from one uniform draw over the whole alphabet");
        // A draw missing an enabled class is discarded entirely and drawn again (rejection sampling, no fix-up).
        bounds.Clear();
        var retry = Script([.. Enumerable.Repeat(0, 12), 0, 26, 52, 62, 1, 27, 53, 63, 2, 28, 54, 64]);
        Require(PasswordTools.Generate(new(12), retry) == "Aa0!Bb1#Cc2$" && bounds.Count == 24,
            "generator: a value missing a class is redrawn as a whole");

        // Character-set constraints: exclusions, ambiguous characters and approved symbols shape the alphabet exactly.
        foreach (var (options, expected) in new (PasswordOptions, string)[]
                 {
                     (new(16, ExcludeAmbiguous: true), "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#$%&()*+,-.:;<=>?@[]^_{}~"),
                     (new(12, Symbols: false, Excluded: "xyzXYZ"), upper[..^3] + lower[..^3] + digits),
                     (new(20, Upper: false, Digits: false, ApprovedSymbols: "-_"), lower + "-_"),
                 })
        {
            bounds.Clear();
            var seeded = new Random(17);
            var covered = new HashSet<char>();
            // Seeded draws until every character of the alphabet has appeared in an accepted value.
            for (var attempt = 0; covered.Count < expected.Length && attempt < 1000; attempt++)
            {
                var value = PasswordTools.Generate(options, n => { bounds.Add(n); return seeded.Next(n); });
                Require(value.Length == options.Length && value.All(expected.Contains), "generator: only allowed characters");
                covered.UnionWith(value);
            }
            Require(bounds.All(n => n == expected.Length) && covered.SetEquals(expected),
                "generator: the alphabet is exactly the enabled classes after exclusions");
        }
        foreach (var invalid in new PasswordOptions[] { new(11), new(129), new(16, Upper: false, Lower: false, Digits: false, Symbols: false),
                     new(16, Upper: false, Lower: false, Symbols: false, Excluded: digits), new(16, ApprovedSymbols: "a") })
        {
            var rejected = false;
            try { PasswordTools.Generate(invalid, _ => 0); }
            catch (ArgumentException) { rejected = true; }
            Require(rejected, "generator: invalid options are rejected before drawing");
        }

        // Passphrases: independent uniform words, optional capitals and digit, separators from ". - _".
        var words = PasswordTools.EnglishList;
        bounds.Clear();
        var phrase = PasswordTools.Generate(new(Style: PasswordStyle.Words, WordCount: 4, CapitalizeWords: true, AddNumber: true),
            Script(0, 1, words.Length - 1, 2, 2, 9, 0, 1, 2));
        Require(phrase == $"{Cap(words[0])}.{Cap(words[1])}-{Cap(words[^1])}9_{Cap(words[2])}" &&
            bounds.SequenceEqual([words.Length, words.Length, words.Length, words.Length, 4, 10, 3, 3, 3]), "generator: passphrase words, number and separators");
        Require(PasswordTools.Generate(new(Style: PasswordStyle.Words, WordCount: 4, MixSeparators: false), Script(5, 6, 7, 8)) ==
            string.Join('-', words[5..9]), "generator: fixed hyphen separators");
        Require(Math.Abs(PasswordTools.EntropyBits(new(16)) - 16 * Math.Log2(alphabet.Length)) < 1e-9 &&
            Math.Abs(PasswordTools.EntropyBits(new(Style: PasswordStyle.Words, WordCount: 6)) - (6 * Math.Log2(words.Length) + 5 * Math.Log2(3))) < 1e-9,
            "generator: entropy figures follow the documented formulas");

        // Production draws every index from the operating system's cryptographic generator.
        Require(PasswordTools.CryptographicIndex.Method == typeof(RandomNumberGenerator).GetMethod(nameof(RandomNumberGenerator.GetInt32), [typeof(int)]) &&
            PasswordTools.CryptographicIndex.Target is null, "generator: the index source is RandomNumberGenerator.GetInt32");
        // Properties that hold for every cryptographically generated value (no statistical threshold).
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var sample = 0; sample < 500; sample++)
        {
            var value = PasswordTools.Generate(new(16));
            Require(value.Length == 16 && value.All(alphabet.Contains) && value.Any(char.IsAsciiLetterUpper) && value.Any(char.IsAsciiLetterLower) &&
                value.Any(char.IsAsciiDigit) && value.Any(PasswordTools.StandardSymbols.Contains) && seen.Add(value),
                "generator: cryptographic values are well formed and distinct");
        }

        static string Cap(string word) => char.ToUpperInvariant(word[0]) + word[1..];
    }

    // The score distribution, from a seeded index source so that the result is the same on every run. The thresholds
    // describe the estimator's documented behavior, with the measured cryptographic rates as reference.
    private static void CheckPasswordScoreDistribution()
    {
        const int samples = 20000;
        double[] Scores(PasswordOptions options)
        {
            var seeded = new Random(20261217);
            var scores = new double[samples];
            for (var i = 0; i < samples; i++) scores[i] = PasswordEstimate.Bits(PasswordTools.Generate(options, seeded.Next));
            Array.Sort(scores);
            return scores;
        }
        static int Within(double[] scores, double low, double high) => scores.Count(score => score >= low && score < high);

        var random16 = Scores(new(16));
        Require(random16.Count(score => score < 85) <= samples / 1000 && random16[0] >= 72 && random16[samples / 2] >= 100,
            "distribution: 16 random characters are Strong or better in at least 99.9% of values, never below Good");
        var random24 = Scores(new(24));
        Require(random24[0] >= 100, "distribution: 24 random characters are Excellent");
        var four = Scores(new(Style: PasswordStyle.Words, WordCount: 4));
        Require(Within(four, 45, 72) >= samples * 999 / 1000 && Math.Abs(four[samples / 2] - (4 * Eff + 6)) < 1e-9,
            "distribution: four-word passphrases are Fair or Good in at least 99.9% of values");
        var six = Scores(new(Style: PasswordStyle.Words, WordCount: 6));
        Require(Within(six, 72, 100) >= samples * 999 / 1000 && Math.Abs(six[samples / 2] - (6 * Eff + 10)) < 1e-9,
            "distribution: six-word passphrases are Strong or Very strong in at least 99.9% of values");
    }
}
