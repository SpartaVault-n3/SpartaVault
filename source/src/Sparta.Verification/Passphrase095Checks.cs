using Sparta.Core;

internal static partial class CoreChecks
{
    // D-095-13: passphrases are random words from the bundled EFF list, joined by hyphens.
    private static void Check095Passphrases()
    {
        var words = PasswordTools.LoadWords("eff_large_wordlist.txt");
        Require(words.Length == 7772 && words.All(word => word.All(char.IsAsciiLetterLower)),
            "the bundled EFF list holds 7,772 lowercase words without hyphens");
        var known = words.ToHashSet(StringComparer.Ordinal);
        var options = new PasswordOptions(Style: PasswordStyle.Words, WordCount: 6, MixSeparators: false);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < 200; i++)
        {
            var phrase = PasswordTools.Generate(options);
            var parts = phrase.Split('-');
            Require(parts.Length == 6 && parts.All(known.Contains), "a passphrase is six list words joined by hyphens");
            seen.Add(phrase);
        }
        Require(seen.Count == 200, "passphrases do not repeat");
        var decorated = PasswordTools.Generate(options with { CapitalizeWords = true, AddNumber = true, WordCount = 4, MixSeparators = true })
            .Split(PasswordTools.Separators.ToCharArray());
        Require(decorated.Length == 4 && decorated.All(word => char.IsAsciiLetterUpper(word[0])) &&
            decorated.Count(word => char.IsAsciiDigit(word[^1])) == 1 &&
            decorated.All(word => known.Contains(word.TrimEnd("0123456789".ToCharArray()).ToLowerInvariant())),
            "capitalized words and one added digit keep list words");
        Require(Math.Abs(PasswordTools.EntropyBits(options) - 6 * Math.Log2(7772)) < 0.001, "six words carry about 77.5 bits");

        // Mixed separators (the default): each of the five separators is one of ". - _", all three appear over many draws,
        // and they add about 7.9 bits to six words.
        var mixed = options with { MixSeparators = true };
        Require(new PasswordOptions().MixSeparators, "passphrases mix separators by default");
        var separatorsSeen = new HashSet<char>();
        for (var i = 0; i < 200; i++)
        {
            var phrase = PasswordTools.Generate(mixed);
            var parts = phrase.Split(PasswordTools.Separators.ToCharArray());
            Require(parts.Length == 6 && parts.All(known.Contains), "a mixed passphrase is six list words between . - _ separators");
            foreach (var c in phrase.Where(c => !char.IsAsciiLetterLower(c))) separatorsSeen.Add(c);
        }
        Require(separatorsSeen.SetEquals(PasswordTools.Separators), "all three separators appear");
        Require(Math.Abs(PasswordTools.EntropyBits(mixed) - (6 * Math.Log2(7772) + 5 * Math.Log2(3))) < 0.001,
            "mixed separators add about 7.9 bits to six words");
        foreach (var count in new[] { 3, 13 })
        {
            try { PasswordTools.Validate(options with { WordCount = count }); Require(false, "word counts outside 4 to 12 are refused"); }
            catch (ArgumentOutOfRangeException) { }
        }
        // Existing character policies keep working unchanged.
        Require(PasswordTools.Generate(new PasswordOptions(Length: 20)).Length == 20, "character passwords are unchanged");
        Console.WriteLine("PASS 0.95 D-095-13: passphrases from the EFF list, mixed separators, decorations and limits.");
    }
}
