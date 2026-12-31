using System.Xml.Linq;

namespace Sparta.Core;

/// <summary>
/// The one definition of how Sparta reads and compares KDBX tags (1.1.8). KDBX stores an entry's or group's tags as one
/// text. KeePass and Sparta separate them with ';', KeePassXC writes them sorted and separated with ','. Both separators
/// are read; a colon is part of a tag ("area:one").
/// Two tag texts are equal when they hold the same set of tags: order, separator, surrounding spaces, repeated identical
/// tags and empty versus absent do not count. Letter case does count ("Home" and "home" are different tags). This is for
/// comparison only: stored tag text is never rewritten because of it.
/// </summary>
internal static class VaultTags
{
    private static readonly char[] Separators = [';', ','];

    internal static string[] Split(string? tags) =>
        (tags ?? "").Split(Separators, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    /// <summary>The tags as a sorted set.</summary>
    internal static string[] Comparable(string? tags) =>
        Split(tags).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();

    internal static bool Same(string? one, string? two) =>
        Comparable(one).AsSpan().SequenceEqual(Comparable(two), StringComparer.Ordinal);

    /// <summary>
    /// Puts the Tags of a comparison copy (an entry or group and its history revisions) in the comparable form; an empty
    /// set is left out. Never called on a stored model.
    /// </summary>
    internal static void Normalize(XElement copy)
    {
        foreach (var tags in copy.DescendantsAndSelf().Where(node => node.Name.LocalName is "Entry" or "Group")
            .Select(node => node.Element("Tags")).OfType<XElement>().ToArray())
        {
            if (tags.HasElements || tags.HasAttributes) continue;   // Unknown content is compared exactly.
            var set = Comparable(tags.Value);
            if (set.Length == 0) tags.Remove();
            else tags.Value = string.Join(';', set);
        }
    }
}
