namespace SpartaVault;

/// <summary>
/// 1.1.6: the search box's text split into tag filters and the words searched as text. "#name" and "tag:name" are tag
/// filters; a tag with spaces is written in quotes ("#\"two words\"" or tag:"two words"). Everything else is searched in
/// titles, usernames, websites and tags as before.
/// </summary>
internal sealed record SearchQuery(string Text, IReadOnlyList<string> Tags)
{
    internal static SearchQuery Parse(string? query)
    {
        var text = new List<string>();
        var tags = new List<string>();
        foreach (var (word, quoted) in Words(query ?? ""))
        {
            if (TagOf(word, quoted) is { } tag)
            {
                if (tag.Length > 0) tags.Add(tag);
            }
            else text.Add(word);
        }
        return new(string.Join(' ', text), tags);
    }

    /// <summary>The tag a word names, "" for a bare "#" or "tag:", or null for an ordinary word.</summary>
    internal static string? TagOf(string word, bool quoted = false)
    {
        if (quoted) return null;
        if (word.StartsWith('#')) return Unquote(word[1..]);
        if (word.StartsWith("tag:", StringComparison.OrdinalIgnoreCase)) return Unquote(word[4..]);
        return null;
    }

    /// <summary>The word being typed at the end of the text, when it is a tag filter: the text before it, and the tag so far.</summary>
    internal static (string Before, string Partial)? TypingTag(string? query)
    {
        query ??= "";
        if (query.Length == 0 || char.IsWhiteSpace(query[^1])) return null;
        var start = query.LastIndexOf(' ') + 1;
        // A quoted tag may contain spaces: start at its marker.
        var marker = Math.Max(query.LastIndexOf("#\"", StringComparison.Ordinal), query.LastIndexOf("tag:\"", StringComparison.OrdinalIgnoreCase));
        if (marker >= 0 && query.Skip(marker).Count(c => c == '"') == 1) start = marker;
        var word = query[start..];
        return TagOf(word) is { } partial ? (query[..start].TrimEnd(), partial) : null;
    }

    /// <summary>How a tag is written in the search box.</summary>
    internal static string Format(string tag) => tag.Contains(' ') ? $"#\"{tag}\"" : "#" + tag;

    private static string Unquote(string value) => value.Trim('"').Trim();

    private static IEnumerable<(string Word, bool Quoted)> Words(string query)
    {
        var index = 0;
        while (index < query.Length)
        {
            while (index < query.Length && char.IsWhiteSpace(query[index])) index++;
            if (index >= query.Length) yield break;
            var start = index;
            var inQuotes = false;
            var opened = query[index] == '"';
            while (index < query.Length && (inQuotes || !char.IsWhiteSpace(query[index])))
            {
                if (query[index] == '"') inQuotes = !inQuotes;
                index++;
            }
            var word = query[start..index];
            yield return opened ? (word.Trim('"'), true) : (word, false);
        }
    }
}
