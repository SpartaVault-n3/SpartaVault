using System.Text.RegularExpressions;

namespace SpartaVault;

/// <summary>1.2.0: the documents delivered with the program as plain text. Used by the application and by the setup program.</summary>
internal static class DocumentText
{
    /// <summary>The rows of a text. The project's own Markdown loses its marks and becomes one row per paragraph; any other text is returned as it is,
    /// in groups of lines.</summary>
    internal static string[] Rows(string file, string[] lines)
    {
        if (!file.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) return [.. lines.Chunk(12).Select(part => string.Join('\n', part))];
        var rows = new List<string>();
        var open = false; // Whether the last row continues on the next line.
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            var table = line.StartsWith('|');
            if (line.Length == 0 || table && line.All(letter => letter is '|' or '-' or ' ')) { open = false; continue; }
            line = Regex.Replace(line, @"\[([^\]]+)\]\(([^)\s]+)\)", match => match.Groups[2].Value.StartsWith("https://", StringComparison.Ordinal) &&
                match.Groups[1].Value != match.Groups[2].Value ? $"{match.Groups[1].Value} ({match.Groups[2].Value})" : match.Groups[1].Value);
            line = Regex.Replace(line, "<(https://[^>]+)>", "$1").Replace("**", "", StringComparison.Ordinal).Replace("`", "", StringComparison.Ordinal);
            var heading = raw.StartsWith('#');
            var item = line.StartsWith("- ", StringComparison.Ordinal);
            if (heading) line = line.TrimStart('#', ' ').ToUpperInvariant();
            else if (table) line = "• " + string.Join(" · ", line.Trim('|').Split('|').Select(cell => cell.Trim()).Where(cell => cell.Length > 0));
            else if (item) line = "• " + line[2..];
            if (open && !heading && !table && !item) rows[^1] += " " + line;
            else rows.Add(line);
            open = !heading && !table;
        }
        return [.. rows];
    }
}
