using System.IO.Compression;
using System.Text;

namespace Sparta.Import;

/// <summary>What a CSV column is imported as (1.1.8).</summary>
public enum CsvField { Ignore, Title, UserName, Password, Url, Notes, Totp, Group, Tags, Archived, Custom }

/// <summary>One column's mapping: its header, its target and, for <see cref="CsvField.Custom"/>, the field name.</summary>
public sealed record CsvColumn(int Index, string Header, CsvField Field, string CustomName = "", bool Protected = false);

/// <summary>A CSV export read into memory: headers, records and the counts the import report needs. No value is logged.</summary>
public sealed class CsvTable
{
    public required IReadOnlyList<string> Headers { get; init; }
    public required IReadOnlyList<string[]> Rows { get; init; }
    /// <summary>Records with no value at all (left out).</summary>
    public int EmptyRows { get; init; }
    /// <summary>Records whose fields could not be matched to the header (left out; reported by line number only).</summary>
    public IReadOnlyList<int> MalformedLines { get; init; } = [];
    /// <summary>The ZIP entry the table was read from (Safari's export), or empty.</summary>
    public string Source { get; init; } = "";

    /// <summary>Overwrites every value held in memory (best effort: earlier string copies are managed memory).</summary>
    public void Clear()
    {
        foreach (var row in Rows) Array.Clear(row);
    }
}

/// <summary>A recognized export format and the mapping it implies.</summary>
public sealed record CsvSchema(string Name, IReadOnlyList<CsvColumn> Columns, bool Complete)
{
    public bool Maps(CsvField field) => Columns.Any(column => column.Field == field);
}

/// <summary>
/// 1.1.8: bounded, in-memory CSV import (RFC 4180): quoted fields, doubled quotes, delimiters and line breaks inside
/// quotes, UTF-8 with or without BOM (UTF-16 with BOM), comma, semicolon or tab delimiters. Values are kept exactly as
/// written (no trimming or normalization); only headers are trimmed for recognition. Safari's export ZIP is read without
/// extracting anything: only its passwords CSV is decompressed, into memory, within the same limits.
/// </summary>
public static class Csv
{
    public const long MaxFileBytes = 64L * 1024 * 1024;
    public const long MaxZipBytes = 512L * 1024 * 1024;
    public const int MaxRecords = 100_000;
    public const int MaxColumns = 256;
    public const int MaxFieldCharacters = 1_000_000;

    // Apple Passwords and Safari (documented): Title,URL,Username,Password,Notes,OTPAuth.
    public static readonly IReadOnlyList<string> AppleHeaders = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"];
    // Sparta extended CSV (docs/CSV-FORMATS-118.md): Apple's columns, then Group, Tags and Archived.
    public static readonly IReadOnlyList<string> ExtendedHeaders = [.. AppleHeaders, "Group", "Tags", "Archived"];

    public static CsvTable Read(string path, CancellationToken token = default)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.SequentialScan);
        if (file.Length > MaxZipBytes) throw new ImportFormatException("The file is too large to import.");
        Span<byte> signature = stackalloc byte[4];
        var read = file.ReadAtLeast(signature, 4, throwOnEndOfStream: false);
        file.Position = 0;
        return read == 4 && signature.SequenceEqual("PK\u0003\u0004"u8) ? ReadZip(file, token) : Read(file, token);
    }

    public static CsvTable Read(Stream stream, CancellationToken token = default)
    {
        var bytes = Bounded(stream, MaxFileBytes, token);
        try { return Parse(Decode(bytes), token); }
        finally { Array.Clear(bytes); }
    }

    /// <summary>Safari's export ZIP: the one entry named Passwords.csv (any folder, any case) is read; nothing else is opened.</summary>
    private static CsvTable ReadZip(Stream stream, CancellationToken token)
    {
        ZipArchive archive;
        IReadOnlyList<ZipArchiveEntry> entries;
        try
        {
            archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            entries = archive.Entries;   // The archive's directory is read here, and may be damaged.
        }
        catch (InvalidDataException) { throw new ImportFormatException("The ZIP file is damaged or not supported."); }
        using (archive)
        {
            if (entries.Count > 10_000) throw new ImportFormatException("The ZIP file has too many entries.");
            var matches = entries.Where(entry =>
                string.Equals(Path.GetFileName(entry.FullName.Replace('\\', '/')), "Passwords.csv", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1)
                throw new ImportFormatException(matches.Length == 0
                    ? "This ZIP file has no Passwords.csv. Choose the passwords CSV exported by Apple Passwords or Safari."
                    : "This ZIP file has more than one Passwords.csv.");
            var entry = matches[0];
            if (entry.Length > MaxFileBytes) throw new ImportFormatException("The passwords CSV is too large to import.");
            try
            {
                using var content = entry.Open();
                var table = Read(content, token);
                return new CsvTable { Headers = table.Headers, Rows = table.Rows, EmptyRows = table.EmptyRows,
                    MalformedLines = table.MalformedLines, Source = entry.FullName };
            }
            catch (InvalidDataException) { throw new ImportFormatException("The passwords CSV in the ZIP file is damaged."); }
        }
    }

    private static byte[] Bounded(Stream stream, long limit, CancellationToken token)
    {
        using var buffer = new ClearingMemoryStream(checked((int)limit), () => new ImportFormatException("The CSV file is too large to import."));
        var chunk = new byte[81920];
        try
        {
            int count;
            while ((count = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                token.ThrowIfCancellationRequested();
                buffer.Write(chunk, 0, count);
            }
            return buffer.ToArray();
        }
        finally { Array.Clear(chunk); }
    }

    private static string Decode(byte[] bytes)
    {
        try
        {
            if (bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
                return new UnicodeEncoding(false, true, true).GetString(bytes, 2, bytes.Length - 2);
            if (bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
                return new UnicodeEncoding(true, true, true).GetString(bytes, 2, bytes.Length - 2);
            var offset = bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) ? 3 : 0;
            return new UTF8Encoding(false, true).GetString(bytes, offset, bytes.Length - offset);
        }
        catch (DecoderFallbackException)
        {
            throw new ImportFormatException("The CSV file is not UTF-8 text. Export it again as UTF-8 (CSV UTF-8).");
        }
    }

    /// <summary>Parses CSV text. The first record is the header; its delimiter (comma, semicolon or tab) is used throughout.</summary>
    public static CsvTable Parse(string text, CancellationToken token = default)
    {
        if (text.StartsWith('\uFEFF')) text = text[1..];
        var delimiter = DetectDelimiter(text);
        var records = new List<(string[] Fields, int Line)>();
        var fields = new List<string>();
        var value = new StringBuilder();
        var line = 1;
        var recordLine = 1;
        var malformed = new List<int>();
        var badRecord = false;
        var i = 0;
        var quoted = false;
        var afterQuote = false;

        void EndField()
        {
            if (fields.Count >= MaxColumns) throw new ImportFormatException($"A record near line {recordLine} has too many columns.");
            fields.Add(value.ToString());
            value.Clear();
            quoted = false;
            afterQuote = false;
        }
        void EndRecord()
        {
            EndField();
            if (records.Count >= MaxRecords + 1) throw new ImportFormatException($"The file has more than {MaxRecords:N0} records.");
            if (badRecord) malformed.Add(recordLine);
            else records.Add((fields.ToArray(), recordLine));
            fields.Clear();
            badRecord = false;
            recordLine = line;
        }

        while (i < text.Length)
        {
            if ((i & 0xFFFF) == 0) token.ThrowIfCancellationRequested();
            var c = text[i];
            if (quoted)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { value.Append('"'); i += 2; continue; }
                    quoted = false;
                    afterQuote = true;
                    i++;
                    continue;
                }
                if (c == '\n') line++;
                value.Append(c);
                if (value.Length > MaxFieldCharacters) throw new ImportFormatException($"A value near line {recordLine} is too long.");
                i++;
                continue;
            }
            if (c == delimiter) { EndField(); i++; continue; }
            if (c is '\r' or '\n')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                i++;
                line++;
                EndRecord();
                continue;
            }
            if (c == '"' && value.Length == 0 && !afterQuote) { quoted = true; i++; continue; }
            // Text after a closing quote, or a quote inside an unquoted value: the record is malformed.
            if (afterQuote || c == '"') badRecord = true;
            value.Append(c);
            if (value.Length > MaxFieldCharacters) throw new ImportFormatException($"A value near line {recordLine} is too long.");
            i++;
        }
        if (quoted) throw new ImportFormatException($"A quoted value starting near line {recordLine} is never closed.");
        if (value.Length > 0 || fields.Count > 0 || afterQuote) EndRecord();

        if (records.Count == 0) throw new ImportFormatException("The CSV file is empty.");
        var headers = records[0].Fields.Select(header => header.Trim()).ToArray();
        if (headers.All(header => header.Length == 0)) throw new ImportFormatException("The first line of the CSV file has no column names.");
        var rows = new List<string[]>();
        var empty = 0;
        foreach (var (row, rowLine) in records.Skip(1))
        {
            if (row.All(field => field.Length == 0)) { empty++; continue; }
            // Missing trailing values are empty; extra values are accepted only when empty (a trailing delimiter).
            if (row.Length > headers.Length && row.Skip(headers.Length).Any(field => field.Length > 0)) { malformed.Add(rowLine); continue; }
            var fitted = new string[headers.Length];
            for (var column = 0; column < headers.Length; column++) fitted[column] = column < row.Length ? row[column] : "";
            rows.Add(fitted);
        }
        return new CsvTable { Headers = headers, Rows = rows, EmptyRows = empty, MalformedLines = malformed };
    }

    private static char DetectDelimiter(string text)
    {
        var counts = new Dictionary<char, int> { [','] = 0, [';'] = 0, ['\t'] = 0 };
        var quoted = false;
        foreach (var c in text)
        {
            if (c == '"') quoted = !quoted;
            else if (!quoted && c is '\r' or '\n') break;
            else if (!quoted && counts.ContainsKey(c)) counts[c]++;
        }
        return counts.OrderByDescending(pair => pair.Value).ThenBy(pair => pair.Key == ',' ? 0 : 1).First().Key;
    }

    private static string Key(string header) =>
        new(header.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    private static readonly Dictionary<string, CsvField> Aliases = new()
    {
        ["title"] = CsvField.Title, ["name"] = CsvField.Title, ["account"] = CsvField.Title, ["itemname"] = CsvField.Title, ["entry"] = CsvField.Title,
        ["username"] = CsvField.UserName, ["user"] = CsvField.UserName, ["login"] = CsvField.UserName, ["loginname"] = CsvField.UserName,
        ["loginusername"] = CsvField.UserName, ["email"] = CsvField.UserName, ["emailaddress"] = CsvField.UserName,
        ["password"] = CsvField.Password, ["loginpassword"] = CsvField.Password, ["pass"] = CsvField.Password, ["pwd"] = CsvField.Password,
        ["url"] = CsvField.Url, ["website"] = CsvField.Url, ["loginuri"] = CsvField.Url, ["uri"] = CsvField.Url, ["webaddress"] = CsvField.Url,
        ["site"] = CsvField.Url, ["address"] = CsvField.Url, ["loginurl"] = CsvField.Url,
        ["notes"] = CsvField.Notes, ["note"] = CsvField.Notes, ["comments"] = CsvField.Notes, ["comment"] = CsvField.Notes, ["extra"] = CsvField.Notes,
        ["otpauth"] = CsvField.Totp, ["totp"] = CsvField.Totp, ["otp"] = CsvField.Totp, ["logintotp"] = CsvField.Totp,
        ["onetimepassword"] = CsvField.Totp, ["authenticatorkey"] = CsvField.Totp, ["2fa"] = CsvField.Totp,
        ["group"] = CsvField.Group, ["folder"] = CsvField.Group, ["grouping"] = CsvField.Group, ["path"] = CsvField.Group, ["grouppath"] = CsvField.Group,
        ["tags"] = CsvField.Tags, ["tag"] = CsvField.Tags, ["labels"] = CsvField.Tags,
        ["archived"] = CsvField.Archived, ["archive"] = CsvField.Archived,
    };

    // Columns of known exports that carry nothing Sparta imports (times, identifiers, icons); recognized, then ignored.
    private static readonly HashSet<string> KnownIgnored = new()
    {
        "icon", "lastmodified", "created", "modified", "favorite", "fav", "type", "reprompt", "fields", "httprealm", "formactionorigin",
        "guid", "timecreated", "timelastused", "timepasswordchanged", "id", "vault", "category",
    };

    private static readonly (string Name, string[] Headers)[] Known =
    [
        ("Apple Passwords", [.. AppleHeaders]),
        ("Sparta extended CSV", [.. ExtendedHeaders]),
        ("KeePassXC CSV", ["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon", "Last Modified", "Created"]),
        ("KeePass CSV", ["Account", "Login Name", "Password", "Web Site", "Comments"]),
        ("Bitwarden CSV", ["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"]),
        ("Chrome or Edge CSV", ["name", "url", "username", "password", "note"]),
        ("Chrome CSV", ["name", "url", "username", "password"]),
        ("Firefox CSV", ["url", "username", "password", "httpRealm", "formActionOrigin", "guid", "timeCreated", "timeLastUsed", "timePasswordChanged"]),
        ("LastPass CSV", ["url", "username", "password", "totp", "extra", "name", "grouping", "fav"]),
        ("1Password CSV", ["Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags", "Notes"]),
    ];

    /// <summary>
    /// Maps each column from its header. A schema is complete when every column is recognized (or a known column Sparta
    /// does not import), no target is used twice, and a title, username, password or website is present. Otherwise the
    /// caller shows the mapping for the user to adjust; unrecognized columns start as protected custom fields.
    /// </summary>
    public static CsvSchema Detect(IReadOnlyList<string> headers)
    {
        var used = new HashSet<CsvField>();
        var columns = new List<CsvColumn>();
        var complete = true;
        for (var index = 0; index < headers.Count; index++)
        {
            var header = headers[index];
            var key = Key(header);
            if (Aliases.TryGetValue(key, out var field) && used.Add(field))
                columns.Add(new CsvColumn(index, header, field));
            else if (KnownIgnored.Contains(key))
                columns.Add(new CsvColumn(index, header, CsvField.Ignore));
            else
            {
                complete = false;
                columns.Add(header.Length == 0
                    ? new CsvColumn(index, header, CsvField.Ignore)
                    : new CsvColumn(index, header, CsvField.Custom, header, Protected: true));
            }
        }
        if (!used.Overlaps([CsvField.Title, CsvField.UserName, CsvField.Password, CsvField.Url])) complete = false;
        var name = Known.FirstOrDefault(known => known.Headers.Length == headers.Count &&
            known.Headers.Zip(headers).All(pair => string.Equals(pair.First, pair.Second.Trim(), StringComparison.OrdinalIgnoreCase))).Name;
        return new CsvSchema(name ?? (complete ? "CSV with recognized columns" : "CSV with unrecognized columns"), columns, complete);
    }

    /// <summary>Checks a user-adjusted mapping: one column per standard target, custom names present and distinct.</summary>
    public static string? ValidateMapping(IReadOnlyList<CsvColumn> columns)
    {
        foreach (var group in columns.Where(column => column.Field is not (CsvField.Ignore or CsvField.Custom)).GroupBy(column => column.Field))
            if (group.Count() > 1) return $"Only one column can be imported as {Label(group.Key)}.";
        var custom = columns.Where(column => column.Field == CsvField.Custom).ToArray();
        if (custom.Any(column => column.CustomName.Trim().Length == 0)) return "Enter a name for each custom field.";
        if (custom.Any(column => column.CustomName.Trim().Length > 256)) return "A custom field name is too long.";
        if (custom.Select(column => column.CustomName.Trim()).Distinct(StringComparer.Ordinal).Count() != custom.Length)
            return "Each custom field needs a different name.";
        var reserved = new[] { "Title", "UserName", "Password", "URL", "Notes", "otp" };
        if (custom.Any(column => reserved.Contains(column.CustomName.Trim(), StringComparer.OrdinalIgnoreCase)))
            return "A custom field cannot use the name of a standard field.";
        if (!columns.Any(column => column.Field is CsvField.Title or CsvField.UserName or CsvField.Password or CsvField.Url))
            return "Import at least one column as Title, Username, Password or Website.";
        return null;
    }

    public static string Label(CsvField field) => field switch
    {
        CsvField.Ignore => "Do not import",
        CsvField.UserName => "Username",
        CsvField.Url => "Website",
        CsvField.Totp => "One-time password (TOTP)",
        CsvField.Custom => "Custom field",
        _ => field.ToString(),
    };

    /// <summary>
    /// Builds import items from a table and a validated mapping. Values are copied exactly. Group paths use "/" between
    /// levels ("\/" for a slash inside a name); tags are separated by commas or semicolons; Archived accepts true, yes,
    /// 1 or x. Rows with no mapped value are counted as skipped.
    /// </summary>
    public static (IReadOnlyList<ImportedItem> Items, int Skipped) Items(CsvTable table, IReadOnlyList<CsvColumn> columns)
    {
        if (ValidateMapping(columns) is { } problem) throw new ImportFormatException(problem);
        string Get(string[] row, CsvField field) =>
            columns.FirstOrDefault(column => column.Field == field) is { } column ? row[column.Index] : "";
        var items = new List<ImportedItem>();
        var skipped = 0;
        foreach (var row in table.Rows)
        {
            if (columns.Where(column => column.Field != CsvField.Ignore).All(column => row[column.Index].Length == 0)) { skipped++; continue; }
            var totp = Get(row, CsvField.Totp);
            items.Add(new ImportedItem
            {
                Title = Get(row, CsvField.Title),
                UserName = Get(row, CsvField.UserName),
                Password = Get(row, CsvField.Password),
                Url = Get(row, CsvField.Url),
                Notes = Get(row, CsvField.Notes),
                Otp = totp.Trim().Length == 0 ? null : totp,
                Tags = SplitTags(Get(row, CsvField.Tags)),
                Archived = IsTrue(Get(row, CsvField.Archived)),
                GroupPath = SplitGroupPath(Get(row, CsvField.Group)),
                Fields = columns.Where(column => column.Field == CsvField.Custom && row[column.Index].Length > 0)
                    .Select(column => new ImportedField(column.CustomName.Trim(), row[column.Index], column.Protected)).ToArray(),
            });
        }
        return (items, skipped);
    }

    public static IReadOnlyList<string> SplitTags(string value) =>
        value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    public static bool IsTrue(string value) =>
        value.Trim().ToLowerInvariant() is "true" or "yes" or "1" or "x" or "archived";

    /// <summary>"Work/Projects" becomes ["Work", "Projects"]; "\/" is a slash inside a name and "\\" a backslash.</summary>
    public static IReadOnlyList<string> SplitGroupPath(string value)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 1 < value.Length && value[i + 1] is '/' or '\\') { current.Append(value[++i]); continue; }
            if (value[i] == '/') { parts.Add(current.ToString().Trim()); current.Clear(); continue; }
            current.Append(value[i]);
        }
        parts.Add(current.ToString().Trim());
        return parts.Where(part => part.Length > 0).Select(part => part.Length > 150 ? part[..150] : part).ToArray();
    }

    public static string JoinGroupPath(IEnumerable<string> parts) =>
        string.Join('/', parts.Select(part => part.Replace("\\", "\\\\").Replace("/", "\\/")));
}
