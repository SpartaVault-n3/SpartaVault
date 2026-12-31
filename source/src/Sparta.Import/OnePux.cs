using System.IO.Compression;
using System.Text.Json;

namespace Sparta.Import;

/// <summary>A neutral, format-independent item ready to become a KDBX entry.</summary>
public sealed class ImportedItem
{
    public string Title { get; init; } = "";
    public string UserName { get; init; } = "";
    public string Password { get; init; } = "";
    public string Url { get; init; } = "";
    public string Notes { get; init; } = "";
    public string Category { get; init; } = "";
    public bool Favorite { get; init; }
    public bool Archived { get; init; }
    public DateTimeOffset? Created { get; init; }
    public DateTimeOffset? Modified { get; init; }
    public string? Otp { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<ImportedField> Fields { get; init; } = [];
    public IReadOnlyList<(string Password, DateTimeOffset Time)> PasswordHistory { get; init; } = [];
    public IReadOnlyList<ImportedAttachment> Attachments { get; init; } = [];
    /// <summary>1.1.8 (CSV): the group path below the import destination, outermost first; empty for the destination itself.</summary>
    public IReadOnlyList<string> GroupPath { get; init; } = [];
}

/// <summary>One field of an imported item.</summary>
public sealed record ImportedField(string Name, string Value, bool Protected);

/// <summary>Attachment bytes stay in memory only for the import; callers clear them afterwards.</summary>
public sealed record ImportedAttachment(string Name, byte[] Data);

/// <summary>One 1Password vault from the export, with its items.</summary>
public sealed record ImportedVault(string Account, string Name, string Description, IReadOnlyList<ImportedItem> Items)
{
    public int Attachments => Items.Sum(item => item.Attachments.Count);
    public int ArchivedItems => Items.Count(item => item.Archived);

    public void Clear()
    {
        foreach (var attachment in Items.SelectMany(item => item.Attachments))
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(attachment.Data);
    }
}

/// <summary>Raised when the export is not a readable 1Password .1pux file.</summary>
public sealed class ImportFormatException(string message) : Exception(message);

/// <summary>
/// Reads a 1Password Unencrypted Export (1PUX, version 3): a ZIP holding export.attributes, export.data
/// (accounts → vaults → items) and files/ (documents and attachments, named "documentId__fileName").
/// Nothing is written to disk. Limits bound the archive, each entry, the JSON and the item counts, and every
/// read is counted as it happens, so a declared size cannot hide a larger payload.
/// </summary>
public static class OnePux
{
    public const long MaxArchiveBytes = 512L * 1024 * 1024;
    public const long MaxDataBytes = 64L * 1024 * 1024;
    public const long MaxAttachmentBytes = 16L * 1024 * 1024;
    public const long MaxTotalBytes = 1024L * 1024 * 1024;
    public const int MaxEntries = 100_000;
    public const int MaxItems = 100_000;
    private const int MaxFields = 1_000;

    private static readonly Dictionary<string, string> Categories = new(StringComparer.Ordinal)
    {
        ["001"] = "Login", ["002"] = "Credit Card", ["003"] = "Secure Note", ["004"] = "Identity", ["005"] = "Password",
        ["006"] = "Document", ["100"] = "Software License", ["101"] = "Bank Account", ["102"] = "Database",
        ["103"] = "Driver License", ["104"] = "Outdoor License", ["105"] = "Membership", ["106"] = "Passport",
        ["107"] = "Reward Program", ["108"] = "Social Security Number", ["109"] = "Wireless Router", ["110"] = "Server",
        ["111"] = "Email Account", ["112"] = "API Credential", ["113"] = "Medical Record", ["114"] = "SSH Key",
        ["115"] = "Crypto Wallet"
    };

    public static IReadOnlyList<ImportedVault> Read(string path, CancellationToken token = default)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new ImportFormatException("The 1PUX file was not found.");
        if (info.Length > MaxArchiveBytes) throw new ImportFormatException("The 1PUX file is larger than 512 MB.");
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Read(stream, token);
    }

    public static IReadOnlyList<ImportedVault> Read(Stream stream, CancellationToken token = default)
    {
        // A damaged ZIP is noticed only when the damaged part is read: its directory, or one entry's compressed data.
        try { return ReadArchive(stream, token); }
        catch (InvalidDataException) { throw new ImportFormatException("The 1PUX file is damaged. Export it again from 1Password."); }
    }

    private static IReadOnlyList<ImportedVault> ReadArchive(Stream stream, CancellationToken token)
    {
        ZipArchive archive;
        try { archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true); }
        catch (InvalidDataException) { throw new ImportFormatException("This is not a 1PUX file: it is not a ZIP archive."); }
        using (archive)
        {
            if (archive.Entries.Count > MaxEntries) throw new ImportFormatException("The 1PUX file has too many entries.");
            var budget = new long[] { MaxTotalBytes };
            var files = new Attachments(archive.Entries);

            var attributes = archive.GetEntry("export.attributes") ?? throw new ImportFormatException("This is not a 1PUX file: export.attributes is missing.");
            using (var meta = Parse(Bounded(attributes, 64 * 1024, budget, token)))
            {
                if (!meta.RootElement.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number ||
                    !version.TryGetInt32(out var number) || number < 3)
                    throw new ImportFormatException("This 1PUX version is not supported. Export again from a current 1Password.");
            }
            var data = archive.GetEntry("export.data") ?? throw new ImportFormatException("This is not a 1PUX file: export.data is missing.");
            using var document = Parse(Bounded(data, MaxDataBytes, budget, token));
            var vaults = new List<ImportedVault>();
            var items = 0;
            foreach (var account in Array(document.RootElement, "accounts"))
            {
                var accountName = Text(Object(account, "attrs"), "accountName");
                foreach (var vault in Array(account, "vaults"))
                {
                    var attrs = Object(vault, "attrs");
                    var list = new List<ImportedItem>();
                    foreach (var item in Array(vault, "items"))
                    {
                        token.ThrowIfCancellationRequested();
                        if (++items > MaxItems) throw new ImportFormatException("The 1PUX file has too many items.");
                        list.Add(ReadItem(item, files, budget, token));
                    }
                    var name = Text(attrs, "name");
                    vaults.Add(new(accountName, name.Length == 0 ? "1Password vault" : name, Text(attrs, "desc"), list));
                }
            }
            if (vaults.Count == 0) throw new ImportFormatException("The 1PUX file contains no vaults.");
            return vaults;
        }
    }

    private static ImportedItem ReadItem(JsonElement item, Attachments files, long[] budget, CancellationToken token)
    {
        var overview = Object(item, "overview");
        var details = Object(item, "details");
        string userName = "", password = Text(details, "password"), notes = Text(details, "notesPlain");
        string? otp = null;
        var fields = new List<ImportedField>();
        var attachments = new List<ImportedAttachment>();
        foreach (var login in Array(details, "loginFields"))
        {
            var value = Text(login, "value");
            var designation = Text(login, "designation");
            if (designation == "username" && userName.Length == 0) userName = value;
            else if (designation == "password" && (password.Length == 0 || password == value)) password = value;
            else if (value.Length > 0)
                fields.Add(new(Text(login, "name") is { Length: > 0 } name ? name : "Login field", value, Text(login, "fieldType") == "P"));
        }
        foreach (var section in Array(details, "sections"))
        {
            var sectionTitle = Text(section, "title");
            foreach (var field in Array(section, "fields"))
            {
                if (fields.Count > MaxFields) throw new ImportFormatException("An item has too many fields.");
                if (!field.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.Object) continue;
                var title = Text(field, "title");
                var name = sectionTitle.Length > 0 && title.Length > 0 ? $"{sectionTitle} - {title}" : title.Length > 0 ? title : sectionTitle;
                if (value.TryGetProperty("reference", out _)) continue;
                if (value.TryGetProperty("file", out var file) && file.ValueKind == JsonValueKind.Object)
                {
                    attachments.Add(ReadFile(file, files, budget, token));
                    continue;
                }
                if (value.TryGetProperty("totp", out var totp) && totp.ValueKind == JsonValueKind.String &&
                    totp.GetString() is { Length: > 0 } secret)
                {
                    // 1.1 (A2): the first TOTP becomes the otp field; any further one is kept as a protected field holding
                    // an otpauth URI (1.0 kept it as an unprotected text field), which the entry view shows as a code.
                    if (otp is null) otp = OtpUri(secret, Text(overview, "title"));
                    else fields.Add(new(name.Length == 0 ? "One-time password" : name, OtpUri(secret, Text(overview, "title")), true));
                    continue;
                }
                var (text, conceal) = FieldText(value);
                if (text.Length == 0) continue;
                fields.Add(new(name.Length == 0 ? "Field" : name, text, conceal));
            }
        }
        if (details.ValueKind == JsonValueKind.Object && details.TryGetProperty("documentAttributes", out var document) &&
            document.ValueKind == JsonValueKind.Object)
            attachments.Add(ReadFile(document, files, budget, token));

        var url = Text(overview, "url");
        var index = 0;
        foreach (var extra in Array(overview, "urls"))
        {
            var address = Text(extra, "url");
            if (address.Length == 0 || address == url) continue;
            if (url.Length == 0) { url = address; continue; }
            var label = Text(extra, "label");
            fields.Add(new(label.Length > 0 ? $"URL - {label}" : $"URL {++index + 1}", address, false));
        }
        var history = Array(details, "passwordHistory")
            .Select(entry => (Password: Text(entry, "value"), Time: Time(entry, "time")))
            .Where(entry => entry.Password.Length > 0 && entry.Time is not null)
            .Select(entry => (entry.Password, entry.Time!.Value)).ToArray();
        var category = Text(item, "categoryUuid");
        return new()
        {
            Title = Text(overview, "title"), UserName = userName, Password = password, Url = url, Notes = notes,
            Category = Categories.GetValueOrDefault(category, category.Length == 0 ? "" : "Other"),
            Favorite = item.TryGetProperty("favIndex", out var fav) && Whole(fav) > 0,
            Archived = Text(item, "state") == "archived",
            Created = Time(item, "createdAt"), Modified = Time(item, "updatedAt"), Otp = otp,
            Tags = Array(overview, "tags").Where(tag => tag.ValueKind == JsonValueKind.String)
                .Select(tag => tag.GetString()!.Replace(';', ',').Trim()).Where(tag => tag.Length > 0).Distinct().ToArray(),
            Fields = Unique(fields), PasswordHistory = history, Attachments = attachments
        };
    }

    private static (string Text, bool Protected) FieldText(JsonElement value)
    {
        foreach (var property in value.EnumerateObject())
        {
            var v = property.Value;
            switch (property.Name)
            {
                case "concealed" or "creditCardNumber":
                    return (Scalar(v), true);
                case "date":
                    return UnixTime(v) is { } date
                        ? (date.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), false) : ("", false);
                case "monthYear":
                    return Whole(v) is > 0 and var ym
                        ? ($"{ym / 100:D4}-{ym % 100:D2}", false) : ("", false);
                case "email":
                    return (v.ValueKind == JsonValueKind.Object ? Text(v, "email_address") : Scalar(v), false);
                case "address":
                    if (v.ValueKind != JsonValueKind.Object) return (Scalar(v), false);
                    var parts = new[] { "street", "city", "state", "zip", "country" }.Select(key => Text(v, key)).Where(part => part.Length > 0);
                    return (string.Join(Environment.NewLine, parts), false);
                case "sshKey":
                    return (v.ValueKind == JsonValueKind.Object ? Text(v, "privateKey") : Scalar(v), true);
            }
        }
        foreach (var property in value.EnumerateObject())
            if (property.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
                return (Scalar(property.Value), false);
        return ("", false);
    }

    private static ImportedAttachment ReadFile(JsonElement attributes, Attachments files, long[] budget, CancellationToken token)
    {
        var name = Text(attributes, "fileName");
        var id = Text(attributes, "documentId");
        if (id.Length == 0 || name.Length == 0) throw new ImportFormatException("An attachment has no document reference.");
        var entry = files.Find(id, name) ?? throw new ImportFormatException($"The attachment \"{name}\" is missing from the 1PUX file.");
        // Keep only the final path segment, free of characters Windows cannot use in a file name.
        var safe = string.Concat(Path.GetFileName(name.Replace('\\', '/')).Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim();
        return new(safe.Length == 0 ? "attachment" : safe, Bounded(entry, MaxAttachmentBytes, budget, token));
    }

    private static byte[] Bounded(ZipArchiveEntry entry, long limit, long[] budget, CancellationToken token)
    {
        if (entry.Length > limit) throw new ImportFormatException($"\"{entry.Name}\" is larger than the {limit / (1024 * 1024)} MB limit.");
        using var input = entry.Open();
        ImportFormatException Exceeded() => new($"\"{entry.Name}\" expands beyond the import limits.");
        using var output = new ClearingMemoryStream(checked((int)limit), Exceeded);
        var buffer = new byte[81920];
        try
        {
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                token.ThrowIfCancellationRequested();
                if ((budget[0] -= read) < 0) throw Exceeded();
                output.Write(buffer, 0, read);
            }
            return output.ToArray();
        }
        finally { System.Array.Clear(buffer); }
    }

    /// <summary>
    /// The archive's files by name and by document id. Both are dictionary lookups: an export naming many attachments
    /// that are not there cannot make each one search the whole archive.
    /// </summary>
    private sealed class Attachments
    {
        private readonly Dictionary<string, ZipArchiveEntry> names = new(StringComparer.Ordinal);
        private readonly Dictionary<string, ZipArchiveEntry> documents = new(StringComparer.Ordinal);

        internal Attachments(IEnumerable<ZipArchiveEntry> entries)
        {
            foreach (var entry in entries)
            {
                if (!entry.FullName.StartsWith("files/", StringComparison.Ordinal) || entry.FullName.Length == 6) continue;
                var name = entry.FullName[6..];
                names.TryAdd(name, entry);
                if (name.IndexOf("__", StringComparison.Ordinal) is > 0 and var end) documents.TryAdd(name[..end], entry);
            }
        }

        /// <summary>The file stored for this document: under its exact name, else under its id with another name.</summary>
        internal ZipArchiveEntry? Find(string id, string name) =>
            names.GetValueOrDefault(id + "__" + name) ?? documents.GetValueOrDefault(id);
    }

    // JsonDocument reads from the buffer it was given, so the plaintext is cleared only when the document is disposed.
    private sealed class Json(JsonDocument document, byte[] bytes) : IDisposable
    {
        public JsonElement RootElement => document.RootElement;
        public void Dispose()
        {
            document.Dispose();
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static Json Parse(byte[] bytes)
    {
        try { return new(JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 64 }), bytes); }
        catch (JsonException)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            throw new ImportFormatException("The 1PUX data is not valid JSON.");
        }
    }

    private static string OtpUri(string secret, string title)
    {
        if (secret.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) return secret;
        var label = Uri.EscapeDataString(title.Length == 0 ? "1Password" : title);
        return $"otpauth://totp/{label}?secret={Uri.EscapeDataString(secret.Replace(" ", "").ToUpperInvariant())}";
    }

    private static IReadOnlyList<ImportedField> Unique(List<ImportedField> fields)
    {
        var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Title", "UserName", "Password", "URL", "Notes", "otp" };
        var result = new List<ImportedField>();
        foreach (var field in fields)
        {
            var name = field.Name.Trim();
            if (name.Length == 0) name = "Field";
            var candidate = name;
            for (var n = 2; !reserved.Add(candidate); n++) candidate = $"{name} ({n})";
            result.Add(field with { Name = candidate });
        }
        return result;
    }

    private static IEnumerable<JsonElement> Array(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray() : [];

    private static JsonElement Object(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Object
            ? value : default;

    private static string Text(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) ? Scalar(value) : "";

    private static string Scalar(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString() ?? "",
        JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.GetRawText(),
        _ => ""
    };

    private static DateTimeOffset? Time(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) ? UnixTime(value) : null;

    /// <summary>A positive time in seconds that a date can hold (before the year 10000), else null.</summary>
    private static DateTimeOffset? UnixTime(JsonElement value) =>
        Whole(value) is > 0 and < 253402300799 and var seconds ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;

    /// <summary>The number when it is whole and fits, else null: a fraction or a huge value in an export is not an error.</summary>
    private static long? Whole(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) ? number : null;
}
