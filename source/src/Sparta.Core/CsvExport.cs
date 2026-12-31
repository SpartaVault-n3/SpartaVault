using System.Text;
using System.Xml.Linq;
using Sparta.Import;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>1.1.8: the documented CSV profiles (docs/CSV-FORMATS-118.md). KDBX defines no CSV format.</summary>
public enum CsvProfile { Apple, Extended }

/// <summary>Which entries a CSV export holds. Recycled entries and history revisions are never exported.</summary>
public enum CsvScope { Vault, Group, GroupAndSubgroups, Entries }

/// <summary>
/// What the user chose to export. Archived entries and one-time password secrets are left out unless asked for.
/// </summary>
public sealed record CsvExportRequest(CsvProfile Profile, CsvScope Scope, Guid? Group = null, IReadOnlyList<Guid>? Entries = null,
    bool IncludeArchived = false, bool IncludeTotp = false);

/// <summary>
/// What an export writes and leaves out, computed before anything is written so the user sees it before confirming. No
/// value is included: only counts.
/// </summary>
public sealed record CsvExportSummary(int Entries, int ArchivedLeftOut, int TotpWritten, int TotpLeftOut, int TotpUnsupported,
    int EntriesWithAttachments, int EntriesWithCustomFields, int EntriesWithPasskeys, int EntriesWithHistory, int FormulaLikeValues,
    int EntriesWithGroups, int EntriesWithTags, int EntriesWithMoreTotp, int EntriesWithExpiry);

// Builds the export in memory; VaultSession writes it straight to the destination the user chose (no temporary file).
internal static class CsvExport
{
    /// <summary>
    /// Builds the CSV text and counts what the format cannot hold, so the user sees the losses before confirming.
    /// </summary>
    internal static (string Text, CsvExportSummary Summary) Build(Vault vault, CsvExportRequest request, CancellationToken token = default)
    {
        var document = vault.Document;
        var recycled = vault.RecycledGroupIds();
        var archivedGroups = vault.ArchivedGroupIds();
        IEnumerable<XElement> entries;
        switch (request.Scope)
        {
            case CsvScope.Vault:
                entries = document.RootGroup.Descendants("Entry");
                break;
            case CsvScope.Group or CsvScope.GroupAndSubgroups:
                var group = request.Group is Guid id ? document.FindGroup(id) : null;
                if (group is null) throw new PilotFailure("group_missing", "The selected group no longer exists.");
                entries = request.Scope == CsvScope.Group ? group.Elements("Entry") : group.Descendants("Entry");
                break;
            default:
                var wanted = request.Entries ?? [];
                if (wanted.Count == 0) throw new PilotFailure("no_entries_selected", "Select the entries to export.");
                entries = wanted.Select(item => document.FindEntry(item) ??
                    throw new PilotFailure("entry_missing", "A selected entry no longer exists."));
                break;
        }
        // History revisions (Entry inside History) and recycled entries are never exported.
        var live = entries.Where(entry => entry.Parent?.Name.LocalName == "Group" && !recycled.Contains(KdbxDocument.Id(entry.Parent))).ToArray();
        var archivedLeftOut = request.IncludeArchived ? 0 : live.Count(entry => archivedGroups.Contains(KdbxDocument.Id(entry.Parent!)));
        var selected = live.Where(entry => request.IncludeArchived || !archivedGroups.Contains(KdbxDocument.Id(entry.Parent!))).ToArray();

        var extended = request.Profile == CsvProfile.Extended;
        var text = new StringBuilder();
        AppendRow(text, extended ? Csv.ExtendedHeaders : Csv.AppleHeaders);
        int totpWritten = 0, totpLeftOut = 0, unsupported = 0, attachments = 0, custom = 0, passkeys = 0, history = 0, formula = 0,
            grouped = 0, tagged = 0, moreTotp = 0, expiring = 0;
        var values = new string[extended ? 9 : 6];
        foreach (var entry in selected)
        {
            token.ThrowIfCancellationRequested();
            var title = KdbxDocument.Field(entry, "Title");
            var user = KdbxDocument.Field(entry, "UserName");
            var sources = OneTimePasswords.Find(entry, DateTimeOffset.UtcNow);
            string otp = "";
            if (sources.Count > 0)
            {
                if (!sources.Any(source => source.Supported)) unsupported++;
                else if (!request.IncludeTotp) totpLeftOut++;
                else if (OneTimePasswords.ExportUri(entry, title, user) is { } uri) { otp = uri; totpWritten++; }
                else unsupported++;
            }
            if (sources.Count > 1) moreTotp++;   // Both formats hold one one-time password per entry.
            values[0] = title;
            values[1] = KdbxDocument.Field(entry, "URL");
            values[2] = user;
            values[3] = KdbxDocument.Field(entry, "Password");
            values[4] = KdbxDocument.Field(entry, "Notes");
            values[5] = otp;
            // Counted for both formats: the Apple format has no column for them, which its summary must say.
            var path = entry.Parent!.AncestorsAndSelf("Group").Reverse().Skip(1).Select(node => node.Element("Name")?.Value ?? "").ToArray();
            var tags = VaultTags.Split((string?)entry.Element("Tags"));
            if (path.Length > 0) grouped++;
            if (tags.Length > 0) tagged++;
            if ((string?)entry.Element("Times")?.Element("Expires") is { } expires && expires.Equals("True", StringComparison.OrdinalIgnoreCase)) expiring++;
            if (extended)
            {
                values[6] = Csv.JoinGroupPath(path);
                values[7] = string.Join(";", tags);
                values[8] = archivedGroups.Contains(KdbxDocument.Id(entry.Parent!)) ? "true" : "false";
            }
            foreach (var value in values)
                if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r') formula++;
            AppendRow(text, values);
            Array.Clear(values);

            if (entry.Elements("Binary").Any()) attachments++;
            var names = entry.Elements("String").Select(item => item.Element("Key")?.Value ?? "").ToArray();
            if (names.Any(name => name.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal))) passkeys++;
            if (names.Any(name => name is not ("Title" or "UserName" or "Password" or "URL" or "Notes") &&
                    !name.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal) && !OneTimePasswords.IsSourceField(entry, name)))
                custom++;
            if (entry.Element("History")?.Elements("Entry").Any() == true) history++;
        }
        return (text.ToString(), new CsvExportSummary(selected.Length, archivedLeftOut, totpWritten, totpLeftOut, unsupported, attachments,
            custom, passkeys, history, formula, grouped, tagged, moreTotp, expiring));
    }

    // RFC 4180: a value is quoted when it holds a comma, quote, line break or leading or trailing space; quotes are doubled.
    // Values are otherwise written exactly as stored, including those a spreadsheet would read as a formula.
    private static void AppendRow(StringBuilder text, IReadOnlyList<string> values)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (i > 0) text.Append(',');
            var value = values[i];
            if (value.IndexOfAny([',', '"', '\r', '\n']) >= 0 || value.Length > 0 && (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1])))
                text.Append('"').Append(value.Replace("\"", "\"\"")).Append('"');
            else text.Append(value);
        }
        text.Append("\r\n");
    }
}
