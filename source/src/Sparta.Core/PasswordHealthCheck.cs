using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>How urgently a Password Health issue should be fixed. Lower values sort first.</summary>
public enum HealthSeverity { High, Medium, Low }

/// <param name="Archived">The entry is archived, so its review mark cannot change until it is unarchived.</param>
/// <param name="Reviewed">The entry is marked as reviewed (excluded from Password Health), so the issue is listed apart and not counted.</param>
public sealed record PasswordHealth(Guid Entry, string Title, string Issue, HealthSeverity Severity = HealthSeverity.Medium,
    string Detail = "", string UserName = "", bool Reviewed = false, bool Archived = false)
{
    public string Label => $"{Title} · {Issue}";
    public string SeverityName => Severity switch { HealthSeverity.High => "High", HealthSeverity.Medium => "Medium", _ => "Low" };
}

// Password Health: local checks of every entry outside the recycle bin. An entry the user marked as reviewed keeps its issues,
// flagged Reviewed. The mark is KeePassXC's "exclude from reports" flag: QualityCheck False (KDBX 4.1) or the entry custom data
// item KnownBad = true, which KeePassXC also reads and which is valid in KDBX 4.0, so marking never changes the file format.
internal sealed partial class Vault
{
    internal const string ExcludeFromReportsKey = "KnownBad";

    internal static bool ExcludedFromReports(XElement entry) =>
        string.Equals((string?)entry.Element("QualityCheck"), "False", StringComparison.OrdinalIgnoreCase) ||
        entry.Element("CustomData")?.Elements("Item").Any(item => (string?)item.Element("Key") == ExcludeFromReportsKey &&
            string.Equals((string?)item.Element("Value"), "true", StringComparison.OrdinalIgnoreCase)) == true;

    public IReadOnlyList<PasswordHealth> Health(CancellationToken ct)
    {
        List<PasswordHealth> results = [];
        var shared = new Dictionary<string, List<XElement>>(StringComparer.Ordinal);
        var entries = document.RootGroup.Descendants("Entry").Where(entry => entry.Parent?.Name == "Group" && !InRecycleBin(entry)).ToArray();
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            var password = KdbxDocument.Field(entry, "Password");
            if (password.Length == 0)
            {
                // Notes, cards, identities and licences need no password.
                if (EntryTemplates.Detect(entry) is EntryTemplate.Login or EntryTemplate.ServerCredentials)
                    results.Add(Issue(entry, "No password", HealthSeverity.Low, "The entry has no password"));
            }
            else
            {
                if (password.Length < 12)
                    results.Add(Issue(entry, "Short password", HealthSeverity.Medium, "Shorter than 12 characters"));
                if (!shared.TryGetValue(password, out var users)) shared[password] = users = [];
                users.Add(entry);
            }
            password = "";
            if (string.Equals(entry.Element("Times")?.Element("Expires")?.Value, "True", StringComparison.OrdinalIgnoreCase) &&
                KdbxDocument.ReadTime(entry.Element("Times")?.Element("ExpiryTime")) is { } expiry && expiry < DateTimeOffset.UtcNow)
                results.Add(Issue(entry, "Expired", HealthSeverity.Medium, $"Expired {expiry.ToLocalTime():d}"));
        }
        foreach (var users in shared.Values.Where(users => users.Count > 1))
            foreach (var entry in users)
                results.Add(Issue(entry, "Reused password", HealthSeverity.High,
                    users.Count == 2 ? "Also used by 1 other entry" : $"Also used by {users.Count - 1} other entries"));
        shared.Clear();
        return results.OrderBy(issue => issue.Severity).ThenBy(issue => issue.Title, StringComparer.CurrentCultureIgnoreCase).ToArray();

        PasswordHealth Issue(XElement entry, string issue, HealthSeverity severity, string detail) =>
            new(KdbxDocument.Id(entry), KdbxDocument.Field(entry, "Title"), issue, severity, detail,
                KdbxDocument.Field(entry, "UserName"), ExcludedFromReports(entry), IsArchived(entry));
    }

    /// <summary>Marks an entry as reviewed (excluded from Password Health) or clears the mark, as a normal entry edit with history.</summary>
    public void SetHealthReviewed(Guid id, bool reviewed)
    {
        var current = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        if (InRecycleBin(current)) throw new PilotFailure("entry_in_recycle", "Restore the entry before editing it.");
        if (ExcludedFromReports(current) == reviewed) return;
        var entry = BeginEdit(id);
        var data = entry.Element("CustomData");
        data?.Elements("Item").Where(item => (string?)item.Element("Key") == ExcludeFromReportsKey).Remove();
        if (reviewed)
        {
            if (data is null) entry.Add(data = new XElement("CustomData"));
            data.Add(new XElement("Item", new XElement("Key", ExcludeFromReportsKey), new XElement("Value", "true")));
        }
        else
        {
            entry.Element("QualityCheck")?.Remove();
            if (data is { HasElements: false }) data.Remove();
        }
    }
}
