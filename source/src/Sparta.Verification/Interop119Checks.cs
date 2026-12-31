using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.1.9: the Sparta side of tests/Test-Interop119.ps1 (KeePassXC). Synthetic vaults and values only.
internal static partial class CoreChecks
{
    private const string Interop119Password = "Sparta interop 119 synthetic";

    /// <summary>Exports the synthetic group of <see cref="Seed119"/> through a session, for KeePassXC to open and change.</summary>
    internal static async Task Interop119Export(string folder)
    {
        var source = Path.Combine(folder, "source.kdbx");
        var ids = WriteRich119(source);
        await using var session = new VaultSession();
        await session.OpenAsync(source, CopyPassword);
        var summary = await session.GroupExportSummaryAsync(ids.Work, true);
        await session.VerifyCredentialsAsync(CopyPassword, null, true);
        await session.ExportGroupAsync(ids.Work, true, summary.Fingerprint, Path.Combine(folder, "exported.kdbx"), "Exported 119", Interop119Password, null);
        Console.WriteLine($"exported: {summary.Entries} entries, {summary.Groups} subgroups, {summary.Attachments} attachments, {summary.HistoryVersions} older versions");
    }

    /// <summary>
    /// Compares KeePassXC's own XML export of the exported vault with what Sparta reads from the file: the same entries,
    /// field values, protection, attachments and history. The XML exists only in the test's disposable folder.
    /// </summary>
    internal static void Interop119Compare(string folder)
    {
        using var model = Read119(Path.Combine(folder, "exported.kdbx"), Interop119Password);
        var xml = XDocument.Load(Path.Combine(folder, "keepassxc.xml"));
        var theirs = xml.Root!.Element("Root")!.Element("Group")!;
        static string Describe(XElement entry, Func<XElement, string> value) => string.Join("|",
            new[] { (string?)entry.Element("UUID"), (string?)entry.Element("Tags") is { } tags ? string.Join(",", VaultSession.SplitTags(tags).Order()) : "",
                    KdbxDocument.ReadTime(entry.Element("Times")!.Element("LastModificationTime"))?.ToString("O"), (string?)entry.Element("OverrideURL"),
                    (string?)entry.Element("CustomIconUUID") }
                .Concat(entry.Elements("String").OrderBy(item => (string?)item.Element("Key"), StringComparer.Ordinal)
                    .Select(item => $"{(string?)item.Element("Key")}={value(item.Element("Value")!).ReplaceLineEndings("\n")}"))
                .Concat(entry.Elements("Binary").Select(item => "file " + (string?)item.Element("Key")).Order(StringComparer.Ordinal)));
        static XElement[] Live(XElement root) => root.Descendants("Entry").Where(entry => entry.Parent!.Name == "Group")
            .OrderBy(entry => (string?)entry.Element("UUID"), StringComparer.Ordinal).ToArray();
        static XElement[] Versions(XElement entry) => entry.Element("History")?.Elements("Entry").ToArray() ?? [];
        string Ours(XElement value) => KdbxDocument.IsProtected(value) ? System.Text.Encoding.UTF8.GetString(MemorySecret.Open(value.Value)) : value.Value;
        var (left, right) = (Live(model.RootGroup), Live(theirs));
        Require(left.Length == 4 && right.Length == 4, $"1.1.9 interop: KeePassXC holds every entry ({right.Length})");
        for (var index = 0; index < left.Length; index++)
        {
            var (a, b) = (Describe(left[index], Ours), Describe(right[index], value => value.Value));
            Require(a == b, $"1.1.9 interop: an entry differs in KeePassXC: {a} <> {b}");
            var (older, theirOlder) = (Versions(left[index]), Versions(right[index]));
            Require(older.Select(item => Describe(item, Ours)).SequenceEqual(theirOlder.Select(item => Describe(item, value => value.Value))),
                $"1.1.9 interop: history differs in KeePassXC ({older.Length} and {theirOlder.Length})");
        }
        Console.WriteLine("PASS 1.1.9 interop: KeePassXC reads the same entries, fields, dates, tags, icons, attachment names and history");
    }

    /// <summary>Imports the vault KeePassXC changed into a group of another vault, for KeePassXC to open again.</summary>
    internal static async Task Interop119Import(string folder)
    {
        var source = Path.Combine(folder, "exported.kdbx");
        var hash = Hash(source);
        var path = Path.Combine(folder, "receiving.kdbx");
        await using (var session = new VaultSession())
        {
            var root = (await session.CreateAsync(path, "Receiving 119", Interop119Password)).RootGroup;
            var group = await session.CreateGroupAsync(root, "Destination");
            await session.CommitChangesAsync();
            var summary = await session.OpenVaultToImportAsync(source, Interop119Password, null, true, group, true);
            var result = await session.ImportVaultAsync(group, true, summary.Fingerprint);
            await session.LockAsync();
            Require(result.Copied is { Entries: 5, GroupName: "Exported 119" } && Hash(source) == hash, "1.1.9 interop: KeePassXC's vault imports: " + result.Copied);
            var (theirs, ours) = (GroupText119(source, Interop119Password).Split('\n'), GroupText119(path, Interop119Password, result.Group).Split('\n'));
            Require(theirs.SequenceEqual(ours), "1.1.9 interop: the imported content differs from KeePassXC's: " +
                $"{theirs.Length} and {ours.Length} lines, first difference: " + theirs.Zip(ours).Select((pair, line) => (pair, line))
                    .Where(item => item.pair.First != item.pair.Second).Select(item => $"{item.line}: -{item.pair.First} +{item.pair.Second}").FirstOrDefault());
        }
        Console.WriteLine("PASS 1.1.9 interop: a vault saved by KeePassXC imports with the same content");
    }
}
