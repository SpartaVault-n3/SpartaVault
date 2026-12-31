using Sparta.Core;
using Sparta.Import;

// Sparta Vault 1.1.8: the Sparta side of tests/Test-Interop118.ps1 (KeePassXC). Synthetic vault and values only; nothing
// secret is printed: only titles, group names and pass/fail results, plus a TOTP code for the script to compare.
internal static partial class CoreChecks
{
    internal const string Interop118Password = "Sparta interop 118 synthetic";

    /// <summary>Writes interop118.kdbx in <paramref name="folder"/>, exercising 1.1.8 group operations and CSV import.</summary>
    internal static async Task Interop118Create(string folder)
    {
        var path = Path.Combine(folder, "interop118.kdbx");
        await using var session = new VaultSession();
        var root = (await session.CreateAsync(path, "Interop 118", Interop118Password)).RootGroup;
        var work = await session.CreateSubgroupAsync(root, "Work");
        var projects = await session.CreateSubgroupAsync(work, "Projects");
        var home = await session.CreateSubgroupAsync(root, "Home");
        await session.UpdateGroupPropertiesAsync(projects, "Projects", "Synthetic group notes");
        var obsolete = await session.CreateSubgroupAsync(root, "Obsolete");
        await session.UpdateEntryAsync(new EntryEdit(null, projects, "Interop plain", "plain-user", "https://plain.example.test/", "", "plain secret"));
        var csv = string.Join(",", Csv.AppleHeaders) + "\n" +
                  "Interop TOTP SHA256,https://totp.example.test/,totp-user,totp secret,," +
                  "otpauth://totp/Interop:totp-user?secret=JBSWY3DPEHPK3PXPJBSWY3DP&algorithm=SHA256&digits=8&period=60&issuer=Interop\n" +
                  "Interop TOTP default,,default-user,default secret,,otpauth://totp/Interop:default?secret=GEZDGNBVGY3TQOJQ\n";
        var table = Csv.Parse(csv);
        var (items, _) = Csv.Items(table, Csv.Detect(table.Headers).Columns);
        await session.CommitChangesAsync();
        await session.ImportIntoAsync([new ImportedVault("", "CSV", "", items)], false, home, "csv_import");
        // Imported tags as Sparta stores them (the file's order, separated by ';', "imported" last), and a tag with a colon.
        var tagged = Csv.Parse(string.Join(",", Csv.ExtendedHeaders) + "\nInterop tagged,,tag-user,tag secret,,,,work;home;area:one,false\n");
        var (taggedItems, _) = Csv.Items(tagged, Csv.Detect(tagged.Headers).Columns);
        await session.ImportIntoAsync([new ImportedVault("", "CSV", "", taggedItems)], false, home, "csv_import");
        await session.MoveUserGroupAsync(projects, home);
        await session.CommitChangesAsync();
        await session.SetRecycleBinEnabledAsync(false);
        await session.DeleteUserGroupAsync(obsolete, permanent: true);
        await session.CommitChangesAsync();
        await session.LockAsync();
        Console.WriteLine("created interop118.kdbx: Home/Projects (moved), Home/CSV entries with TOTP, Obsolete deleted permanently");
    }

    internal static async Task Interop118Totp(string path, string title)
    {
        await using var session = new VaultSession();
        await session.OpenAsync(path, Interop118Password);
        var entry = (await session.SearchAsync(title)).Single(item => item.Title == title);
        Console.WriteLine((await session.OneTimePasswordAsync(entry.Id, "otp", DateTimeOffset.UtcNow)).Code);
        await session.LockAsync();
    }

    /// <summary>Reports how the other client stored the same tags, and what reconciliation makes of it.</summary>
    internal static void Interop118Tags(string original, string saved)
    {
        using var key = Sparta.Kdbx.KdbxKey.Create(Interop118Password, true, null);
        using var local = Sparta.Kdbx.KdbxFile.Open(File.ReadAllBytes(original), key);
        using var remote = Sparta.Kdbx.KdbxFile.Open(File.ReadAllBytes(saved), key);
        var id = local.Entries().Single(entry => entry.Title == "Interop tagged").Id;
        var (a, b) = (Reconciler.Index(local)[id], Reconciler.Index(remote)[id]);
        static string? Modified(Reconciler.Item item) => Sparta.Kdbx.KdbxDocument.ReadTime(item.Node.Element("Times")!.Element("LastModificationTime"))?.ToString("O");
        Console.WriteLine($"tags local='{(string?)a.Node.Element("Tags")}' keepassxc='{(string?)b.Node.Element("Tags")}' " +
            $"same_time={Modified(a) == Modified(b)} differing=[{string.Join(", ", Reconciler.R3DifferingFields(a, b))}]");
        string outcome;
        try
        {
            using var merged = Reconciler.MergeTwoInputs(local, remote, DateTimeOffset.UtcNow.AddMinutes(1), localPreviouslyVerified: true);
            outcome = "no conflict";
        }
        catch (PilotFailure failure) { outcome = $"{failure.Stage} ({failure.ConflictEntries?.Count ?? 0} entries)"; }
        Console.WriteLine("reconciliation: " + outcome);
        Require(outcome == "no conflict", "1.1.8 interop: tags rewritten by KeePassXC are not a conflict");
    }

    /// <summary>Reads the vault after KeePassXC changed it, and imports KeePassXC's CSV export into a new vault.</summary>
    internal static async Task Interop118Verify(string folder)
    {
        var path = Path.Combine(folder, "interop118.kdbx");
        await using (var session = new VaultSession())
        {
            await session.OpenAsync(path, Interop118Password);
            var groups = await session.GroupsAsync();
            var added = groups.SingleOrDefault(group => group.Name == "Added by KeePassXC");
            var projects = groups.Single(group => group.Name == "Projects");
            var details = await session.GroupDetailsAsync(projects.Id);
            Require(added is not null && details.Notes == "Synthetic group notes" && details.Path == "Home / Projects" &&
                    groups.All(group => group.Name != "Obsolete"), "1.1.8 interop: Sparta reads KeePassXC's change and keeps its own group data");
            Require((await session.GroupDetailsAsync(added!.Id)).CanRename, "1.1.8 interop: a KeePassXC group is managed like any other");
            await session.LockAsync();
        }
        var exported = Csv.Read(Path.Combine(folder, "keepassxc-export.csv"));
        var schema = Csv.Detect(exported.Headers);
        Require(schema is { Name: "KeePassXC CSV", Complete: true }, "1.1.8 interop: KeePassXC's CSV export is recognized");
        var (items, _) = Csv.Items(exported, schema.Columns);
        var copy = Path.Combine(folder, "from-keepassxc-csv.kdbx");
        await using (var session = new VaultSession())
        {
            await session.CreateImportedAsync(copy, "From KeePassXC CSV", Interop118Password, null, true, [new ImportedVault("", "KeePassXC", "", items)], false);
            var groups = await session.GroupsAsync();
            var entry = (await session.SearchAsync("Interop TOTP SHA256")).Single();
            var plain = (await session.SearchAsync("Interop plain")).Single();
            Require(groups.Single(group => group.Id == plain.GroupId).Name == "Projects" &&
                    await session.RevealPasswordAsync(plain.Id) == "plain secret" &&
                    (await session.OneTimePasswordAsync(entry.Id, "otp", DateTimeOffset.UtcNow)).Code.Length == 8,
                "1.1.8 interop: KeePassXC's CSV imports with groups, passwords and TOTP parameters");
            await session.LockAsync();
        }
        exported.Clear();
        Console.WriteLine("PASS 1.1.8 interop: KeePassXC changes read; KeePassXC CSV recognized and imported with groups and TOTP");
    }
}
