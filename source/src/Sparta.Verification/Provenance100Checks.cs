using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// 1.0 stabilization, Lead-Eng task: KDBX generator identity and metadata provenance. An investigation tool, not part of
// the Core suite: tests/Test-KdbxProvenance.ps1 runs these steps with KeePassXC between them. Every database is a
// disposable synthetic fixture under a fresh folder, encrypted with a synthetic password, and is authenticated again
// before it is inspected. The report prints metadata names and values, header field identifiers and identifier
// searches; it never prints field values of entries.
internal static partial class CoreChecks
{
    internal const string ProvenancePassword = "Sparta provenance synthetic";

    internal static async Task<int> Provenance100(string[] args)
    {
        switch (args)
        {
            case ["create", var folder]:
            {
                // New database through Sparta's verified create path (VaultSession.CreateAsync, as the app does).
                await using (var session = new VaultSession())
                    await session.CreateAsync(Path.Combine(folder, "sparta-new.kdbx"), "Provenance synthetic", ProvenancePassword);
                // New database through Sparta's 1Password import (VaultSession.CreateImportedAsync).
                var data = """
                {"accounts":[{"attrs":{"accountName":"Synthetic account","uuid":"A"},"vaults":[{"attrs":{"uuid":"v1","name":"Personal","desc":"","type":"P"},"items":[
                  {"uuid":"i1","favIndex":0,"createdAt":1735787045,"updatedAt":1735787045,"state":"active","categoryUuid":"001",
                   "overview":{"title":"Synthetic login","url":"https://example.test"},
                   "details":{"loginFields":[{"value":"demo@example.test","name":"username","fieldType":"E","designation":"username"},
                     {"value":"synthetic-secret","name":"password","fieldType":"P","designation":"password"}],"notesPlain":"Synthetic note"}}]}]}]}
                """;
                using var buffer = new MemoryStream();
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
                {
                    void Put(string name, string text) { using var stream = zip.CreateEntry(name).Open(); stream.Write(Encoding.UTF8.GetBytes(text)); }
                    Put("export.attributes", """{"version":3,"description":"1Password Unencrypted Export","createdAt":1}""");
                    Put("export.data", data);
                }
                buffer.Position = 0;
                var vaults = Sparta.Import.OnePux.Read(buffer);
                await using (var session = new VaultSession())
                    await session.CreateImportedAsync(Path.Combine(folder, "sparta-import.kdbx"), "Imported synthetic", ProvenancePassword, null, true,
                        vaults, groupPerVault: false);
                return 0;
            }
            case ["resave", var source, var target]:
            {
                // Open and save through Sparta (Vault.Open, an edit, Vault.Save: stage, verify, replace).
                File.Copy(source, target);
                using var vault = Vault.Open(target, KdbxKey.Create(ProvenancePassword), default);
                // The public edit API marks the vault changed; a direct document edit would make Save a no-op.
                var before = File.ReadAllBytes(target);
                vault.SetEntry(new EntryEdit(null, KdbxDocument.Id(vault.Document.RootGroup), "Added in resave",
                    "demo@example.test", "https://example.test", "", "synthetic secret"));
                vault.Save();
                if (File.ReadAllBytes(target).AsSpan().SequenceEqual(before)) throw new InvalidOperationException("Sparta did not write the database.");
                return 0;
            }
            case ["sync", var local, var remote, var folder]:
            {
                // Intelligent Sync (R3) of a local copy against a loopback WebDAV peer holding the remote bytes.
                var remoteBytes = File.ReadAllBytes(remote);
                using var server = new DavFixture(remoteBytes);
                using var client = new HttpClient(server);
                var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = Path.Combine(folder, "sync-state"), Delay = static (_, _) => Task.CompletedTask };
                SyncResult result;
                using (var vault = Vault.Open(local, KdbxKey.Create(ProvenancePassword), default))
                    result = (await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result;
                File.WriteAllBytes(Path.Combine(folder, "sync-published.kdbx"), server.Contents);
                Console.WriteLine($"sync result={result} puts={server.VaultPuts}");
                return 0;
            }
            case ["restore", var path]:
            {
                // Recovery: change and save through Sparta, then restore the earlier encrypted snapshot.
                var original = Vault.ReadFile(path).Hash;
                await using var session = new VaultSession();
                await session.OpenAsync(path, ProvenancePassword);
                var entry = (await session.SearchAsync()).First().Id;
                await session.DuplicateEntryAsync(entry);
                await session.SaveAsync();
                var snapshot = (await session.RecoveryAsync()).First(item => item.Hash == original);
                await session.RestoreSnapshotAsync(snapshot, snapshot.Hash);
                Console.WriteLine($"restore restored_original_bytes={Vault.ReadFile(path).Hash == original}");
                return 0;
            }
            case ["inspect", .. var files]:
                foreach (var file in files) InspectProvenance(file);
                return 0;
            default:
                Console.Error.WriteLine("Usage: --provenance-100 create <folder> | resave <in> <out> | sync <local> <remote> <folder> | restore <file> | inspect <files>");
                return 2;
        }
    }

    private static void InspectProvenance(string file)
    {
        var bytes = File.ReadAllBytes(file);
        var terms = new[] { "Sparta", "SpartaVault", "SpartaSync", "Sparta080", "KeePass", "KeePassXC", "KeePassLib", "Strongbox",
            "1Password", "1.0.0", Environment.UserName, Environment.MachineName, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Path.GetTempPath().TrimEnd('\\') };
        // The unencrypted part: signature, version and the outer header fields up to the terminator (KDBX 4).
        var position = 12;
        var fields = new List<string>();
        while (position + 5 <= bytes.Length)
        {
            var id = bytes[position];
            var length = BitConverter.ToInt32(bytes, position + 1);
            fields.Add($"{id}:{length}");
            position += 5 + length;
            if (id == 0) break;
        }
        var header = bytes.AsSpan(0, position).ToArray();
        string Scan(string text, StringComparison comparison) =>
            string.Join(",", terms.Where(term => term.Length > 0 && text.Contains(term, comparison)).Select(Label).Distinct());
        string Label(string term) => term == Environment.UserName ? "<windows-user>" : term == Environment.MachineName ? "<machine>" :
            term.Contains('\\') ? "<local-path>" : term;
        Console.WriteLine($"== {Path.GetFileName(file)}");
        Console.WriteLine($"outer_header version={BitConverter.ToUInt32(bytes, 8):X8} fields={string.Join(' ', fields)} " +
            $"identifiers_ascii=[{Scan(Encoding.ASCII.GetString(header), StringComparison.OrdinalIgnoreCase)}] " +
            $"identifiers_utf16=[{Scan(Encoding.Unicode.GetString(header), StringComparison.OrdinalIgnoreCase)}]");
        using var document = KdbxFile.Open(bytes, KdbxKey.Create(ProvenancePassword));
        Console.WriteLine($"public_custom_data={(document.PublicCustomData is { } custom ? custom.Length + " bytes" : "none")}");
        var meta = document.Metadata;
        foreach (var element in meta.Elements())
        {
            var value = element.HasElements ? $"<{element.Elements().Count()} children>" : element.Value;
            if (element.Name.LocalName is "CustomIcons") value = $"<{element.Elements().Count()} icons>";
            Console.WriteLine($"meta {element.Name.LocalName}={value}");
        }
        foreach (var item in meta.Element("CustomData")?.Elements("Item") ?? [])
            Console.WriteLine($"meta_custom_data {item.Element("Key")?.Value}={item.Element("Value")?.Value}");
        var groupKeys = document.RootGroup.DescendantsAndSelf("Group").SelectMany(group => group.Elements("CustomData").Elements("Item"))
            .Select(item => item.Element("Key")?.Value).Distinct();
        var entryKeys = document.RootGroup.Descendants("Entry").SelectMany(entry => entry.Elements("CustomData").Elements("Item"))
            .Select(item => item.Element("Key")?.Value).Distinct();
        var stringKeys = document.RootGroup.Descendants("Entry").SelectMany(entry => entry.Elements("String"))
            .Select(field => field.Element("Key")?.Value).Distinct();
        Console.WriteLine($"group_custom_data_keys=[{string.Join(",", groupKeys)}] entry_custom_data_keys=[{string.Join(",", entryKeys)}] " +
            $"entry_string_keys=[{string.Join(",", stringKeys)}]");
        // The whole authenticated XML as Sparta would write it, searched for identifiers (case-insensitive).
        var xml = document.Xml.ToString(SaveOptions.DisableFormatting);
        Console.WriteLine($"inner_xml_identifiers=[{Scan(xml, StringComparison.OrdinalIgnoreCase)}] " +
            $"windows_paths={Regex.IsMatch(xml, @"[A-Za-z]:\\|\\Users\\", RegexOptions.IgnoreCase)}");
        // Where each product name occurs: the enclosing element names only (synthetic fixtures; values are not printed).
        foreach (var name in new[] { "KeePassXC", "KeePass", "Sparta", "Strongbox" })
        {
            var places = document.Xml.Descendants().SelectMany(element =>
                    (element.Name.LocalName.Contains(name, StringComparison.OrdinalIgnoreCase) ? [$"<{element.Name.LocalName}>"] : Array.Empty<string>())
                    .Concat(!element.HasElements && element.Value.Contains(name, StringComparison.OrdinalIgnoreCase)
                        ? [ElementPath(element)] : []))
                .Distinct();
            Console.WriteLine($"occurrences {name}=[{string.Join(",", places)}]");
        }
        Console.WriteLine("entry_titles=[" + string.Join(",", document.RootGroup.Descendants("Entry")
            .Select(entry => entry.Elements("String").FirstOrDefault(field => field.Element("Key")?.Value == "Title")?.Element("Value")?.Value)) + "]");
        static string ElementPath(XElement element) => string.Join("/", element.AncestorsAndSelf().Reverse().Select(item => item.Name.LocalName));
    }
}
