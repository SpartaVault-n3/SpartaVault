using System.IO.Compression;
using System.Text;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // Targeted import regression (--import-100): the 1PUX import and the imported tag.
    internal static async Task Import100()
    {
        await Check095OnePuxImport();
        Check100ImportedTag();
    }

    // 1Password 1PUX import: synthetic export, parsed within limits, written into new vaults on the verified create path.
    private static async Task Check095OnePuxImport()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-1pux-");
        try
        {
            var created = DateTimeOffset.Parse("2025-01-02T03:04:05Z").ToUnixTimeSeconds();
            var updated = created + 3600;
            var data = """
            {"accounts":[{"attrs":{"accountName":"Synthetic account","uuid":"ACCOUNT"},"vaults":[
              {"attrs":{"uuid":"v1","name":"Personal","desc":"Synthetic personal vault","type":"P"},"items":[
                {"uuid":"i1","favIndex":1,"createdAt":CREATED,"updatedAt":UPDATED,"state":"active","categoryUuid":"001",
                 "overview":{"title":"Synthetic login","url":"https://example.test","urls":[{"label":"","url":"https://example.test"},{"label":"admin","url":"https://admin.example.test"}],"tags":["work","synthetic"]},
                 "details":{"loginFields":[{"value":"demo@example.test","name":"username","fieldType":"E","designation":"username"},
                                           {"value":"current-secret","name":"password","fieldType":"P","designation":"password"}],
                  "notesPlain":"Synthetic note","passwordHistory":[{"value":"old-secret","time":OLDTIME}],
                  "sections":[{"title":"Extra","name":"s1","fields":[
                    {"title":"PIN","id":"f1","value":{"concealed":"4321"}},
                    {"title":"Opened","id":"f2","value":{"date":CREATED}},
                    {"title":"Expiry","id":"f3","value":{"monthYear":202711}},
                    {"title":"Mail","id":"f4","value":{"email":{"email_address":"other@example.test"}}},
                    {"title":"Home","id":"f5","value":{"address":{"street":"1 Test Way","city":"Testville","zip":"00000","state":"","country":"tt"}}},
                    {"title":"one-time password","id":"f6","value":{"totp":"JBSWY3DPEHPK3PXP"}},
                    {"title":"Linked","id":"f7","value":{"reference":"i2"}},
                    {"title":"Scan","id":"f8","value":{"file":{"fileName":"scan.txt","documentId":"doc1","decryptedSize":9}}}]}]}},
                {"uuid":"i2","favIndex":0,"createdAt":CREATED,"updatedAt":CREATED,"state":"archived","categoryUuid":"003",
                 "overview":{"title":"Old note"},"details":{"notesPlain":"Archived synthetic note"}}]},
              {"attrs":{"uuid":"v2","name":"Shared","desc":"","type":"E"},"items":[
                {"uuid":"i3","favIndex":0,"createdAt":CREATED,"updatedAt":CREATED,"state":"active","categoryUuid":"002",
                 "overview":{"title":"Synthetic card"},"details":{"sections":[{"title":"","name":"s","fields":[
                   {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111111111111111"}}]}]}}]}]}]}
            """.Replace("OLDTIME", (created + 60).ToString()).Replace("CREATED", created.ToString()).Replace("UPDATED", updated.ToString());
            byte[] Pux(Action<ZipArchive>? extra = null, bool withFile = true, bool withData = true)
            {
                using var buffer = new MemoryStream();
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
                {
                    void Put(string name, byte[] bytes) { using var s = zip.CreateEntry(name).Open(); s.Write(bytes); }
                    Put("export.attributes", Encoding.UTF8.GetBytes("""{"version":3,"description":"1Password Unencrypted Export","createdAt":1}"""));
                    if (withData) Put("export.data", Encoding.UTF8.GetBytes(data));
                    if (withFile) Put("files/doc1__scan.txt", Encoding.UTF8.GetBytes("synthetic"));
                    extra?.Invoke(zip);
                }
                return buffer.ToArray();
            }

            var vaults = OnePux.Read(new MemoryStream(Pux()));
            var login = vaults[0].Items[0];
            Require(vaults.Count == 2 && vaults[0] is { Name: "Personal", Description: "Synthetic personal vault", Account: "Synthetic account" } &&
                vaults[0].Items.Count == 2 && vaults[0].ArchivedItems == 1 && vaults[1].Items.Single().Category == "Credit Card" &&
                login is { Title: "Synthetic login", UserName: "demo@example.test", Password: "current-secret", Url: "https://example.test", Favorite: true, Archived: false } &&
                login.Otp == "otpauth://totp/Synthetic%20login?secret=JBSWY3DPEHPK3PXP" &&
                login.Tags.SequenceEqual(["work", "synthetic"]) && login.PasswordHistory.Single().Password == "old-secret" &&
                login.Attachments.Single() is { Name: "scan.txt" } scan && Encoding.UTF8.GetString(scan.Data) == "synthetic" &&
                login.Fields.Single(f => f.Name == "Extra - PIN") is { Value: "4321", Protected: true } &&
                login.Fields.Single(f => f.Name == "Extra - Expiry").Value == "2027-11" &&
                login.Fields.Single(f => f.Name == "Extra - Mail").Value == "other@example.test" &&
                login.Fields.Single(f => f.Name == "Extra - Opened").Value == "2025-01-02" &&
                login.Fields.Single(f => f.Name == "Extra - Home").Value.Contains("Testville", StringComparison.Ordinal) &&
                login.Fields.Single(f => f.Name == "URL - admin").Value == "https://admin.example.test" &&
                !login.Fields.Any(f => f.Name.Contains("Linked", StringComparison.Ordinal)) &&
                vaults[1].Items.Single().Fields.Single() is { Name: "number", Protected: true },
                "1PUX: vaults, login fields, sections, TOTP, history, attachment, archive and category are read");

            void Refused(byte[] bytes, string label)
            {
                try { OnePux.Read(new MemoryStream(bytes)); throw new InvalidOperationException("Core regression: " + label); }
                catch (ImportFormatException) { }
            }
            Refused(Encoding.UTF8.GetBytes("not a zip"), "1PUX: a non-ZIP file is refused");
            Refused(Pux(withFile: false), "1PUX: a missing attachment is refused");
            Refused(Pux(withData: false), "1PUX: missing export.data is refused");
            data = data.Replace("\"scan.txt\",\"documentId\":\"doc1\"", "\"big.bin\",\"documentId\":\"doc2\"");
            Refused(Pux(zip => { using var s = zip.CreateEntry("files/doc2__big.bin").Open(); s.Write(new byte[OnePux.MaxAttachmentBytes + 1]); }),
                "1PUX: an attachment beyond 16 MB is refused");
            data = data.Replace("\"big.bin\",\"documentId\":\"doc2\"", "\"scan.txt\",\"documentId\":\"doc1\"");

            // One KDBX per 1Password vault, and one KDBX with a group per vault, both through the verified create path.
            await using var session = new VaultSession();
            var perVault = Path.Combine(directory.FullName, "Personal.kdbx");
            await session.CreateImportedAsync(perVault, "Personal", "synthetic password", null, true, [vaults[0]], groupPerVault: false);
            var combined = Path.Combine(directory.FullName, "All.kdbx");
            await session.CreateImportedAsync(combined, "All", "synthetic password", null, true, vaults, groupPerVault: true);
            using (var key = KdbxKey.Create("synthetic password"))
            {
                using var reopened = KdbxFile.Open(File.ReadAllBytes(perVault), key, default);
                var entry = reopened.RootGroup.Elements("Entry").Single();
                Require(KdbxDocument.Field(entry, "Title") == "Synthetic login" && KdbxDocument.Field(entry, "Password") == "current-secret" &&
                    KdbxDocument.Field(entry, "otp").StartsWith("otpauth://totp/", StringComparison.Ordinal) &&
                    (string?)entry.Element("Tags") == "work;synthetic;imported;Favorite" &&
                    entry.Element("History")!.Elements("Entry").Single() is var old && KdbxDocument.Field(old, "Password") == "old-secret" &&
                    entry.Elements("Binary").Single().Element("Key")!.Value == "scan.txt" && reopened.Binaries.Count == 1 &&
                    KdbxDocument.Field(reopened.RootGroup.Elements("Group").Single(g => (string?)g.Element("Name") == "Archive")
                        .Elements("Entry").Single(), "Notes") == "Archived synthetic note",
                    "1PUX: one KDBX per vault keeps fields, TOTP, favourite, history, attachment and archive after encrypted reopening");
                using var all = KdbxFile.Open(File.ReadAllBytes(combined), key, default);
                var groups = all.RootGroup.Elements("Group").Select(g => (string?)g.Element("Name")).ToArray();
                Require(groups.Contains("Personal") && groups.Contains("Shared") && all.Entries().Count == 3,
                    "1PUX: one KDBX with a group per vault holds every item");
            }
            // 1.0.0: imported entries are found by the imported tag, through the session's search (title, user name,
            // website and tags) and by the tag itself as the Tags collection splits it. 1.1 (A1): All entries leaves
            // out the archived item, which the Archive group lists, marked as archived.
            var found = await session.SearchAsync("imported");
            var everything = await session.SearchAsync();
            var archiveGroup = (await session.GroupsAsync()).Single(group => group.IsArchive);
            var archived = await session.SearchAsync("imported", archiveGroup.Id);
            Require(found.Count == 2 && everything.Count == 2 && found.All(item => !item.Archived) &&
                    archived.Count == 1 && archived.Single().Archived && archived.Single().Title == "Old note" &&
                    found.Concat(archived).All(item =>
                    item.Tags.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                        .Contains("imported", StringComparer.OrdinalIgnoreCase)),
                $"1PUX: every imported entry is found by the imported tag ({found.Count} of {everything.Count} in All entries, " +
                $"{archived.Count} in Archive)");
            Require((await session.DetailsAsync(archived.Single().Id)).Summary.Archived,
                "1PUX: an archived import shows as archived when opened");
            foreach (var vault in vaults) vault.Clear();
        }
        finally { directory.Delete(recursive: true); }
    }
}
