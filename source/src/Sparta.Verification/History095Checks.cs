using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    internal static void History095Peer(string path, bool generate)
    {
        using var key = KdbxKey.Create("Sparta interoperability synthetic");
        if (generate)
        {
            using var seed = KdbxDocument.Create("Disposable 0.95 history interoperability", Quick);
            seed.Metadata.SetElementValue("HistoryMaxItems", "20");
            Add(seed, "Synthetic revision 00");
            Vault.SaveEncryptedCopy(path, Save(seed, key));
            return;
        }

        using (var vault = Vault.Open(path, KdbxKey.Create("Sparta interoperability synthetic"), default))
        {
            var entry = vault.Document.Entries().Single();
            Require(vault.Document.FindEntry(entry.Id)!.Element("History")!.Elements("Entry").Count() == 12,
                "KeePassXC produced twelve previous revisions before Sparta maintenance");
            vault.SetNotes(entry.Id, "", "Synthetic notes after importing peer history");
            vault.Save();
        }
        using var persisted = KdbxFile.Open(File.ReadAllBytes(path), key);
        var live = persisted.RootGroup.Elements("Entry").Single();
        Require(KdbxDocument.Field(live, "Title") == "Synthetic revision 12" &&
            live.Element("History")!.Elements("Entry").Select(revision => KdbxDocument.Field(revision, "Title"))
                .SequenceEqual(Enumerable.Range(3, 10).Select(i => $"Synthetic revision {i:D2}")),
            "Sparta retained the ten newest authentic KeePassXC revisions and the live entry");
        Console.WriteLine("PASS 0.95 real KeePassXC history: twelve peer revisions, ten retained in Sparta.");
    }

    private static void Check095LocalHistory()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-history-");
        try
        {
            var path = Path.Combine(directory.FullName, "synthetic.kdbx");
            using var seed = KdbxDocument.Create("History maintenance", Quick);
            var id = Add(seed, "History fixture");
            using var key = Key();
            Vault.SaveEncryptedCopy(path, Save(seed, key));
            using (var local = Vault.Open(path, Key(), default))
            {
                for (var n = 0; n <= 15; n++)
                {
                    var detail = KdbxDocument.Field(local.Document.FindEntry(id)!, "Notes");
                    local.SetNotes(id, detail, $"Synthetic note {n}");
                    local.Save();
                }
            }
            using var reopened = Vault.Open(path, Key(), default);
            var entry = reopened.Document.FindEntry(id)!;
            Require(entry.Element("History")!.Elements("Entry").Select(value => KdbxDocument.Field(value, "Notes"))
                .SequenceEqual(Enumerable.Range(5, 10).Select(n => $"Synthetic note {n}")) &&
                KdbxDocument.Field(entry, "Notes") == "Synthetic note 15", "the current entry is separate from ten newest previous revisions");
            reopened.RestoreHistory(id, 0);
            reopened.Save();
            entry = reopened.Document.FindEntry(id)!;
            Require(KdbxDocument.Field(entry, "Notes") == "Synthetic note 5" &&
                entry.Element("History")!.Elements("Entry").Any(item => KdbxDocument.Field(item, "Notes") == "Synthetic note 15"),
                "restoration adds the displaced current revision to history");
            const string preservedNotes = "Synthetic note after pruning\r\nIndented  \nThird line\rFourth line";
            reopened.Document.Metadata.SetElementValue("HistoryMaxSize", "0");
            reopened.SetNotes(id, "Synthetic note 5", preservedNotes);
            reopened.Save();
            entry = reopened.Document.FindEntry(id)!;
            Require(entry.Element("History") is null && KdbxDocument.Field(entry, "Notes") == preservedNotes,
                "a zero-byte size cap removes history while retaining the current entry");
        }
        finally { directory.Delete(recursive: true); }
        Console.WriteLine("PASS 0.95: newest ten local revisions, restored revision, strict size cap and live entry.");
    }
}
