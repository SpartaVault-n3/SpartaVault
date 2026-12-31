using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // UX-095-13: Entry History reports only real changes. An absent field equals an empty one, ordinary text ignores
    // surrounding spaces and line-ending style, tags compare as a set, and secrets still compare exactly.
    private static void Check095EntryHistoryChanges()
    {
        var folder = Directory.CreateTempSubdirectory("Sparta-history-095-");
        try
        {
            using var seed = KdbxDocument.Create("Disposable history comparison", Quick);
            using var key = Key();
            var path = Path.Combine(folder.FullName, "history.kdbx");
            Vault.SaveEncryptedCopy(path, Save(seed, key));
            using var vault = Vault.Open(path, Key(), default);
            var id = vault.SetEntry(new(null, seed.Identity, "History entry", "tester", "", "First line\nSecond line", "Synthetic secret"));
            var entry = vault.Document.FindEntry(id)!;
            SetTags(entry, "alpha; beta");

            IReadOnlyList<string> ChangedAgainst(Action<XElement> shapeRevision)
            {
                entry.Element("History")?.Remove();
                var revision = new XElement(entry);
                revision.Element("History")?.Remove();
                shapeRevision(revision);
                entry.Add(new XElement("History", revision));
                return vault.RevisionDetails(id).Single().ChangedFields;
            }

            Require(ChangedAgainst(_ => { }).Count == 0, "an identical revision has no changed fields");
            Require(ChangedAgainst(revision => KdbxDocument.SetField(revision, "Password", "Synthetic secret", protect: true)).Count == 0,
                "a password sealed again with the same value is unchanged");
            Require(ChangedAgainst(revision =>
            {
                // The revision lacks fields the current entry holds empty, and differs only in spacing, line endings and tag order.
                SetField(revision, "URL", null);
                SetField(entry, "URL", "");
                SetField(revision, "Title", "  History entry ");
                SetField(revision, "Notes", "First line\r\nSecond line\r\n");
                SetTags(revision, "beta,alpha, alpha");
            }).Count == 0, "absent versus empty, surrounding spaces, line endings and tag order are not changes");
            Require(ChangedAgainst(revision =>
            {
                SetField(revision, "Notes", "Edited note");
                KdbxDocument.SetField(revision, "Password", "Synthetic secret ", protect: true);
                SetTags(revision, "alpha");
            }).Order(StringComparer.Ordinal).SequenceEqual(["Notes", "Password", "Tags"]),
                "real text, tag and exact secret changes are still reported");
            Console.WriteLine("PASS 0.95 UX-095-13: Entry History ignores absent-versus-empty, spacing, line endings and tag order.");
        }
        finally { folder.Delete(recursive: true); }

        static void SetField(XElement target, string name, string? value)
        {
            var field = target.Elements("String").FirstOrDefault(item => item.Element("Key")?.Value == name);
            if (value is null) { field?.Remove(); return; }
            if (field is null) target.Add(field = new XElement("String", new XElement("Key", name), new XElement("Value")));
            field.Element("Value")!.Value = value;
        }

        static void SetTags(XElement target, string tags)
        {
            if (target.Element("Tags") is { } existing) existing.Value = tags;
            else target.Add(new XElement("Tags", tags));
        }
    }
}
