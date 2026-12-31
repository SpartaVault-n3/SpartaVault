using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    internal static void TemplateOracle(string file, bool verify)
    {
        using var key = KdbxKey.Create("Sparta interoperability synthetic");
        var id = Guid.Parse("f146345a-818b-42ac-a5dd-3c707f6ab1c6");
        var settings = KdbxSettings.Default with { MemoryBytes = 8 * 1024 * 1024, Rounds = 2 };
        if (!verify)
        {
            using var model = KdbxDocument.Create("Synthetic template exchange", settings);
            var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(id)), KdbxDocument.Times(At));
            model.RootGroup.Add(entry);
            KdbxDocument.SetField(entry, "Title", "Oracle synthetic entry", false);
            KdbxDocument.SetField(entry, "License Key", "synthetic-license", true);
            KdbxDocument.SetField(entry, "Product", "Synthetic product", false);
            KdbxDocument.SetField(entry, "Unknown peer field", "Synthetic extra data", true);
            EntryTemplates.SetTemplate(entry, EntryTemplate.SoftwareLicense);
            using var output = new FileStream(file, FileMode.CreateNew);
            output.Write(KdbxFile.Save(model, key));
            return;
        }

        using var received = KdbxFile.Open(File.ReadAllBytes(file), key);
        var reopened = received.FindEntry(id) ?? throw new InvalidDataException("Missing original UUID after peer save.");
        Require(received.Settings == settings && EntryTemplates.Detect(reopened) == EntryTemplate.SoftwareLicense &&
            KdbxDocument.Field(reopened, "License Key") == "synthetic-license" &&
            KdbxDocument.IsProtected(EntryTemplates.ValueElement(reopened, "License Key")!) &&
            KdbxDocument.Field(reopened, "Unknown peer field") == "Synthetic extra data" &&
            KdbxDocument.IsProtected(EntryTemplates.ValueElement(reopened, "Unknown peer field")!),
            "peer preserves template identity, settings, known and unrelated protected fields");
        Console.WriteLine("PASS peer resave preserves 0.9 template metadata, protected fields, UUID and encryption settings.");
    }
}
