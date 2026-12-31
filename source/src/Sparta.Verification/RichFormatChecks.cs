using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private const string RichPassword = "Increment A synthetic only";
    private static readonly byte[] RichKey = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
    private static readonly Guid RichEntry = new("01a70670-20a8-4f73-9617-cc4bbeb0ea91");
    private static readonly Guid RichGroup = new("1da6a089-c4cb-45ba-80b3-ed8594ab9964");
    private static readonly Guid RichDeleted = new("601a3028-6d39-41c6-8abf-7ae33bc135d9");
    private static readonly Guid RichIcon = new("84c36b94-dfd4-4be3-bc27-2110faec3d5b");
    private static readonly byte[] RichPng = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jTioAAAAASUVORK5CYII=");
    private static readonly byte[] CurrentBinary = [0x00, 0xA7, 0xFF];
    private const string Attachment = "pi\u00e8ce.bin";
    private const string TotpUri = "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP";

    private sealed record RichCase(string Label, uint Version, KdbxSettings Settings, bool Password, bool KeyFile);
    private static readonly RichCase[] RichCases =
    [
        new("password-40", 0x40000, new(KdbxCipher.ChaCha20, KdbxDerivation.Aes, true, 32), true, false),
        new("composite-41", 0x40001, new(KdbxCipher.Aes256, KdbxDerivation.Argon2d, false, 2, 1024 * 1024, 2, 0x13), true, true),
        new("key-only-41", 0x40001, new(KdbxCipher.Aes256, KdbxDerivation.Argon2id, true, 2, 1024 * 1024, 2, 0x13), false, true)
    ];

    internal static void RichOracle(string directory, bool verifyPeer)
    {
        foreach (var fixture in RichCases)
        {
            using var key = KdbxKey.Create(RichPassword, fixture.Password, fixture.KeyFile ? RichKey : []);
            var path = Path.Combine(directory, (verifyPeer ? "peer-" : "") + fixture.Label + ".kdbx");
            if (!verifyPeer)
            {
                using var original = CreateRich(fixture);
                var encrypted = KdbxFile.Save(original, key);
                using var reopened = KdbxFile.Open(encrypted, key);
                Require(Reconciler.Equivalent(original, reopened), fixture.Label + " approved complete model and settings");
                AssertRich(reopened, fixture.Label);
                File.WriteAllBytes(path, encrypted);
                using var wrong = KdbxKey.Create("wrong synthetic password", fixture.Password, fixture.KeyFile ? new byte[32] : []);
                try
                {
                    using var accepted = KdbxFile.Open(encrypted, wrong);
                    throw new InvalidOperationException("Wrong credentials accepted: " + fixture.Label);
                }
                catch (KdbxAuthenticationException) { }
            }
            else
            {
                using var peer = KdbxFile.Open(File.ReadAllBytes(path), key);
                Require(peer.Settings == fixture.Settings, fixture.Label + " peer retained cipher, KDF and compression");
                AssertRich(peer, fixture.Label + " peer output");
            }
        }
        Console.WriteLine(verifyPeer
            ? "PASS re-opened three independently saved fixtures with exact protected values, current and archived attachment hashes, UUIDs, icon and metadata."
            : "PASS rich 4.0/4.1 fixtures: three credential modes, all three KDFs, both ciphers, both compression modes and wrong-credential rejections.");
    }

    private static KdbxDocument CreateRich(RichCase fixture)
    {
        using var template = KdbxDocument.Create("Increment A matrix", fixture.Settings);
        var model = new KdbxDocument(fixture.Version, fixture.Settings, 3, null, new XDocument(template.Xml), []) { CanWrite = true };
        var bin = AddGroup(model.RootGroup, "Recycle bin");
        model.Metadata.Add(new XElement("RecycleBinEnabled", "True"),
            new XElement("RecycleBinUUID", KdbxDocument.Pack(bin)),
            new XElement("RecycleBinChanged", KdbxDocument.Time(At)));
        SetMetadata(model, "fixture-settings", "metadata-value");
        model.Metadata.Add(new XElement("CustomIcons", new XElement("Icon",
            new XElement("UUID", KdbxDocument.Pack(RichIcon)),
            new XElement("Data", Convert.ToBase64String(RichPng)))));
        var parent = AddGroup(model.RootGroup, "Parent");
        var nested = model.FindGroup(AddGroup(model.FindGroup(parent)!, "Nested-\u03bb"))!;
        nested.SetElementValue("UUID", KdbxDocument.Pack(RichGroup));
        var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(RichEntry)),
            new XElement("CustomIconUUID", KdbxDocument.Pack(RichIcon)), new XElement("Tags", "one;two"), KdbxDocument.Times(At));
        nested.Add(entry);
        KdbxDocument.SetField(entry, "Title", "Synthetic-\u00e9-\u03bb", false);
        KdbxDocument.SetField(entry, "UserName", "synthetic", false);
        KdbxDocument.SetField(entry, "URL", "https://fixture.invalid/example", false);
        KdbxDocument.SetField(entry, "Notes", "Unicode \u03bb\nSecond line", false);
        KdbxDocument.SetField(entry, "Password", "Synthetic secret with spaces  ", true);
        KdbxDocument.SetField(entry, "Protected custom", "Synthetic-\u00e9-private", true);
        KdbxDocument.SetField(entry, "otp", TotpUri, true);
        var archived = new XElement(entry);
        archived.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddDays(-1)));
        KdbxDocument.SetField(archived, "Notes", "Historical revision", false);
        AddBinary(model, archived, Attachment, [42, 24]);
        AddBinary(model, entry, Attachment, CurrentBinary);
        AddBinary(model, entry, "empty.dat", []);
        entry.Add(new XElement("History", archived));
        model.DatabaseRoot.Element("DeletedObjects")!.Add(new XElement("DeletedObject",
            new XElement("UUID", KdbxDocument.Pack(RichDeleted)),
            new XElement("DeletionTime", KdbxDocument.Time(At.AddDays(1)))));
        return model;
    }

    private static void AssertRich(KdbxDocument model, string label)
    {
        var active = model.FindEntry(RichEntry)!;
        var history = active.Element("History")!.Elements("Entry").Single();
        Require(model.CanWrite && Parent(active) == RichGroup && model.FindGroup(RichGroup)?.Parent?.Element("Name")?.Value == "Parent" &&
            KdbxDocument.Id(history) == RichEntry && (string?)active.Element("Tags") == "one;two" &&
            KdbxDocument.Field(active, "Title") == "Synthetic-\u00e9-\u03bb" && KdbxDocument.Field(active, "UserName") == "synthetic" &&
            KdbxDocument.Field(active, "Password") == "Synthetic secret with spaces  " &&
            KdbxDocument.Field(active, "Protected custom") == "Synthetic-\u00e9-private" &&
            active.Elements("String").Any(field => field.Element("Key")?.Value == "Protected custom" &&
                KdbxDocument.IsProtected(field.Element("Value")!)) &&
            KdbxDocument.Field(active, "Notes") == "Unicode \u03bb\nSecond line" &&
            KdbxDocument.Field(active, "URL") == "https://fixture.invalid/example" &&
            KdbxDocument.Field(active, "otp") == TotpUri && KdbxDocument.Field(history, "Notes") == "Historical revision" &&
            BinaryMatches(model, active, Attachment, CurrentBinary) && BinaryMatches(model, active, "empty.dat", []) &&
            BinaryMatches(model, history, Attachment, [42, 24]) && TombstoneIds(model).SetEquals([RichDeleted]) &&
            KdbxDocument.ParseId(model.Metadata.Element("RecycleBinUUID")?.Value) is var bin &&
            model.FindGroup(bin)?.Element("Name")?.Value == "Recycle bin" &&
            model.Metadata.Element("RecycleBinEnabled")?.Value == "True" &&
            model.Metadata.Element("CustomData")?.Elements("Item").Any(item =>
                item.Element("Key")?.Value == "fixture-settings" && item.Element("Value")?.Value == "metadata-value") == true &&
            active.Element("CustomIconUUID")?.Value == KdbxDocument.Pack(RichIcon) &&
            Convert.FromBase64String(model.Metadata.Element("CustomIcons")!.Element("Icon")!.Element("Data")!.Value).AsSpan().SequenceEqual(RichPng),
            label + " independently expected identity, fields, icon, recycle, history and binary payloads");
    }

    private static void VerifyAttachmentRestoration(string folder)
    {
        var fixture = RichCases[0];
        using var model = CreateRich(fixture);
        using var key = KdbxKey.Create(RichPassword);
        var path = Path.Combine(folder, "attachment-history.kdbx");
        File.WriteAllBytes(path, KdbxFile.Save(model, key));
        Guid duplicate;
        using (var vault = Vault.Open(path, KdbxKey.Create(RichPassword), default))
        {
            duplicate = vault.Duplicate(RichEntry);
            vault.RenameAttachment(RichEntry, Attachment, "renamed.bin");
            vault.RemoveAttachment(RichEntry, "renamed.bin");
            vault.Save();
        }
        using (var vault = Vault.Open(path, KdbxKey.Create(RichPassword), default))
        {
            var active = vault.Document.FindEntry(RichEntry)!;
            var history = active.Element("History")!.Elements("Entry").ToArray();
            Require(!active.Elements("Binary").Any(n => n.Element("Key")?.Value == Attachment) &&
                BinaryMatches(vault.Document, active, "empty.dat", []) &&
                BinaryMatches(vault.Document, vault.Document.FindEntry(duplicate)!, Attachment, CurrentBinary) &&
                BinaryMatches(vault.Document, history[0], Attachment, [42, 24]) &&
                BinaryMatches(vault.Document, history[1], Attachment, CurrentBinary) &&
                BinaryMatches(vault.Document, history[2], "renamed.bin", CurrentBinary),
                "current removal retains empty and shared binary references plus distinct history");
            vault.RestoreHistory(RichEntry, 0);
            vault.Save();
        }
        using var reopened = KdbxFile.Open(File.ReadAllBytes(path), key);
        var restored = reopened.FindEntry(RichEntry)!;
        Require(BinaryMatches(reopened, restored, Attachment, [42, 24]) &&
            BinaryMatches(reopened, reopened.FindEntry(duplicate)!, Attachment, CurrentBinary) &&
            Parent(restored) == RichGroup && KdbxDocument.Field(restored, "Notes") == "Historical revision",
            "history restore keeps exact bytes, independent duplicate, and parent across reopen");
        Console.WriteLine("PASS attachment history: deletion, duplication, rename and encrypted history restoration preserve exact bytes and hashes.");
    }
}
