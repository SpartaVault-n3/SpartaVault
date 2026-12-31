using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // D-095-04: a fetched website icon is saved into the entry as a KDBX custom icon through the ordinary edit path.
    private static void Check095WebsiteIcons()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-icons-");
        try
        {
            var path = Path.Combine(directory.FullName, "synthetic.kdbx");
            using var seed = KdbxDocument.Create("Website icon fixture", Quick);
            var first = Add(seed, "Icon fixture A");
            var second = Add(seed, "Icon fixture B");
            var owned = Add(seed, "Icon fixture with its own icon");
            var preset = KdbxDocument.Pack(Guid.NewGuid());
            seed.FindEntry(owned)!.Element("UUID")!.AddAfterSelf(new XElement("CustomIconUUID", preset));
            using var key = Key();
            Vault.SaveEncryptedCopy(path, Save(seed, key));

            // A minimal valid 1x1 PNG (synthetic).
            byte[] png = Convert.FromBase64String(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
            using (var vault = Vault.Open(path, Key(), default))
            {
                Require(vault.SetWebsiteIcon(first, png) && vault.SetWebsiteIcon(second, png) && !vault.SetWebsiteIcon(owned, png),
                    "an icon is set on entries without one and an entry's own custom icon is kept");
                var refused = false;
                try { vault.SetWebsiteIcon(first, [1, 2, 3]); }
                catch (PilotFailure) { refused = true; }
                Require(refused, "a non-PNG website icon is refused");
                vault.Save();
            }
            using var reopened = Vault.Open(path, Key(), default);
            var icons = reopened.Document.Metadata.Element("CustomIcons")!.Elements("Icon").ToArray();
            var a = reopened.Document.FindEntry(first)!;
            var b = reopened.Document.FindEntry(second)!;
            Require(icons.Length == 1 && (string?)icons[0].Element("Data") == Convert.ToBase64String(png) &&
                (string?)a.Element("CustomIconUUID") == (string?)icons[0].Element("UUID") &&
                (string?)b.Element("CustomIconUUID") == (string?)icons[0].Element("UUID"),
                "identical icons share one CustomIcons record and survive encrypted reopening");
            Require(a.Element("History")!.Elements("Entry").Count() == 1 && a.Element("History")!.Elements("Entry").Single().Element("CustomIconUUID") is null,
                "setting the icon keeps the previous revision in entry history");
            Require((string?)reopened.Document.FindEntry(owned)!.Element("CustomIconUUID") == preset &&
                reopened.Document.FindEntry(owned)!.Element("History") is null, "an entry with its own icon is untouched");
            Console.WriteLine("PASS 0.95 website icons: saved as shared KDBX custom icons with history, own icons kept, non-PNG refused.");
        }
        finally { directory.Delete(true); }
    }
}
