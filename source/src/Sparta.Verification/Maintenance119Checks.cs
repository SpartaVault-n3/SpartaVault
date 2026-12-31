using System.IO.Compression;
using System.Text;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;
using ClearingStream = Sparta.Kdbx.ClearingMemoryStream;

// Sparta Vault 1.1.9: hardening found by the security review (docs/SECURITY-REVIEW-119.md). Synthetic data only, no network.
internal static partial class CoreChecks
{
    internal static void Maintenance119()
    {
        Check119ClearingStream();
        Console.WriteLine("PASS 1.1.9: decrypted data leaves no copy in replaced or disposed stream buffers, and the limit holds.");
        Check119HashNames();
        Console.WriteLine("PASS 1.1.9: only 64 upper-case hexadecimal digits are accepted as a hash or file name.");
        Check119OnePuxNumbers();
        Console.WriteLine("PASS 1.1.9: unexpected numbers in a 1PUX file are left out or refused, never an unhandled error.");
        Check119OnePuxDamaged();
        Console.WriteLine("PASS 1.1.9: a 1PUX or CSV ZIP damaged at any byte is refused as a damaged file or read correctly.");
        Check119OnePuxAttachments();
        Console.WriteLine("PASS 1.1.9: attachments are found by name, then by document id, without searching the archive each time.");
        SessionLock119();
        Console.WriteLine("PASS 1.1.9: the Windows lock counts as protection only when Windows accepted both steps; a refusal is reported, retried and logged.");
        Check119HomeBackground();
        Console.WriteLine("PASS 1.1.9: the locked screen background is saved on its own, defaults for older settings, and refuses unknown values.");
    }

    private static void Check119ClearingStream()
    {
        static Exception Exceeded() => new InvalidDataException("limit");
        var secret = Encoding.UTF8.GetBytes("synthetic secret ");
        var arrays = new List<byte[]>();
        var stream = new ClearingStream(4096, Exceeded);
        while (stream.Length + secret.Length + 1 <= 4096)
        {
            if (stream.Length % 2 == 0) stream.Write(secret.AsSpan()); else stream.Write(secret, 0, secret.Length);
            stream.WriteByte((byte)'!');
            if (!arrays.Contains(stream.GetBuffer())) arrays.Add(stream.GetBuffer());
        }
        var text = Encoding.UTF8.GetString(stream.ToArray());
        Require(arrays.Count > 3 && text.Length == stream.Length && text.Replace("synthetic secret !", "") == "", "1.1.9: contents survive growth");
        Require(arrays.SkipLast(1).All(array => array.All(value => value == 0)), "1.1.9: replaced buffers are cleared");
        var length = stream.Length;
        foreach (var write in new Action[] { () => stream.Write(new byte[4096], 0, 4096), () => stream.Write(new byte[4096].AsSpan()), () => stream.SetLength(4097) })
        {
            try { write(); Require(false, "1.1.9: the limit is enforced"); }
            catch (InvalidDataException) { Require(stream.Length == length, "1.1.9: a refused write stores nothing"); }
        }
        // Overwriting inside the stream does not extend it.
        stream.Position = 1;
        stream.Write("XY"u8);
        Require(stream.Length == length && stream.Position == 3 && stream.GetBuffer()[1] == 'X', "1.1.9: overwrite in place");
        stream.Dispose();
        Require(arrays[^1].All(value => value == 0), "1.1.9: the last buffer is cleared on disposal");
    }

    private static void Check119HomeBackground()
    {
        var folder = Directory.CreateTempSubdirectory("sparta-119-");
        try
        {
            var file = Path.Combine(folder.FullName, "settings.json");
            var store = new ProfileStore(file);
            for (var choice = 0; choice < VaultPreferences.HomeBackgroundCount; choice++)
            {
                store.SavePreferences(new() { TitleBackdrop = 3, HomeBackground = choice });
                var read = new ProfileStore(file).Preferences();
                Require(read.HomeBackground == choice && read.TitleBackdrop == 3, "1.1.9: background and title bar are independent");
            }
            foreach (var bad in new[] { -1, VaultPreferences.HomeBackgroundCount })
            {
                try { store.SavePreferences(new() { HomeBackground = bad }); Require(false, "1.1.9: unknown background refused"); }
                catch (ArgumentException) { }
            }
            // Settings written by 1.1.8 have no such value.
            var older = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file))!;
            var stored = older.AsObject().Single(item => item.Key.Equals("Preferences", StringComparison.OrdinalIgnoreCase)).Value!.AsObject();
            Require(stored.Remove(stored.Single(item => item.Key.Equals("HomeBackground", StringComparison.OrdinalIgnoreCase)).Key), "1.1.9: stored background");
            File.WriteAllText(file, older.ToJsonString());
            var upgraded = new ProfileStore(file).Preferences();
            Require(upgraded.HomeBackground == 1 && upgraded.TitleBackdrop == 3, "1.1.9: older settings get the default background");
        }
        finally { folder.Delete(true); }
    }

    private static void Check119HashNames()
    {
        var hash = new string('A', 64);
        Require(VerifiedBaseline.ValidHash(hash) && VerifiedBaseline.ValidHash("0123456789ABCDEF" + new string('0', 48)), "1.1.9: valid hash");
        foreach (var bad in new[] { null, "", hash + "\n", hash[1..], hash + "A", hash[1..] + "a", hash[1..] + "G", @"..\" + hash[3..], hash[1..] + "Ａ" })
            Require(!VerifiedBaseline.ValidHash(bad), "1.1.9: invalid hash refused");
    }

    private static byte[] Pux119(string details, string version = "3", params (string Name, string Text)[] files)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Put(string name, string text) { using var s = zip.CreateEntry(name).Open(); s.Write(Encoding.UTF8.GetBytes(text)); }
            Put("export.attributes", $$"""{"version":{{version}}}""");
            Put("export.data", """{"accounts":[{"attrs":{},"vaults":[{"attrs":{"name":"V"},"items":[{"favIndex":1.5,"createdAt":1e40,"updatedAt":2.5,"overview":{"title":"Item"},"details":DETAILS}]}]}]}""".Replace("DETAILS", details));
            foreach (var (name, text) in files) Put(name, text);
        }
        return buffer.ToArray();
    }

    private static string Section119(string fields) => """{"sections":[{"title":"","fields":[@]}]}""".Replace("@", fields);

    private static void Check119OnePuxNumbers()
    {
        var item = OnePux.Read(new MemoryStream(Pux119(Section119("""
            {"title":"a","value":{"date":1.5}},{"title":"b","value":{"date":9223372036854775807}},{"title":"c","value":{"date":1e300}},
            {"title":"d","value":{"monthYear":1e300}},{"title":"e","value":{"monthYear":0.5}},{"title":"f","value":{"date":1735787045}}
            """)))).Single().Items.Single();
        Require(item is { Favorite: false, Created: null, Modified: null } && item.Fields.Single() is { Name: "f", Value: "2025-01-02" }, "1.1.9: unusual 1PUX numbers");
        foreach (var version in new[] { "2", "3.5", "1e40", "99999999999" })
            try { OnePux.Read(new MemoryStream(Pux119("{}", version: version))); Require(false, "1.1.9: 1PUX version refused"); }
            catch (ImportFormatException) { }
    }

    private static void Check119OnePuxDamaged()
    {
        using var safari = new MemoryStream();
        using (var zip = new ZipArchive(safari, ZipArchiveMode.Create, leaveOpen: true))
        using (var entry = zip.CreateEntry("Passwords.csv").Open())
            entry.Write("Title,URL,Username,Password,Notes,OTPAuth\r\nSynthetic,https://example.test,demo,synthetic,,\r\n"u8);
        var folder = Folder118("damaged");
        try
        {
            var path = Path.Combine(folder, "synthetic.zip");
            foreach (var (bytes, read) in new (byte[], Action<byte[]>)[]
            {
                (Pux119("""{"notesPlain":"synthetic"}"""), data => OnePux.Read(new MemoryStream(data))),
                (safari.ToArray(), data => { File.WriteAllBytes(path, data); Csv.Read(path); })
            })
            {
                read(bytes);
                for (var index = 0; index < bytes.Length; index++)
                {
                    var damaged = bytes.ToArray();
                    damaged[index] ^= 0xFF;
                    // Damage can also leave a readable file (a date or an unused field); any other exception fails the check.
                    try { read(damaged); } catch (ImportFormatException) { }
                }
                for (var length = 0; length < bytes.Length; length += 7)
                    try { read(bytes[..length]); } catch (ImportFormatException) { }
            }
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static void Check119OnePuxAttachments()
    {
        static string File119(string id, string name) =>
            """{"title":"@","value":{"file":{"fileName":"NAME","documentId":"@"}}}""".Replace("@", id).Replace("NAME", name);
        var item = OnePux.Read(new MemoryStream(Pux119(Section119(File119("one", "a.txt") + "," + File119("two", "renamed.txt") + "," + File119("one", @"..\\..\\b.txt")),
            files: [("files/one__a.txt", "first"), ("files/one__b.txt", "second"), ("files/two__c.txt", "third")]))).Single().Items.Single();
        Require(item.Attachments.Select(attachment => (attachment.Name, Encoding.UTF8.GetString(attachment.Data)))
            .SequenceEqual([("a.txt", "first"), ("renamed.txt", "third"), ("b.txt", "first")]), "1.1.9: attachment lookup and safe names");
        try { OnePux.Read(new MemoryStream(Pux119(Section119(File119("three", "a.txt")), files: [("files/one__a.txt", "first")]))); Require(false, "1.1.9: missing attachment"); }
        catch (ImportFormatException) { }
    }
}
