using System.Globalization;
using System.Security.Cryptography;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task HistoricalHierarchy(string folder, string stateDirectory, KdbxKey key)
    {
        using var baseline = KdbxDocument.Create("Historical hierarchy", Quick);
        var left = AddGroup(baseline.RootGroup, "Left");
        var right = AddGroup(baseline.RootGroup, "Right");
        var moving = AddGroup(baseline.RootGroup, "Moving");
        var bin = AddGroup(baseline.RootGroup, "Recycle bin");
        var discarded = AddGroup(baseline.RootGroup, "Discarded");
        var original = Add(baseline, "Existing entry");
        var child = Add(baseline, "Child of discarded group");
        Move(baseline, child, discarded, group: false);
        baseline.Metadata.Add(new XElement("RecycleBinEnabled", "True"),
            new XElement("RecycleBinUUID", KdbxDocument.Pack(bin)));
        SetMetadata(baseline, "obsolete", "original value");
        var seed = Save(baseline, key);

        await Scenario("competing-moves", seed, l => Move(l, original, left, false),
            r => Move(r, original, right, false), refusal: "competing_substantive_changes");

        Guid addition = default;
        await Scenario("group-move-with-child-addition", seed, l => Move(l, moving, left, true), r =>
        {
            addition = Add(r, "New child");
            Move(r, addition, moving, false);
        }, m => Parent(m.FindGroup(moving)!) == left && Parent(m.FindEntry(addition)!) == moving);

        await Scenario("group-deletion-and-independent-move", seed, l => Move(l, moving, left, true),
            r => RemoveSubtree(r, discarded), m => Parent(m.FindGroup(moving)!) == left &&
                m.FindGroup(discarded) is null && m.FindEntry(child) is null &&
                TombstoneIds(m).SetEquals([discarded, child]));
        await Scenario("delete-versus-group-move", seed, l => Move(l, discarded, left, true),
            r => RemoveSubtree(r, discarded), refusal: "delete_versus_move");
        await Scenario("delete-parent-versus-incoming-entry", seed, l => RemoveSubtree(l, discarded),
            r => Move(r, original, discarded, false), refusal: "invalid_group_move");
        await Scenario("combined-parent-cycle", seed, l => Move(l, left, right, true),
            r => Move(r, right, left, true), refusal: "invalid_group_move");

        await Scenario("recycle-entry", seed, l => Add(l, "Independent"),
            r => Move(r, original, bin, false),
            m => Parent(m.FindEntry(original)!) == bin && TombstoneIds(m).Count == 0);
        using var recycled = KdbxFile.Open(seed.Bytes, key);
        Move(recycled, original, bin, false);
        await Scenario("restore-recycled-entry", Save(recycled, key), l => Add(l, "Independent"),
            r => Move(r, original, r.Identity, false),
            m => Parent(m.FindEntry(original)!) == m.Identity && TombstoneIds(m).Count == 0);

        var icon = Guid.NewGuid();
        var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jTioAAAAASUVORK5CYII=");
        var archivedBytes = new byte[] { 0, 0x1A, 0xFF };
        var activeBytes = new byte[] { 0, 0x43, 0x00, 0xFE };
        const string fileName = "archive-\u00e7.bin";
        await Scenario("move-with-metadata-and-history", seed, l =>
        {
            Move(l, original, left, false);
            l.Metadata.Element("CustomData")!.Elements().Remove();
        }, r =>
        {
            SetMetadata(r, "peer", "\u00e9l\u00e8ve");
            r.Metadata.SetElementValue("DatabaseName", "Peer database");
            r.FindGroup(left)!.SetElementValue("Tags", "peer-tag");
            r.Metadata.Add(new XElement("CustomIcons", new XElement("Icon",
                new XElement("UUID", KdbxDocument.Pack(icon)),
                new XElement("Data", Convert.ToBase64String(png)),
                new XElement("Name", "Fixture icon"), new XElement("LastModificationTime", KdbxDocument.Time(At)))));
            var entry = r.FindEntry(original)!;
            var old = new XElement(entry);
            KdbxDocument.SetField(old, "Notes", "Archived notes", false);
            AddBinary(r, old, fileName, archivedBytes);
            entry.SetElementValue("CustomIconUUID", KdbxDocument.Pack(icon));
            AddBinary(r, entry, fileName, activeBytes);
            entry.Add(new XElement("History", old));
        }, m =>
        {
            var entry = m.FindEntry(original)!;
            var historical = entry.Element("History")!.Elements("Entry").Single();
            return Parent(entry) == left && m.Name == "Peer database" &&
                m.FindGroup(left)?.Element("Tags")?.Value == "peer-tag" &&
                entry.Element("CustomIconUUID")?.Value == KdbxDocument.Pack(icon) &&
                Convert.FromBase64String(m.Metadata.Element("CustomIcons")!.Element("Icon")!.Element("Data")!.Value).AsSpan().SequenceEqual(png) &&
                m.Metadata.Element("CustomData")!.Elements("Item").Single().Element("Value")?.Value == "\u00e9l\u00e8ve" &&
                KdbxDocument.Field(historical, "Notes") == "Archived notes" &&
                BinaryMatches(m, entry, fileName, activeBytes) && BinaryMatches(m, historical, fileName, archivedBytes);
        });
        await Scenario("competing-custom-data", seed, l => SetMetadata(l, "obsolete", "local"),
            r => SetMetadata(r, "obsolete", "remote"), refusal: "competing_substantive_changes");
        await Scenario("divergent-history-settings", seed, l => l.Metadata.SetElementValue("HistoryMaxItems", 2),
            r => r.Metadata.SetElementValue("HistoryMaxItems", 3), refusal: "competing_substantive_changes");
        await Scenario("history-only-addition", seed, l => Add(l, "Independent"), r =>
        {
            var entry = r.FindEntry(original)!;
            entry.Add(new XElement("History", new XElement(entry)));
        }, m => m.FindEntry(original)?.Element("History")?.Elements("Entry").Count() == 1);
        await Scenario("conflicting-attachment-replacement", seed, l => AddBinary(l, l.FindEntry(original)!, fileName, activeBytes),
            r => AddBinary(r, r.FindEntry(original)!, fileName, archivedBytes), refusal: "competing_substantive_changes");

        Console.WriteLine("PASS historical hierarchy: 13 verified-ancestry cases covering moves, deletes, recycle, icons, metadata, attachment bytes and history.");

        async Task Scenario(string name, Snapshot common, Action<KdbxDocument> changeLocal,
            Action<KdbxDocument> changeRemote, Func<KdbxDocument, bool>? assertModel = null, string? refusal = null)
        {
            using var l = KdbxFile.Open(common.Bytes, key);
            using var r = KdbxFile.Open(common.Bytes, key);
            changeLocal(l);
            changeRemote(r);
            var before = Save(l, key);
            var peer = Save(r, key);
            var path = Path.Combine(folder, "historic-" + name + ".kdbx");
            File.WriteAllBytes(path, before.Bytes);
            using var vault = Vault.Open(path, Key(), default);
            using var server = new DavFixture(peer.Bytes);
            using var http = new HttpClient(server, disposeHandler: false);
            var state = new VerifiedBaseline(path, Remote, vault.Identity, stateDirectory, null);
            Require(state.Commit(common, common, WriteProtection.None, "synthetic"), name + " baseline");
            var result = await VaultSync.Run(vault, http, Remote, new(SyncMode.LocalOnly)
                { StateDirectory = stateDirectory }, default);
            Require(server.VaultReads == 1 && server.VaultAttempts == 0 && server.ProbeRequests == 0 &&
                state.Read()?.Encrypted.Hash == common.Hash, name + " no PUT/probe or baseline advancement");
            var installed = Vault.ReadFile(path);
            if (refusal is not null)
            {
                var recovery = new VaultRecovery(path, null);
                Require(result.Result == SyncResult.ReviewRequired && result.Review?.Cause == refusal &&
                    installed.Hash == before.Hash && recovery.ReadSnapshot(before.Hash) is not null &&
                    recovery.ReadSnapshot(peer.Hash) is not null,
                    $"{name} retains both inputs and refuses with {refusal} ({result.Result}/{result.Review?.Cause})");
                return;
            }
            using var reopened = KdbxFile.Open(installed.Bytes, key);
            Require(result.Result == SyncResult.MergedLocally && assertModel!(reopened) &&
                Reconciler.Equivalent(vault.Document, reopened),
                $"{name} preserves the expected encrypted model ({result.Result}/{result.Review?.Cause})");
        }
    }

    private static Guid AddGroup(XElement parent, string name)
    {
        var id = Guid.NewGuid();
        parent.Add(new XElement("Group", new XElement("UUID", KdbxDocument.Pack(id)), new XElement("Name", name),
            KdbxDocument.Times(At)));
        return id;
    }

    private static Guid Parent(XElement item) => KdbxDocument.Id(item.Parent!);

    private static void Move(KdbxDocument source, Guid id, Guid destination, bool group)
    {
        var node = (group ? source.FindGroup(id) : source.FindEntry(id))!;
        node.SetElementValue("PreviousParentGroup", KdbxDocument.Pack(Parent(node)));
        node.Element("Times")!.SetElementValue("LocationChanged", KdbxDocument.Time(At.AddMinutes(2)));
        node.Remove();
        source.FindGroup(destination)!.Add(node);
    }

    private static void RemoveSubtree(KdbxDocument source, Guid id)
    {
        var group = source.FindGroup(id)!;
        foreach (var item in group.DescendantsAndSelf().Where(n => n.Name == "Group" || n.Name == "Entry" && n.Parent?.Name == "Group"))
            source.DatabaseRoot.Element("DeletedObjects")!.Add(new XElement("DeletedObject",
                new XElement("UUID", KdbxDocument.Pack(KdbxDocument.Id(item))),
                new XElement("DeletionTime", KdbxDocument.Time(At.AddMinutes(10)))));
        group.Remove();
    }

    private static HashSet<Guid> TombstoneIds(KdbxDocument source) =>
        source.DatabaseRoot.Element("DeletedObjects")!.Elements("DeletedObject").Select(KdbxDocument.Id).ToHashSet();

    private static void SetMetadata(KdbxDocument source, string name, string value)
    {
        if (source.Metadata.Element("CustomData") is not { } custom)
        {
            custom = new XElement("CustomData");
            source.Metadata.Add(custom);
        }
        custom.Elements("Item").Where(item => item.Element("Key")?.Value == name).Remove();
        custom.Add(new XElement("Item", new XElement("Key", name), new XElement("Value", value)));
    }

    private static void AddBinary(KdbxDocument source, XElement entry, string name, byte[] bytes)
    {
        var index = source.Binaries.Count;
        // KDBX inner binary fields start with an encryption flag byte.
        source.Binaries.Add([0, .. bytes]);
        entry.Add(new XElement("Binary", new XElement("Key", name), new XElement("Value", new XAttribute("Ref", index))));
    }

    private static bool BinaryMatches(KdbxDocument source, XElement entry, string name, byte[] expected)
    {
        var field = entry.Elements("Binary").Single(n => n.Element("Key")?.Value == name);
        var reference = int.Parse(field.Element("Value")!.Attribute("Ref")!.Value, CultureInfo.InvariantCulture);
        var actual = source.Binaries[reference].AsSpan(1);
        return actual.SequenceEqual(expected) && SHA256.HashData(actual).AsSpan().SequenceEqual(SHA256.HashData(expected));
    }
}
