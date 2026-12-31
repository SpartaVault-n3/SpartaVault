using System.Net.Http;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.1.9: an entry that holds the same older version twice made every synchronization of an edited vault stop with
// candidate_lost_current_value_or_history (Product Owner, December 22, 2026). Synthetic vaults, no network.
internal static partial class CoreChecks
{
    private static async Task RepeatedHistory119()
    {
        var folder = Folder119("repeated");
        try
        {
            using var seed = KdbxDocument.Create("Disposable repeated history", Quick);
            var (repeating, other) = (Add(seed, "Synthetic repeating"), Add(seed, "Synthetic other"));
            var entry = seed.FindEntry(repeating)!;
            var older = new XElement(entry);
            KdbxDocument.SetField(older, "UserName", "older value", false);
            older.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddDays(-2)));
            var oldest = new XElement(older);
            KdbxDocument.SetField(oldest, "UserName", "oldest value", false);
            oldest.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddDays(-3)));
            entry.Add(new XElement("History", oldest, older, new XElement(older)));
            using var key = Key();
            var shared = Save(seed, key);

            // Local edit of the repeating entry or of another one; and the same edits arriving from another device.
            foreach (var (edited, remoteEdit) in new[] { (repeating, false), (other, false), (repeating, true), (other, true) })
            {
                var name = $"{(edited == repeating ? "repeating" : "other")} {(remoteEdit ? "remote" : "local")}";
                using var changed = seed.Clone();
                void Edit(KdbxDocument model)
                {
                    var target = model.FindEntry(edited)!;
                    var previous = new XElement(target);
                    previous.Element("History")?.Remove();
                    if (target.Element("History") is not { } history) target.Add(history = new XElement("History"));
                    history.Add(previous);
                    KdbxDocument.SetField(target, "UserName", "new value", false);
                    target.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddSeconds(30)));
                }
                Edit(changed);
                var after = Save(changed, key);
                using var mock = new DavFixture(remoteEdit ? after.Bytes : shared.Bytes);
                using var client = new HttpClient(mock, disposeHandler: false);

                async Task<SyncResult> Synchronize(string device, byte[] initial)
                {
                    var path = Path.Combine(folder, $"{name} {device}.kdbx");
                    var state = Path.Combine(folder, $"state {name} {device}");
                    var fresh = !File.Exists(path);
                    if (fresh) File.WriteAllBytes(path, initial);
                    using var vault = Vault.Open(path, Key(), default);
                    if (fresh) Require(new VerifiedBaseline(path, Remote, vault.Identity, state, null).Commit(shared, shared, WriteProtection.None, "fixture"), "1.1.9 repeated: baseline");
                    var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = state, Delay = (_, _) => Task.CompletedTask };
                    return (await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result;
                }

                var first = await Synchronize("first", remoteEdit ? shared.Bytes : after.Bytes);
                var second = await Synchronize("second", shared.Bytes);
                var puts = mock.VaultPuts;
                var again = await Synchronize("first", []);
                Require(new[] { first, second, again }.All(result => result != SyncResult.ReviewRequired) && puts == 1 && mock.VaultPuts == 1,
                    $"1.1.9 repeated: settled with one upload: {name} ({first}, {second}, {again}, PUTs {mock.VaultPuts})");
                foreach (var device in new[] { "first", "second" })
                {
                    using var vault = Vault.Open(Path.Combine(folder, $"{name} {device}.kdbx"), Key(), default);
                    string[] Older(Guid id) => vault.Document.FindEntry(id)!.Element("History")?.Elements("Entry").Select(item => KdbxDocument.Field(item, "UserName")).ToArray() ?? [];
                    var original = KdbxDocument.Field(seed.FindEntry(edited)!, "UserName");
                    Require(KdbxDocument.Field(vault.Document.FindEntry(edited)!, "UserName") == "new value" && Older(edited).Last() == original &&
                            Older(repeating).Take(2).SequenceEqual(["oldest value", "older value"]) &&
                            Older(repeating).Length == (edited == repeating ? 3 : 2), $"1.1.9 repeated: every different version is kept once: {name} {device}");
                }
            }
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
