using System.Net.Http;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.1.8 RC3: archived entries are read-only in Sparta until unarchived; other KDBX apps' changes to them still
// synchronize. Synthetic vaults only; WebDAV is an in-memory handler.
internal static partial class CoreChecks
{
    private static async Task Maintenance118Archive()
    {
        await Check118ArchivedReadOnly();
        Console.WriteLine("PASS 1.1.8 RC3: every ordinary change to an archived entry is refused and changes nothing; reading, unarchiving, editing again and removing work.");
        await Check118ArchivedPeerChange();
        Console.WriteLine("PASS 1.1.8 RC3: another app's change to an archived entry synchronizes without review.");
    }

    private static async Task Check118ArchivedReadOnly()
    {
        const string refused = "entry_archived_read_only";
        static string? Host(string website) => Uri.TryCreate(website, UriKind.Absolute, out var url) ? url.Host : null;
        byte[] Png(byte marker) =>
            [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0, 0, 0, 0, marker];
        var folder = Folder118("archived");
        try
        {
            var path = Path.Combine(folder, "archived.kdbx");
            var file = Path.Combine(folder, "synthetic.txt");
            File.WriteAllText(file, "synthetic attachment");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Archived 1.1.8 synthetic", "synthetic password")).RootGroup;
            var work = await session.CreateGroupAsync(root, "Work");
            var other = await session.CreateGroupAsync(root, "Other");
            var id = await session.UpdateEntryAsync(new EntryEdit(null, work, "Synthetic favorite", "demo", "https://example.test", "first", "synthetic one", "work;Favorite"));
            await session.UpdateNotesAsync(id, "first", "second");
            await session.UpdateCustomFieldAsync(id, "otp", "JBSWY3DPEHPK3PXP", false);
            await session.ImportAttachmentAsync(id, file);
            Require(await session.SetWebsiteIconsAsync([(id, Png(1), "example.test")], Host) == 1, "1.1.8 RC3: icon fixture");
            await session.ArchiveEntryAsync(id);
            await session.SaveAsync();

            var archived = await session.DetailsAsync(id);
            var stamp = await session.EntryRevisionStampAsync(id);
            Require(archived.Summary.Archived && archived.Summary.Tags == "work;Favorite" && (await session.SearchAsync()).Count == 0 &&
                    (await session.SearchAsync(archived: true)).Single().Id == id,
                "1.1.8 RC3: a favorite is archived with its stored tags, out of the lists Favorites is built from");
            Require((await session.HealthAsync()).Where(issue => issue.Entry == id).All(issue => issue.Archived), "1.1.8 RC3: health names archived entries");

            var summary = archived.Summary;
            var edit = new EntryEdit(id, summary.GroupId, "Changed", summary.UserName, summary.Website, "second", null, summary.Tags);
            foreach (var (label, change) in new (string, Func<Task>)[]
            {
                ("edit", () => session.UpdateEntryAsync(edit)),
                ("tags", () => session.UpdateEntryAsync(edit with { Title = summary.Title, Tags = "work" })),
                ("edit that moves it out", () => session.UpdateEntryAsync(edit with { GroupId = work })),
                ("move", () => session.MoveEntryAsync(id, other)),
                ("favorite", () => session.ToggleFavoriteAsync(id)),
                ("notes", () => session.UpdateNotesAsync(id, "second", "third")),
                ("new field", () => session.UpdateCustomFieldAsync(id, "Extra", "x", false)),
                ("changed field", () => session.EditCustomFieldAsync(id, new EntryTemplateValue("otp", true, "GEZDGNBVGY3TQOJQ"))),
                ("protect one-time password", () => session.ProtectOneTimePasswordAsync(id, "otp")),
                ("duplicate", () => session.DuplicateEntryAsync(id)),
                ("restore revision", () => session.RestoreRevisionAsync(id, 0)),
                ("add attachment", () => session.ReplaceAttachmentAsync(id, "synthetic.txt", file)),
                ("rename attachment", () => session.RenameAttachmentAsync(id, "synthetic.txt", "other.txt")),
                ("remove attachment", () => session.RemoveAttachmentAsync(id, "synthetic.txt")),
                ("health mark", () => session.SetHealthReviewedAsync(id, true))
            })
            {
                await RefuseAsync(change, refused, "1.1.8 RC3: archived entry, " + label);
                Require(await session.EntryRevisionStampAsync(id) == stamp, "1.1.8 RC3: a refused change leaves the entry as it was: " + label);
            }
            Require(await session.SetWebsiteIconsAsync([(id, Png(2), "example.test")], Host, replace: true) == 0 &&
                    await session.SetWebsiteIconsAsync([(id, Png(2))], replace: true) == 0 &&
                    await session.RecordWebsiteIconSourcesAsync([(id, Png(1), "example.test")], Host) == 0 &&
                    await session.RemoveWebsiteIconsAsync([(id, null, summary.CustomIcon!)], Host) == 0 &&
                    await session.EntryRevisionStampAsync(id) == stamp && (await session.SearchAsync(archived: true)).Count == 1,
                "1.1.8 RC3: the website icon of an archived entry is not changed, and no copy was made");

            Require(await session.RevealPasswordAsync(id) == "synthetic one" && await session.RevealCustomFieldAsync(id, "otp") == "JBSWY3DPEHPK3PXP" &&
                    (await session.RevisionDetailsAsync(id)).Count > 0 && (await session.CompareRevisionAsync(id, 0)).Count > 0 &&
                    (await session.PreviewAttachmentAsync(id, "synthetic.txt")).Length > 0,
                "1.1.8 RC3: an archived entry's values, history and attachments stay readable");

            await session.UnarchiveEntryAsync(id);
            Require((await session.DetailsAsync(id)).Summary is { Archived: false, Tags: "work;Favorite" } back && back.GroupId == work,
                "1.1.8 RC3: Unarchive returns the entry to its group, still a favorite");
            await session.UpdateEntryAsync(edit with { GroupId = work });
            await session.ToggleFavoriteAsync(id);
            await session.SaveAsync();
            Require((await session.DetailsAsync(id)).Summary is { Title: "Changed", Tags: "work" }, "1.1.8 RC3: an unarchived entry is edited normally");

            await session.ArchiveEntryAsync(id);
            await session.DeleteEntryAsync(id);
            Require((await session.DetailsAsync(id)).InRecycleBin && (await session.SearchAsync(archived: true)).Count == 0,
                "1.1.8 RC3: an archived entry is removed under the ordinary rules");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task Check118ArchivedPeerChange()
    {
        var folder = Folder118("archivedpeer");
        try
        {
            using var seed = KdbxDocument.Create("Disposable archived peer change", Quick);
            var id = Add(seed, "Synthetic archived");
            var archive = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", "Archive"), KdbxDocument.Times(At));
            seed.RootGroup.Add(archive);
            var moved = seed.FindEntry(id)!;
            moved.Remove();
            archive.Add(moved);
            using var peer = seed.Clone();
            var entry = peer.FindEntry(id)!;
            var previous = new XElement(entry);
            entry.Add(new XElement("History", previous));
            entry.SetElementValue("Tags", "Favorite");
            KdbxDocument.SetField(entry, "Password", "synthetic peer secret", true);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddSeconds(30)));
            using var key = Key();
            var (local, remote) = (Save(seed, key), Save(peer, key));
            var path = Path.Combine(folder, "archived.kdbx");
            var state = Path.Combine(folder, "state");
            File.WriteAllBytes(path, local.Bytes);
            using var mock = new DavFixture(remote.Bytes);
            using var client = new HttpClient(mock, disposeHandler: false);
            var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = state, Delay = (_, _) => Task.CompletedTask };
            using var vault = Vault.Open(path, Key(), default);
            Require(new VerifiedBaseline(path, Remote, vault.Identity, state, null).Commit(local, local, WriteProtection.None, "fixture"), "1.1.8 RC3: baseline");
            var result = (await TwoInputSync.Run(vault, client, Remote, options, false, default)).Result;
            using var reopened = Vault.Open(path, Key(), default);
            var received = reopened.Document.FindEntry(id)!;
            Require(result != SyncResult.ReviewRequired && mock.VaultPuts == 0 && KdbxDocument.Field(received, "Password") == "synthetic peer secret" &&
                    (string?)received.Element("Tags") == "Favorite" && (string?)received.Parent!.Element("Name") == "Archive",
                $"1.1.8 RC3: a peer's change to an archived entry is adopted ({result}, PUTs {mock.VaultPuts})");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
