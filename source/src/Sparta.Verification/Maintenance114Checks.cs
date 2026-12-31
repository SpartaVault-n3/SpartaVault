using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// 1.1.4 maintenance release. Disposable in-memory synthetic vaults, synthetic secrets only; nothing secret is written out.
internal static partial class CoreChecks
{
    internal static async Task Maintenance114()
    {
        Check114IconSourceReconciliation();
        Check114ConflictCategories();
        await Check114GeneratedPasswordsPersist();
        await Check114WebDavIconSourceNoPut();
    }

    // Quick generation fills the editor from the Settings defaults; what it saves is an ordinary entry password. A password
    // and a passphrase generated from defaults survive saving, locking and encrypted reopening exactly.
    private static async Task Check114GeneratedPasswordsPersist()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta114-generate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "generate.kdbx");
            var characters = PasswordTools.Generate(new PasswordOptions(Length: 31));
            var words = PasswordTools.Generate(new PasswordOptions(Style: PasswordStyle.Words, WordCount: 5));
            Require(characters.Length == 31 && System.Text.RegularExpressions.Regex.Matches(words, "[A-Za-z]+").Count == 5,
                "1.1.4: generation follows the password and passphrase settings");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Generate 1.1.4 synthetic", "synthetic password")).RootGroup;
            var one = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic characters", "", "", "", characters));
            var two = await session.UpdateEntryAsync(new EntryEdit(null, root, "Synthetic passphrase", "", "", "", words));
            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require(await session.RevealPasswordAsync(one) == characters && await session.RevealPasswordAsync(two) == words,
                "1.1.4: generated passwords survive saving, locking and encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private const string SyntheticIcon = "AAECAwQFBgcICQoLDA0ODw==";
    private const string SyntheticOtherIcon = "EBESExQVFhcYGRobHB0eHw==";

    // A synthetic entry like the December 20 pilot conflict: a website icon with its 1.1.3 source record and ten history
    // revisions, all at the same times on both sides.
    private static (KdbxDocument Vault, Guid Entry) IconSourceSeed()
    {
        var vault = KdbxDocument.Create("Disposable 1.1.4 icon source", Quick);
        vault.Metadata.Add(new XElement("CustomIcons",
            new XElement("Icon", new XElement("UUID", SyntheticIcon), new XElement("Data", Convert.ToBase64String(new byte[] { 137, 80, 78, 71 }))),
            new XElement("Icon", new XElement("UUID", SyntheticOtherIcon), new XElement("Data", Convert.ToBase64String(new byte[] { 137, 80, 78, 72 })))));
        var id = Add(vault, "Synthetic shop");
        var entry = vault.FindEntry(id)!;
        KdbxDocument.SetField(entry, "URL", "https://shop.example.com/sign-in", false);
        entry.Element("UUID")!.AddAfterSelf(new XElement("CustomIconUUID", SyntheticIcon));
        SetIconSource(entry, "shop.example.com " + SyntheticIcon);
        var history = new XElement("History");
        for (var index = 10; index >= 1; index--)
        {
            var revision = new XElement(entry);
            revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddHours(-index)));
            KdbxDocument.SetField(revision, "Password", "synthetic secret " + index, true);
            history.Add(revision);
        }
        entry.Add(history);
        return (vault, id);
    }

    private static void SetIconSource(XElement entry, string? value)
    {
        var data = entry.Element("CustomData");
        data?.Elements("Item").Where(item => (string?)item.Element("Key") == "SpartaVault.WebsiteIcon").Remove();
        if (value is null) { if (data is { HasElements: false }) data.Remove(); return; }
        if (data is null) entry.Add(data = new XElement("CustomData"));
        data.Add(new XElement("Item", new XElement("Key", "SpartaVault.WebsiteIcon"), new XElement("Value", value)));
    }

    private static string? IconSourceOf(KdbxDocument vault, Guid id) => (string?)vault.FindEntry(id)!.Element("CustomData")?
        .Elements("Item").FirstOrDefault(item => (string?)item.Element("Key") == "SpartaVault.WebsiteIcon")?.Element("Value");

    private static int HistoryOf(KdbxDocument vault, Guid id) => vault.FindEntry(id)!.Element("History")?.Elements("Entry").Count() ?? 0;

    private static void Refuse114(Action command, string stage, string label)
    {
        try { command(); }
        catch (PilotFailure error) when (error.Stage == stage) { return; }
        throw new InvalidOperationException("Expected " + stage + ": " + label);
    }

    private static void Check114IconSourceReconciliation()
    {
        var now = At.AddMinutes(1);
        var recorded = "shop.example.com " + SyntheticIcon;
        var (seed, id) = IconSourceSeed();
        using var _seed = seed;
        using var key = Key();

        // Reproduction: another client drops the record but keeps the modification time and the ten revisions. Before 1.1.4
        // this pair was refused as competing_substantive_changes.
        using (var stripped = seed.Clone())
        {
            SetIconSource(stripped.FindEntry(id)!, null);
            Require(Reconciler.TwoInputEquivalent(seed, stripped),
                "1.1.4: a pair differing only by the icon source record is equivalent (no merge, no upload)");
            using var merged = Reconciler.MergeTwoInputs(seed, stripped, now, localPreviouslyVerified: true);
            Require(IconSourceOf(merged, id) == recorded && HistoryOf(merged, id) == 10 && Reconciler.TwoInputEquivalent(merged, stripped),
                "1.1.4: the merge keeps the valid record and the ten revisions, and leaves nothing to publish");
            using var restored = Reconciler.MergeTwoInputs(stripped, seed, now, remotePreviouslyVerified: true);
            Require(IconSourceOf(restored, id) == recorded, "1.1.4: a record missing locally is taken from the other side when valid");
            using var reopened = KdbxFile.Open(KdbxFile.Save(merged, key), key);
            Reconciler.VerifyTwoInputs(seed, stripped, reopened, now, localPreviouslyVerified: true);
            using var again = Reconciler.MergeTwoInputs(reopened, stripped, now);
            Require(IconSourceOf(reopened, id) == recorded && Reconciler.TwoInputEquivalent(again, reopened) &&
                    Reconciler.TwoInputEquivalent(again, stripped),
                "1.1.4: after encrypted reopening, repeated synchronization still finds nothing to publish");
        }

        // A record added or changed by another client: one that does not match the entry's icon and website is dropped.
        using (var stale = seed.Clone())
        {
            SetIconSource(stale.FindEntry(id)!, "other.example.org " + SyntheticIcon);
            using var local = seed.Clone();
            SetIconSource(local.FindEntry(id)!, null);
            Require(Reconciler.TwoInputEquivalent(local, stale), "1.1.4: a record added by another client is not a substantive change");
            using var merged = Reconciler.MergeTwoInputs(local, stale, now);
            Require(IconSourceOf(merged, id) is null, "1.1.4: a record naming another website is discarded");
            using var otherIcon = seed.Clone();
            SetIconSource(otherIcon.FindEntry(id)!, "shop.example.com " + SyntheticOtherIcon);
            using var both = Reconciler.MergeTwoInputs(otherIcon, seed, now);
            Require(IconSourceOf(both, id) == recorded, "1.1.4: a record naming another icon gives way to the valid one");
        }

        // Real differences keep the existing rules.
        using (var local = seed.Clone())
        using (var remote = seed.Clone())
        {
            Modify(local, id, "synthetic local rotation", At.AddSeconds(30));
            Modify(remote, id, "synthetic remote rotation", At.AddSeconds(30));
            SetIconSource(remote.FindEntry(id)!, null);
            Refuse114(() => Reconciler.MergeTwoInputs(local, remote, now).Dispose(), "competing_substantive_changes",
                "a password conflict with a record difference");
        }
        using (var custom = seed.Clone())
        {
            custom.FindEntry(id)!.Element("CustomData")!.Add(new XElement("Item", new XElement("Key", "Synthetic.Other"), new XElement("Value", "1")));
            Require(!Reconciler.TwoInputEquivalent(seed, custom), "1.1.4: other entry custom data stays substantive");
            Refuse114(() => Reconciler.MergeTwoInputs(seed, custom, now).Dispose(), "competing_substantive_changes", "other custom data");
        }
        using (var icon = seed.Clone())
        {
            icon.FindEntry(id)!.Element("CustomIconUUID")!.Value = SyntheticOtherIcon;
            Require(!Reconciler.TwoInputEquivalent(seed, icon), "1.1.4: the custom icon itself stays substantive");
            Refuse114(() => Reconciler.MergeTwoInputs(seed, icon, now).Dispose(), "competing_substantive_changes", "a different icon");
        }

        // Candidate verification checks the record independently: never invented, never moved to another icon or website.
        using (var stripped = seed.Clone())
        {
            SetIconSource(stripped.FindEntry(id)!, null);
            using var invented = seed.Clone();
            SetIconSource(invented.FindEntry(id)!, "unrelated.example.net " + SyntheticIcon);
            Refuse114(() => Reconciler.VerifyTwoInputs(seed, stripped, invented, now), "candidate_unexpected_icon_source",
                "an invented record");
            using var moved = seed.Clone();
            moved.FindEntry(id)!.Element("CustomIconUUID")!.Value = SyntheticOtherIcon;
            SetIconSource(moved.FindEntry(id)!, recorded);
            using var peer = moved.Clone();
            SetIconSource(peer.FindEntry(id)!, null);
            Refuse114(() => Reconciler.VerifyTwoInputs(peer, peer, moved, now), "candidate_unexpected_icon_source",
                "a record attached to another icon");
        }
    }

    // Lead-Eng request (1.1.4): the December 20 pattern end to end through the WebDAV pipeline. The local vault is at its
    // verified generation; the server copy was saved by another client without the icon source record (same time, same
    // ten revisions). Intelligent sync completes without review and sends no PUT; again, and again after reopening.
    private static async Task Check114WebDavIconSourceNoPut()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta114-webdav-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var (seed, id) = IconSourceSeed();
            using var _seed = seed;
            using var stripped = seed.Clone();
            SetIconSource(stripped.FindEntry(id)!, null);
            using var key = Key();
            var local = Save(seed, key);
            var remote = Save(stripped, key);
            var path = Path.Combine(folder, "icon-source.kdbx");
            var stateDirectory = Path.Combine(folder, "state");
            File.WriteAllBytes(path, local.Bytes);
            var results = new List<SyncResult>();
            using (var vault = Vault.Open(path, Key(), CancellationToken.None))
            {
                var state = new VerifiedBaseline(path, Remote, vault.Identity, stateDirectory, null);
                Require(state.Commit(local, local, WriteProtection.None, "fixture"), "1.1.4: local vault at its verified generation");
            }
            using var mock = new DavFixture(remote.Bytes);
            using var client = new HttpClient(mock, disposeHandler: false);
            var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask };
            for (var run = 0; run < 3; run++)
            {
                // Runs 1 and 2 share one open vault; run 3 reopens it from disk, as after locking and unlocking.
                using var vault = Vault.Open(path, Key(), CancellationToken.None);
                results.Add((await VaultSync.Run(vault, client, Remote, options, CancellationToken.None)).Result);
                if (run == 0) results.Add((await VaultSync.Run(vault, client, Remote, options, CancellationToken.None)).Result);
            }
            Require(results.All(result => result is not (SyncResult.ReviewRequired or SyncResult.RemoteChanged)) && mock.VaultPuts == 0,
                $"1.1.4: a metadata-only difference synchronizes with zero PUTs (results {string.Join(",", results)}, PUTs {mock.VaultPuts})");
            // The local vault had not changed since its verified generation, so the existing adoption path installs the
            // server copy's exact bytes (no merge, no PUT); the record is then absent locally too and is written again the
            // next time the entry is saved with website icons on. The ten revisions are kept.
            Require(results.SequenceEqual([SyncResult.RemoteAdopted, SyncResult.AlreadyCurrent, SyncResult.AlreadyCurrent, SyncResult.AlreadyCurrent]) &&
                    Snapshot.ComputeHash(File.ReadAllBytes(path)) == remote.Hash,
                "1.1.4: the server copy is adopted exactly, then every later sync, also after reopening, is already current");
            using var reopened = KdbxFile.Open(File.ReadAllBytes(path), key);
            Require(HistoryOf(reopened, id) == 10, "1.1.4: the ten revisions are kept");            Console.WriteLine($"PASS 1.1.4 WebDAV icon source: results {string.Join(",", results)}, vault PUTs {mock.VaultPuts}, requests {mock.Requests}.");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
    private static void Check114ConflictCategories()
    {
        var (seed, id) = IconSourceSeed();
        using var _seed = seed;
        using var remote = seed.Clone();
        var entry = remote.FindEntry(id)!;
        KdbxDocument.SetField(entry, "Password", "synthetic changed secret", true);
        entry.Element("CustomIconUUID")!.Value = SyntheticOtherIcon;
        SetIconSource(entry, "shop.example.com " + SyntheticOtherIcon);
        entry.Add(new XElement("Tags", "synthetic"));
        entry.Element("Times")!.SetElementValue("Expires", "True");
        entry.Element("Times")!.SetElementValue("ExpiryTime", KdbxDocument.Time(At.AddDays(30)));
        entry.Add(new XElement("ForegroundColor", "#FF0000"));
        entry.Element("History")!.Elements("Entry").First().Remove();
        var names = Reconciler.R3DifferingFields(Reconciler.Index(seed)[id], Reconciler.Index(remote)[id]);
        Require(names.ToHashSet().SetEquals(["Password", ConflictDifferences.EntryHistory, ConflictDifferences.WebsiteIcon,
                ConflictDifferences.IconSource, ConflictDifferences.Tags, ConflictDifferences.Expiration, ConflictDifferences.OtherMetadata]),
            "1.1.4: the review names every kind of difference present");
        Require(names.All(name => !name.Contains("secret", StringComparison.OrdinalIgnoreCase) && !name.Contains("example", StringComparison.Ordinal)),
            "1.1.4: the review names kinds of difference, never values");
        using var expiring = seed.Clone();
        expiring.FindEntry(id)!.Element("Times")!.SetElementValue("Expires", "True");
        expiring.FindEntry(id)!.Element("Times")!.SetElementValue("ExpiryTime", KdbxDocument.Time(At.AddDays(30)));
        using (var same = expiring.Clone())
            Require(Reconciler.TwoInputEquivalent(expiring, same) && !Reconciler.TwoInputEquivalent(seed, expiring),
                "1.1.4: an entry with expiry turned on is compared (it made R3 throw an invalid timestamp before)");
        using var tagsOnly = seed.Clone();        tagsOnly.FindEntry(id)!.Add(new XElement("Tags", "synthetic"));
        Require(Reconciler.R3DifferingFields(Reconciler.Index(seed)[id], Reconciler.Index(tagsOnly)[id]).SequenceEqual([ConflictDifferences.Tags]),
            "1.1.4: only the kinds that differ are named");
    }
}
