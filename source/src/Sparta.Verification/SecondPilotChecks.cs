using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    internal static async Task CheckIndependentR3Peers(string directory)
    {
        const string password = "Sparta interoperability synthetic";
        var scratch = Directory.CreateTempSubdirectory("Sparta-r3-peer-");
        try
        {
            await Verify("K01 KeePass resave", "template.kdbx", "peer-template.kdbx", expectsPublication: false);
            await Verify("K02 KeePassXC addition", "template.kdbx",
                Path.Combine("KeePassXC", "keepassxc-origin.kdbx"), expectsPublication: false);
            await Verify("K03 KeePassXC follow-up", Path.Combine("KeePassXC", "keepassxc-origin.kdbx"),
                Path.Combine("KeePassXC", "sparta-output.kdbx"), expectsPublication: null);
            if (File.Exists(Path.Combine(directory, "r3-keepass-added.kdbx")))
            {
                await Verify("K04 KeePass addition", "peer-template.kdbx", "r3-keepass-added.kdbx", expectsPublication: false);
                await Verify("K05 KeePass edit", "r3-keepass-added.kdbx", "r3-keepass-edited.kdbx", expectsPublication: false);
                await Verify("K06 KeePass deletion", "r3-keepass-edited.kdbx", "r3-keepass-deleted.kdbx", expectsPublication: false);
                await Verify("K07 KeePassXC addition", Path.Combine("KeePassXC", "keepassxc-origin.kdbx"),
                    Path.Combine("KeePassXC", "r3-xc-added.kdbx"), expectsPublication: false);
                await Verify("K08 KeePassXC edit", Path.Combine("KeePassXC", "r3-xc-added.kdbx"),
                    Path.Combine("KeePassXC", "r3-xc-edited.kdbx"), expectsPublication: null);
                await Verify("K09 KeePassXC removal", Path.Combine("KeePassXC", "r3-xc-edited.kdbx"),
                    Path.Combine("KeePassXC", "r3-xc-deleted.kdbx"), expectsPublication: null);
                await VerifyCompetingPeer(sameEntry: false);
                await VerifyCompetingPeer(sameEntry: true);
            }
        }
        finally { scratch.Delete(recursive: true); }

        async Task VerifyCompetingPeer(bool sameEntry)
        {
            var first = new Snapshot(await File.ReadAllBytesAsync(Path.Combine(directory, "r3-keepass-added.kdbx")));
            var remote = new Snapshot(await File.ReadAllBytesAsync(Path.Combine(directory, "r3-keepass-edited.kdbx")));
            var folder = Directory.CreateDirectory(Path.Combine(scratch.FullName, sameEntry ? "same-entry" : "independent-edits")).FullName;
            var path = Path.Combine(folder, "vault.kdbx");
            Vault.SaveEncryptedCopy(path, first);
            using var key = KdbxKey.Create(password);
            using var peer = KdbxFile.Open(remote.Bytes, key);
            using var vault = Vault.Open(path, KdbxKey.Create(password), default);
            using var handler = new DavFixture(first.Bytes) { ChangeAtVaultRead = 2, NextRemote = remote.Bytes };
            using var client = new HttpClient(handler);
            var options = new SyncOptions(SyncMode.Intelligent)
            {
                StateDirectory = Path.Combine(folder, "state"),
                Delay = static (_, _) => Task.CompletedTask,
                Clock = () => DateTimeOffset.UtcNow.AddSeconds(3)
            };
            await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var remoteId = peer.Entries().Single(entry => entry.Title == "KeePass independent addition").Id;
            var own = sameEntry ? remoteId : Guid.Parse("f146345a-818b-42ac-a5dd-3c707f6ab1c6");
            var entry = vault.Document.Entries().Single(item => item.Id == own);
            vault.SetEntry(new(own, entry.GroupId, entry.Title, entry.UserName, entry.Website, "", "Sparta synthetic revision"));
            var local = vault.Save();
            var outcome = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            if (sameEntry)
            {
                Require(outcome.Review is { DirectEntryResolution: true } review &&
                    review.AuthoritativeEntries?.SequenceEqual([own]) == true && handler.VaultPuts == 0,
                    "real KeePass password conflict requires exactly one decision");
                vault.ResolveTwoInputEntries(local, remote, remote, new Dictionary<Guid, bool> { [own] = true },
                    vault.Recovery(), default, authoritative: [own]);
                outcome = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            }
            Require(outcome.Result == SyncResult.Published && handler.VaultPuts == 1 &&
                KdbxDocument.Field(vault.Document.FindEntry(remoteId)!, "Password") == "KeePass synthetic remote revision" &&
                (sameEntry || KdbxDocument.Field(vault.Document.FindEntry(own)!, "Password") == "Sparta synthetic revision"),
                "independent-client reconciliation retained the approved or disjoint revisions");
            var reopened = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(reopened.IsVerifiedCurrent && handler.VaultPuts == 1,
                "resolved independent-client exchange does not reopen the same conflict");
            Console.WriteLine(sameEntry ? "PASS K11 KeePass password conflict resolved once." :
                "PASS K10 disjoint KeePass and Sparta changes published together.");
        }

        async Task Verify(string scenario, string sourceFile, string peerFile, bool? expectsPublication)
        {
            var initial = new Snapshot(await File.ReadAllBytesAsync(Path.Combine(directory, sourceFile)));
            var remote = new Snapshot(await File.ReadAllBytesAsync(Path.Combine(directory, peerFile)));
            var root = Directory.CreateDirectory(Path.Combine(scratch.FullName, scenario[..3])).FullName;
            var path = Path.Combine(root, "vault.kdbx");
            Vault.SaveEncryptedCopy(path, initial);
            using var vault = Vault.Open(path, KdbxKey.Create(password), default);
            using var key = KdbxKey.Create(password);
            using var peer = KdbxFile.Open(remote.Bytes, key);
            using var handler = new DavFixture(initial.Bytes) { ChangeAtVaultRead = 2, NextRemote = remote.Bytes };
            using var client = new HttpClient(handler);
            var options = new SyncOptions(SyncMode.Intelligent)
            {
                StateDirectory = Path.Combine(root, "state"),
                Delay = static (_, _) => Task.CompletedTask
            };
            await TwoInputSync.Run(vault, client, Remote, options, false, default);
            var outcome = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(outcome.IsVerifiedCurrent && (expectsPublication is null || handler.VaultPuts == (expectsPublication.Value ? 1 : 0)),
                $"{scenario} failed: {outcome.Result}, {outcome.Review?.Cause}, PUTs {handler.VaultPuts}");
            var original = Guid.Parse("f146345a-818b-42ac-a5dd-3c707f6ab1c6");
            Require(peer.Entries().Count == vault.Document.Entries().Count &&
                peer.Entries().All(entry => vault.Document.Entries().Any(actual =>
                    actual.Id == entry.Id && actual.GroupId == entry.GroupId && actual.Title == entry.Title) &&
                    KdbxDocument.Field(peer.FindEntry(entry.Id)!, "Password") ==
                    KdbxDocument.Field(vault.Document.FindEntry(entry.Id)!, "Password")) &&
                KdbxDocument.Field(vault.Document.FindEntry(original)!, "License Key") == "synthetic-license" &&
                KdbxDocument.IsProtected(EntryTemplates.ValueElement(vault.Document.FindEntry(original)!, "License Key")!),
                "independent adoption retained peer UUIDs and protected template fields");
            var puts = handler.VaultPuts;
            var reopened = await TwoInputSync.Run(vault, client, Remote, options, false, default);
            Require(reopened.IsVerifiedCurrent && handler.VaultPuts == puts,
                "a settled peer revision does not reopen review or repeat publication");
            Console.WriteLine($"PASS {scenario}: {outcome.Result}, PUTs {puts}, settled reopening verified.");
        }
    }
}
