using System.Net;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task ProtocolRegression(string folder, KdbxDocument shared, Snapshot seed, Snapshot edited,
        string stateDirectory, KdbxKey key)
    {
        var run = 0;
        var now = At;
        async Task<(SyncOutcome Result, DavFixture Server, string File)> Sync(string label, DavFixture server,
            bool authorize = false, SyncMode mode = SyncMode.Intelligent, int expectedWrites = 1,
            Func<CancellationToken, Task<bool>>? confirm = null)
        {
            var file = Path.Combine(folder, $"protocol-{++run}.kdbx");
            File.WriteAllBytes(file, edited.Bytes);
            using var client = new HttpClient(server, disposeHandler: false);
            using var vault = Vault.Open(file, Key(), CancellationToken.None);
            var options = new SyncOptions(mode, authorize)
            {
                StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask, ConfirmUnprotectedOverwrite = confirm
            };
            var state = new VerifiedBaseline(file, Remote, vault.Identity, stateDirectory, null);
            Require(state.Commit(seed, seed, WriteProtection.None, "synthetic"), label + " baseline");
            var result = await VaultSync.Run(vault, client, Remote, options, CancellationToken.None);
            Require(server.VaultPuts == expectedWrites, $"{label} writes ({result.Result})");
            using var local = KdbxFile.Open(File.ReadAllBytes(file), key);
            using var source = KdbxFile.Open(edited.Bytes, key);
            Require(source.Entries().All(entry => local.FindEntry(entry.Id) is not null), label + " local entries retained");
            return (result, server, file);
        }

        using var strong = new DavFixture(seed.Bytes);
        var strongResult = await Sync("cold strong", strong);
        Require(strongResult.Result is { Result: SyncResult.Published, Protection: WriteProtection.Strong } &&
            strong.ProbeRequests > 0 && strong.VaultReads == 4, "cold strong with four vault GETs, one PUT and probes");

        var prompts = 0;
        Task<bool> Authorize(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            prompts++;
            return Task.FromResult(true);
        }

        using var confirmed = new DavFixture(seed.Bytes) { Missing = true };
        Require((await Sync("approve after capability discovery", confirmed, confirm: Authorize)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Unconditional } &&
            prompts == 1 && confirmed.VaultReads == 4, "explicit approval requires fresh verification and both readbacks");
        using var declined = new DavFixture(seed.Bytes) { Missing = true };
        Require((await Sync("decline after capability discovery", declined, expectedWrites: 0,
            confirm: _ => Task.FromResult(false))).Result.Result == SyncResult.PublicationUnavailable,
            "declining writes no vault data");
        using var protectedWithoutPrompt = new DavFixture(seed.Bytes);
        Require((await Sync("strong without confirmation", protectedWithoutPrompt, confirm: Authorize)).Result.Protection ==
            WriteProtection.Strong && prompts == 1, "verified strong protection requires no fallback decision");

        using var noWrite = new DavFixture(seed.Bytes);
        Require((await Sync("local-only with overwrite flag", noWrite, true, SyncMode.LocalOnly, 0, Authorize)).Result.Result ==
            SyncResult.LocalChangesSaved && noWrite.ProbeRequests == 0 && noWrite.VaultReads == 1 && prompts == 1, "local-only capability boundary");

        using var temporarilyWeak = new DavFixture(seed.Bytes) { WeakOnFirstReadPerRevision = true };
        Require((await Sync("temporary weak", temporarilyWeak)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Strong } && temporarilyWeak.VaultReads > 4,
            "warmup delay exercised on vault and probes");
        using var weak = new DavFixture(seed.Bytes) { Weak = true };
        Require((await Sync("persistent weak without authorization", weak, expectedWrites: 0)).Result.Result ==
            SyncResult.PublicationUnavailable && weak.ProbeRequests == 0, "weak requires authorization");
        using var weakCapable = new DavFixture(seed.Bytes) { Weak = true };
        Require((await Sync("nonstandard weak", weakCapable, true)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Weak }, "empirical weak conditional PUT stays weak");
        using var weakRejected = new DavFixture(seed.Bytes) { Weak = true, RejectWeak = true };
        Require((await Sync("weak rejected", weakRejected, true)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Unconditional }, "explicit fallback after rejected valid weak probe");
        using var weakUnsafe = new DavFixture(seed.Bytes) { Weak = true, IgnoreProbePreconditions = true };
        Require((await Sync("weak ignored", weakUnsafe, true)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Unconditional }, "ignored validators never classified conditional");
        using var reused = new DavFixture(seed.Bytes) { Weak = true, ReuseProbeValidator = true };
        Require((await Sync("reused weak validator", reused, true)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Unconditional }, "reused validator refused");
        using var missing = new DavFixture(seed.Bytes) { Missing = true };
        Require((await Sync("missing unauthorized", missing, expectedWrites: 0)).Result.Result == SyncResult.PublicationUnavailable,
            "no validator no overwrite");
        using var conditionalRejection = new DavFixture(seed.Bytes) { RejectNextVaultPut = true };
        Require((await Sync("unchanged 412", conditionalRejection, true, expectedWrites: 0)).Result.Result ==
            SyncResult.ConditionalWriteRejected && conditionalRejection.VaultAttempts == 1, "412 cannot authorize an unconditional retry");
        using var accepted = new DavFixture(seed.Bytes) { LoseUploadResponse = true };
        Require((await Sync("committed PUT lost response", accepted)).Result.Result == SyncResult.Published && accepted.VaultAttempts == 1,
            "lost response verified by readback");
        using var dropped = new DavFixture(seed.Bytes) { DropUpload = true };
        Require((await Sync("PUT interrupted", dropped, expectedWrites: 0)).Result.Result == SyncResult.PublishUnconfirmed &&
            dropped.VaultAttempts == 1, "unknown upload outcome is not replayed");
        var changedId = Guid.NewGuid();
        var fresh = AddSnapshot(shared, key, "concurrent remote", changedId);
        using var staleDecision = new DavFixture(seed.Bytes) { Missing = true, NextRemote = fresh.Bytes, ChangeAtVaultRead = 2 };
        Require((await Sync("new remote evidence after approval", staleDecision, expectedWrites: 0, confirm: Authorize)).Result.Result ==
            SyncResult.PublicationPending && prompts == 2 && staleDecision.VaultAttempts == 0,
            "a substantive remote change invalidates fallback approval without a retry or write");

        using var freshness = new DavFixture(seed.Bytes) { NextRemote = fresh.Bytes, ChangeAtVaultRead = 2 };
        var remerged = await Sync("fresh remote delta", freshness);
        Require(remerged.Result.Result == SyncResult.Published, "fresh remote delta reconciled");
        using (var merged = KdbxFile.Open(freshness.Contents, key))
            Require(merged.FindEntry(changedId) is not null, "fresh remote delta published");
        using var competing412 = new DavFixture(seed.Bytes) { RejectNextVaultPut = true, OnRejectionRemote = fresh.Bytes };
        Require((await Sync("remote changed on 412", competing412, true)).Result is
            { Result: SyncResult.Published, Protection: WriteProtection.Strong } &&
            competing412.VaultAttempts == 2, "412 remote delta must be remerged and published with verified protection");
        using (var preserved = KdbxFile.Open(competing412.Contents, key))
            Require(preserved.FindEntry(changedId) is not null, "412 remerge retained remote contents");
        using var delayedChange = new DavFixture(seed.Bytes) { ChangeAtVaultRead = 4, NextRemote = fresh.Bytes };
        Require((await Sync("late remote writer", delayedChange)).Result.Result == SyncResult.PublishedRemoteChanged &&
            delayedChange.VaultAttempts == 1, "late remote change never causes an automatic overwrite");
        using var failFollowup = new DavFixture(seed.Bytes) { FailAtVaultRead = 4 };
        Require((await Sync("follow-up unavailable", failFollowup)).Result.Result == SyncResult.PublishedFollowUpUnavailable,
            "verified first readback distinguished from missing final readback");
        using var wrongFirstReadback = new DavFixture(seed.Bytes) { ChangeAtVaultRead = 3, NextRemote = fresh.Bytes };
        Require((await Sync("incorrect initial readback", wrongFirstReadback)).Result.Result == SyncResult.PublishUnconfirmed &&
            wrongFirstReadback.VaultAttempts == 1, "mismatched post-upload bytes cannot verify publication");

        var divergent = Path.Combine(folder, "no-common-ancestor.kdbx");
        File.WriteAllBytes(divergent, edited.Bytes);
        using (var divergentVault = Vault.Open(divergent, Key(), CancellationToken.None))
        using (var divergentServer = new DavFixture(fresh.Bytes) { Missing = true })
        using (var client = new HttpClient(divergentServer))
        {
            var options = new SyncOptions(SyncMode.Intelligent, true) { StateDirectory = stateDirectory };
            var result = await VaultSync.Run(divergentVault, client, Remote, options, CancellationToken.None);
            Require(result is { Result: SyncResult.ReviewRequired, Review.Reason: SyncReviewReason.Ancestry } &&
                divergentServer.VaultAttempts == 0 && divergentServer.ProbeRequests == 0 &&
                Snapshot.ComputeHash(File.ReadAllBytes(divergent)) == edited.Hash, "authorization cannot override missing ancestry");
            var recovery = new VaultRecovery(divergent, null);
            Require(recovery.ReadSnapshot(edited.Hash) is not null && recovery.ReadSnapshot(fresh.Hash) is not null,
                "review retains encrypted local and remote versions");
        }

        var alternateId = Guid.NewGuid();
        var alternate = AddSnapshot(shared, key, "unprotected intervening edit", alternateId);
        using var race = new DavFixture(seed.Bytes) { Missing = true, InterveningBeforePut = alternate.Bytes };
        var raced = await Sync("residual unconditional race", race, true);
        using (var afterRace = KdbxFile.Open(race.Contents, key))
            Require(raced.Result is { Result: SyncResult.Published, Protection: WriteProtection.Unconditional } &&
                race.InterveningInstalled && afterRace.FindEntry(alternateId) is null, "post-check cannot detect intervening unseen overwrite");

        var cacheFile = Path.Combine(folder, "cache-scope.kdbx");
        var cacheState = new VerifiedBaseline(cacheFile, Remote, shared.Identity.ToString("N"), stateDirectory, null);
        var configuration = new SyncOptions(SyncMode.Intelligent) { Clock = () => now, AuthenticationIdentity = "mock-A" };
        var cache = new ProbeCapabilityCache(cacheState, configuration, null);
        cache.RememberNegative(WriteProtection.Strong);
        Require(cache.HasNegative(WriteProtection.Strong) && !cache.HasNegative(WriteProtection.Weak), "negative cache short-circuit");
        Require(!new ProbeCapabilityCache(cacheState, configuration with { AuthenticationIdentity = "mock-B" }, null)
            .HasNegative(WriteProtection.Strong), "cache credentials scope");
        now = now.AddHours(24);
        Require(!cache.HasNegative(WriteProtection.Strong), "negative cache expiry");

        Console.WriteLine("PASS P0 fallback: protected path without prompt, per-operation approval and decline, fresh preflight, no local-only prompt, and invalidation on changed remote bytes.");
        Console.WriteLine("PASS WebDAV: cold strong, temporary and persistent weak, weak acceptance/refusal/reuse, missing tags, cache scope/expiry, 412, preflight remerge, lost/dropped PUT and non-atomic race.");
    }

    private static async Task PublishAfterLocalMerge(string folder, KdbxDocument shared, Snapshot seed,
        string stateDirectory, KdbxKey key)
    {
        const string localName = "local.txt";
        const string remoteName = "peer-\u00e7.bin";
        var localFile = Path.Combine(folder, "publish-after-local-merge.kdbx");
        var remoteFile = Path.Combine(folder, "publish-after-peer-edit.kdbx");
        File.WriteAllBytes(localFile, seed.Bytes);
        File.WriteAllBytes(remoteFile, seed.Bytes);
        var textPath = Path.Combine(folder, localName);
        var binaryPath = Path.Combine(folder, remoteName);
        var text = "Disposable publish-after-restart fixture."u8.ToArray();
        var binary = new byte[] { 0, 0xA1, 0xFF, 0x22 };
        File.WriteAllBytes(textPath, text);
        File.WriteAllBytes(binaryPath, binary);

        Guid localEntry;
        Guid remoteEntry;
        using (var vault = Vault.Open(localFile, Key(), default))
        {
            localEntry = vault.SetEntry(new(null, shared.Identity, "Local-only edit", "", "", "", null));
            vault.AddAttachment(localEntry, textPath);
            vault.Save();
        }
        using (var vault = Vault.Open(remoteFile, Key(), default))
        {
            remoteEntry = vault.SetEntry(new(null, shared.Identity, "Independent peer edit", "", "", "", null));
            vault.AddAttachment(remoteEntry, binaryPath);
            vault.Save();
        }

        var peer = Vault.ReadFile(remoteFile);
        using var server = new DavFixture(peer.Bytes);
        using var client = new HttpClient(server, disposeHandler: false);
        var options = new SyncOptions(SyncMode.LocalOnly)
        {
            StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask
        };
        using (var vault = Vault.Open(localFile, Key(), default))
        {
            var state = new VerifiedBaseline(localFile, Remote, vault.Identity, stateDirectory, null);
            Require(state.Commit(seed, seed, WriteProtection.None, "synthetic"), "original ancestor before offline edits");
            var merge = await VaultSync.Run(vault, client, Remote, options, default);
            Require(merge.Result == SyncResult.MergedLocally && server.VaultReads == 1 &&
                server.VaultAttempts == 0 && server.ProbeRequests == 0 &&
                Snapshot.ComputeHash(server.Contents) == peer.Hash && state.Read()?.Encrypted.Hash == seed.Hash,
                "Local merge only retains the remote file and reports publication pending");
        }

        var merged = Vault.ReadFile(localFile);
        using var reopened = Vault.Open(localFile, Key(), default);
        Require(reopened.Document.FindEntry(localEntry) is not null && reopened.Document.FindEntry(remoteEntry) is not null,
            "both entries survive local merge and reopen");
        var published = await VaultSync.Run(reopened, client, Remote, options with { Mode = SyncMode.Intelligent }, default);
        Require(published is { Result: SyncResult.Published, Protection: WriteProtection.Strong } &&
            server.VaultReads == 5 && server.VaultAttempts == 1 && server.VaultPuts == 1 && server.ProbeRequests > 0 &&
            Snapshot.ComputeHash(server.Contents) == merged.Hash &&
            new VerifiedBaseline(localFile, Remote, reopened.Identity, stateDirectory, null).Read()?.Encrypted.Hash == merged.Hash,
            "Intelligent publishes the reopened reconciliation through verified protection and readback");
        using var result = Vault.Open(localFile, Key(), default);
        var export = Path.Combine(folder, "peer-after-publish.bin");
        result.ExportAttachment(remoteEntry, remoteName, export);
        Require(result.PreviewAttachment(localEntry, localName).SequenceEqual(text) &&
            File.ReadAllBytes(export).SequenceEqual(binary), "both independent attachments survive publication byte for byte");
        Console.WriteLine("PASS sync mode transition: one GET and zero PUTs for Local merge only, followed after reopen by four vault GETs and one protected PUT. Both attachments retained.");
    }

    private static async Task ConflictEvidence(string folder, KdbxDocument shared, Snapshot seed, Guid original, Guid other,
        string stateDirectory, KdbxKey key)
    {
        using var local = shared.Clone();
        using var remote = shared.Clone();
        Modify(local, original, "secret from local", At.AddMinutes(5));
        Modify(remote, original, "secret from peer", At.AddMinutes(5));
        Modify(local, other, "local-only unrelated edit", At.AddMinutes(5));
        var left = Save(local, key);
        var right = Save(remote, key);
        var path = Path.Combine(folder, "conflict-evidence.kdbx");
        File.WriteAllBytes(path, left.Bytes);
        using var vault = Vault.Open(path, Key(), default);
        using var mock = new DavFixture(right.Bytes);
        using var client = new HttpClient(mock);
        var state = new VerifiedBaseline(path, Remote, vault.Identity, stateDirectory, null);
        Require(state.Commit(seed, seed, WriteProtection.None, "test"), "conflict ancestor");
        var sync = await VaultSync.Run(vault, client, Remote, new(SyncMode.Intelligent, true) { StateDirectory = stateDirectory }, default);
        Require(sync is { Result: SyncResult.ReviewRequired, Review: { Reason: SyncReviewReason.CompetingChanges, DirectEntryResolution: true } } &&
            mock.VaultAttempts == 0 && mock.ProbeRequests == 0, "typed conflict with verified single ancestor");
        var choices = vault.InspectCompeting(left, right, seed, default);
        Require(choices.Single(item => item.Id == original).CanChooseRemote &&
            !choices.Single(item => item.Id == other).CanChooseRemote &&
            choices.All(item => !item.Label.Contains("secret", StringComparison.Ordinal)), "confirmed competing entry with masked fields only");
        var recovery = new VaultRecovery(path, null);
        try
        {
            vault.ResolveRemoteEntry(left, right, seed, other, recovery, default);
            throw new InvalidOperationException("Unrelated unilateral revision was replaced.");
        }
        catch (PilotFailure error) when (error.Code == "conflict_review_required") { }
        vault.ResolveRemoteEntry(left, right, seed, original, recovery, default);
        Require(KdbxDocument.Field(vault.Document.FindEntry(original)!, "Password") == "secret from peer" &&
            KdbxDocument.Field(vault.Document.FindEntry(other)!, "Password") == "local-only unrelated edit" &&
            recovery.ReadSnapshot(left.Hash) is not null && recovery.ReadSnapshot(right.Hash) is not null,
            "explicit remote choice retains both originals and unrelated local edits");
    }

    private static async Task UnpublishedChain(string folder, KdbxDocument shared, Snapshot baseSnapshot, Guid original,
        Guid other, string stateDirectory, KdbxKey key)
    {
        using var edit = shared.Clone();
        Modify(edit, original, "local X", At.AddMinutes(8));
        var file = Path.Combine(folder, "unpublished.kdbx");
        File.WriteAllBytes(file, Save(edit, key).Bytes);
        using var initial = shared.Clone();
        Modify(initial, other, "remote Y", At.AddMinutes(10));
        using var vault = Vault.Open(file, Key(), CancellationToken.None);
        var state = new VerifiedBaseline(file, Remote, vault.Identity, stateDirectory, null);
        Require(state.Commit(baseSnapshot, baseSnapshot, WriteProtection.None, "synthetic"), "unpublished ancestor");
        var options = new SyncOptions(SyncMode.LocalOnly) { StateDirectory = stateDirectory };
        async Task<SyncOutcome> Visit(KdbxDocument version)
        {
            using var stub = new DavFixture(Save(version, key).Bytes);
            using var client = new HttpClient(stub);
            var result = await VaultSync.Run(vault, client, Remote, options, CancellationToken.None);
            Require(stub.VaultPuts == 0 && stub.ProbeRequests == 0, "unpublished chain never writes");
            return result;
        }
        Require((await Visit(initial)).Result == SyncResult.MergedLocally, "independent local and remote chain checkpoint");
        var third = vault.SetEntry(new(null, vault.Document.Identity, "local Z", "", "", "", null));
        using var advanced = initial.Clone();
        Modify(advanced, other, "new remote Y", At.AddMinutes(15));
        var fourth = Add(advanced, "remote W");
        var merged = await Visit(advanced);
        Require(merged.Result == SyncResult.MergedLocally &&
            KdbxDocument.Field(vault.Document.FindEntry(original)!, "Password") == "local X" &&
            KdbxDocument.Field(vault.Document.FindEntry(other)!, "Password") == "new remote Y" &&
            vault.Document.FindEntry(third) is not null && vault.Document.FindEntry(fourth) is not null,
            "unpublished chain preserves X, Y, Z and W");
        var current = Snapshot.ComputeHash(File.ReadAllBytes(file));
        var older = await Visit(initial);
        Require(older is { Result: SyncResult.ReviewRequired, Review.Reason: SyncReviewReason.Rollback } &&
            Snapshot.ComputeHash(File.ReadAllBytes(file)) == current && state.Read()?.Encrypted.Hash == baseSnapshot.Hash,
            "older fork requires review, leaving active file and baseline untouched");
        Console.WriteLine("PASS ancestry: chained unpublished X/Y/Z/W, older fork refused, original verified baseline retained.");
    }
}
