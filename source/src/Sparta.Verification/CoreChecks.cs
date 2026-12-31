using System.Net;
using System.Net.Http.Headers;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>
/// The Core regression suite run by the build: each Check* method asserts one behaviour against disposable vaults and a
/// loopback WebDAV server, and throws on the first failure. Partial files group checks by feature.
/// </summary>
internal static partial class CoreChecks
{
    private static readonly KdbxSettings Quick = new(KdbxCipher.Aes256, KdbxDerivation.Aes, false, 12);
    private static readonly DateTimeOffset At = DateTimeOffset.Parse("2024-10-03T15:00:00Z");
    private static readonly Uri Remote = new("https://sparta-test.invalid/vault.kdbx");

    internal static async Task Run()
    {
        await CheckManagedStorage();
        await CheckSyncSmoothness();
        CheckTwoInputReconciliation();
        await Check100NotesNewlines();
        Check095LocalHistory();
        Check095WebsiteIcons();
        Check095RecoveryRetention();
        Check095RecoveryComparison();
        await Check095OnePuxImport();
        Check100ImportedTag();
        await Pilot110();
        await Maintenance112();
        await Maintenance114();
        await Maintenance115();
        await Maintenance118();
        Maintenance119();
        await GroupCopy119();
        await Opening120();
        await Storage110();
        await Hello110();
        await Recovery110();
        Check095KeySeparation();
        await Check095FirstPublication();
        await Check095FolderListing();
        await Check095MasterPasswordChange();
        Check095Passphrases();
        Check095EntryHistoryChanges();
        Check095PasswordHealth();
        Check095MasterPasswordEstimate();
        await Check095Correction();
        await CheckR3BatchProcessInterruption();
        await CheckTwoInputPublication();
        var clock = DateTimeOffset.FromUnixTimeSeconds(59);
        Require(PasswordTools.Totp("12345678901234567890"u8, clock, 8) == "94287082", "RFC 6238 SHA1");
        Require(PasswordTools.Totp("12345678901234567890123456789012"u8, clock, 8, hash: System.Security.Cryptography.HashAlgorithmName.SHA256) == "46119246", "RFC 6238 SHA256");
        Require(PasswordTools.Totp("1234567890123456789012345678901234567890123456789012345678901234"u8, clock, 8, hash: System.Security.Cryptography.HashAlgorithmName.SHA512) == "90693936", "RFC 6238 SHA512");

        using var key = Key();
        using var shared = KdbxDocument.Create("Synthetic Core fixture", Quick);
        var original = Add(shared, "common original");
        var localOnly = Add(shared, "local original");
        var localAddition = Guid.NewGuid();
        var remoteAddition = Guid.NewGuid();
        var folder = Path.Combine(Path.GetTempPath(), "Sparta60-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var stateDirectory = Path.Combine(folder, "state");
            var baseline = Save(shared, key);
            var local = AddSnapshot(shared, key, "new local", localAddition);
            var remote = AddSnapshot(shared, key, "new remote", remoteAddition);
            using var left = KdbxFile.Open(local.Bytes, key);
            using var right = KdbxFile.Open(remote.Bytes, key);
            using (var merged = Reconciler.Merge(left, right, shared, shared, shared))
            {
                Require(merged.FindEntry(localAddition) is not null && merged.FindEntry(remoteAddition) is not null,
                    "independent additions");
                using var reopened = KdbxFile.Open(KdbxFile.Save(merged, key), key);
                Require(Reconciler.Equivalent(merged, reopened), "merge roundtrip");
            }

            using var editedLeft = shared.Clone();
            using var editedRight = shared.Clone();
            Modify(editedLeft, original, "local active secret", At.AddMinutes(-30));
            Modify(editedRight, localOnly, "independent remote", At.AddMinutes(5));
            using (var merged = Reconciler.Merge(editedLeft, editedRight, shared, shared, shared))
            {
                Require(KdbxDocument.Field(merged.FindEntry(original)!, "Password") == "local active secret", "skewed edit remains active");
                Require(KdbxDocument.Field(merged.FindEntry(localOnly)!, "Password") == "independent remote", "independent remote edit");
            }
            Modify(editedRight, original, "equal time competing secret", At.AddMinutes(-30));
            RejectMerge(() => Reconciler.Merge(editedLeft, editedRight, shared, shared, shared), "equal-time contention");

            using var remoteChanged = right.Clone();
            remoteChanged.FindEntry(original)!.Remove();
            RejectMerge(() => Reconciler.Merge(left, remoteChanged, shared, shared, shared), "missing identity without deletion");
            remoteChanged.DatabaseRoot.Element("DeletedObjects")!.Add(new XElement("DeletedObject",
                new XElement("UUID", KdbxDocument.Pack(original)), new XElement("DeletionTime", KdbxDocument.Time(At.AddMinutes(50)))));
            using (var acceptedDelete = Reconciler.Merge(left, remoteChanged, shared, shared, shared))
                Require(acceptedDelete.FindEntry(original) is null, "valid tombstone");
            RejectMerge(() => Reconciler.Merge(editedLeft, remoteChanged, shared, shared, shared), "deletion versus edit");

            using var remoteFuture = right.Clone();
            Modify(remoteFuture, original, "future edit", DateTimeOffset.UtcNow.AddDays(1));
            RejectMerge(() => Reconciler.Merge(left, remoteFuture, shared, shared, shared), "future clock");

            using var localMeta = left.Clone();
            using var remoteMeta = right.Clone();
            using var ancestorMeta = shared.Clone();
            var data = new XElement("CustomData", new XElement("Item", new XElement("Key", "fixture"), new XElement("Value", "old")));
            ancestorMeta.Metadata.Add(data);
            localMeta.Metadata.Add(new XElement(data));
            using (var noResurrection = Reconciler.Merge(localMeta, remoteMeta, ancestorMeta, ancestorMeta, ancestorMeta))
                Require(noResurrection.Metadata.Element("CustomData")?.Elements().Any() != true, "deleted custom key stays deleted");

            var phases = new[] { "recovery_snapshot_creation", "candidate_verification", "candidate_serialization",
                "reconciliation_checkpoint_commit", "local_replacement", "publication_intent_commit", "before_put",
                "put_response_received", "readback_before_baseline", "baseline_manifest_replacement" };
            foreach (var phase in phases)
            {
                var file = Path.Combine(folder, phase + ".kdbx");
                File.WriteAllBytes(file, local.Bytes);
                using var stub = new DavFixture(remote.Bytes);
                using var client = new HttpClient(stub, disposeHandler: false);
                var opts = new SyncOptions(SyncMode.Intelligent) { StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask };
                var raised = false;
                var published = phase is "put_response_received" or "readback_before_baseline" or "baseline_manifest_replacement";
                using (var vault = Vault.Open(file, Key(), CancellationToken.None))
                {
                    var state = new VerifiedBaseline(file, Remote, vault.Identity, stateDirectory, null);
                    Require(state.Commit(baseline, baseline, WriteProtection.None, "synthetic"), "baseline before fault");
                    var injecting = opts with { FailurePoint = point =>
                    {
                        if (point != phase) return;
                        raised = true;
                        if (point == "baseline_manifest_replacement") throw new IOException("Simulated storage failure.");
                        throw new Interrupted();
                    } };
                    try
                    {
                        var status = await VaultSync.Run(vault, client, Remote, injecting, CancellationToken.None);
                        Require(phase == "baseline_manifest_replacement" && status.Result == SyncResult.PublishedStatePending,
                            "storage write failure remains pending");
                    }
                    catch (Interrupted) { }
                    Require(raised && state.Read()?.Encrypted.Hash == baseline.Hash, "no baseline advancement at " + phase);
                }
                for (var restart = 0; restart < 2; restart++)
                {
                    using var vault = Vault.Open(file, Key(), CancellationToken.None);
                    var next = await VaultSync.Run(vault, client, Remote, opts with { Mode = SyncMode.LocalOnly }, CancellationToken.None);
                    Require(next.Result is not SyncResult.PublishUnconfirmed && stub.VaultPuts == (published ? 1 : 0),
                        "restart never blindly replays PUT at " + phase);
                    var state = new VerifiedBaseline(file, Remote, vault.Identity, stateDirectory, null);
                    Require(state.Read()?.Encrypted.Hash == (published ? Snapshot.ComputeHash(stub.Contents) : baseline.Hash),
                        "restart only commits verified published bytes at " + phase);
                }
            }

            var negative = Path.Combine(folder, "negative-cache.kdbx");
            File.WriteAllBytes(negative, local.Bytes);
            using (var mock = new DavFixture(remote.Bytes) { ProbePermitsTwoWinners = true })
            using (var client = new HttpClient(mock, disposeHandler: false))
            using (var vault = Vault.Open(negative, Key(), CancellationToken.None))
            {
                var options = new SyncOptions(SyncMode.Intelligent)
                {
                    StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask,
                    AuthenticationIdentity = "synthetic cache scope"
                };
                var state = new VerifiedBaseline(negative, Remote, vault.Identity, stateDirectory, null);
                Require(state.Commit(baseline, baseline, WriteProtection.None, "synthetic"), "baseline before probe");
                var refused = await VaultSync.Run(vault, client, Remote, options, CancellationToken.None);
                Require(refused.Result == SyncResult.PublicationUnavailable && mock.VaultPuts == 0, "two winners cannot authorize overwrite");
                var before = mock.Requests;
                var protectedProbeRequests = mock.ProbeRequests;
                var allowed = await VaultSync.Run(vault, client, Remote, options with { AllowServerOverwrite = true }, CancellationToken.None);
                Require(allowed.Result == SyncResult.Published && allowed.Protection == WriteProtection.Unconditional &&
                    mock.VaultPuts == 1 && mock.Requests - before == 5 && mock.ProbeRequests == protectedProbeRequests,
                    "warm negative cache uses four GETs and one explicitly authorized PUT");
            }

            await RemoteAdoption(folder, shared, original, stateDirectory, key);
            await WorkflowChecks.Run(folder);
            await ProtocolRegression(folder, shared, baseline, local, stateDirectory, key);
            await UnpublishedChain(folder, shared, baseline, original, localOnly, stateDirectory, key);
            await PublishAfterLocalMerge(folder, shared, baseline, stateDirectory, key);
            await ConflictEvidence(folder, shared, baseline, original, localOnly, stateDirectory, key);
            await HistoricalHierarchy(folder, stateDirectory, key);
            VerifyAttachmentRestoration(folder);
            await RecoveryCorruption(folder, stateDirectory);

            var same = Path.Combine(folder, "same.kdbx");
            File.WriteAllBytes(same, baseline.Bytes);
            using (var vault = Vault.Open(same, Key(), CancellationToken.None))
            using (var mock = new DavFixture(baseline.Bytes))
            using (var client = new HttpClient(mock, disposeHandler: false))
            {
                var opts = new SyncOptions(SyncMode.Intelligent) { StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask };
                var current = await VaultSync.Run(vault, client, Remote, opts, CancellationToken.None);
                Require(current.Result == SyncResult.AlreadyCurrent && mock.Requests == 1 && mock.VaultPuts == 0, "unchanged one GET");
                mock.Cached = true;
                try
                {
                    _ = await VaultSync.Run(vault, client, Remote, opts, CancellationToken.None);
                    throw new InvalidOperationException("A stale GET was accepted.");
                }
                catch (PilotFailure error) when (error.Code == "webdav_cached_response") { }
            }
            Console.WriteLine("PASS Core: RFC 6238, deterministic intent, clock skew, deletion, custom data, 10 fault phases with two restarts, and freshness.");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task RemoteAdoption(string folder, KdbxDocument baseline, Guid oldEntry, string stateDirectory, KdbxKey key)
    {
        foreach (var mode in Enum.GetValues<SyncMode>())
        foreach (var kind in new[] { "generator", "edit", "delete", "group", "move", "attachment", "reorder" })
        {
            using var localModel = baseline.Clone();
            using var remoteModel = baseline.Clone();
            remoteModel.Metadata.SetElementValue("Generator", "Other synthetic KDBX client");
            var entry = remoteModel.FindEntry(oldEntry)!;
            switch (kind)
            {
                case "generator": Add(remoteModel, "remote only"); break;
                case "edit": Modify(remoteModel, oldEntry, "changed active secret", At.AddMinutes(10)); break;
                case "delete":
                    entry.Remove();
                    remoteModel.DatabaseRoot.Element("DeletedObjects")!.Add(new XElement("DeletedObject",
                        new XElement("UUID", KdbxDocument.Pack(oldEntry)), new XElement("DeletionTime", KdbxDocument.Time(At.AddMinutes(10)))));
                    break;
                case "move":
                case "group":
                    var group = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())),
                        new XElement("Name", "Remote group"), KdbxDocument.Times(At));
                    remoteModel.RootGroup.Add(group);
                    if (kind == "move") { entry.Remove(); group.Add(entry); }
                    break;
                case "attachment":
                    remoteModel.Binaries.Add([1, 42, 99]);
                    entry.Add(new XElement("Binary", new XElement("Key", "synthetic.bin"), new XElement("Value", new XAttribute("Ref", "0"))));
                    break;
                case "reorder":
                    entry.Remove();
                    remoteModel.RootGroup.Add(entry);
                    break;
            }
            var seed = Save(baseline, key);
            var local = Save(localModel, key);
            var remote = Save(remoteModel, key);
            var path = Path.Combine(folder, $"adopt-{mode}-{kind}.kdbx");
            File.WriteAllBytes(path, local.Bytes);
            using var vault = Vault.Open(path, Key(), CancellationToken.None);
            var state = new VerifiedBaseline(path, Remote, vault.Identity, stateDirectory, null);
            Require(state.Commit(local, seed, WriteProtection.None, "fixture"), "verified remote ancestor");
            using var mock = new DavFixture(remote.Bytes);
            using var client = new HttpClient(mock, disposeHandler: false);
            var options = new SyncOptions(mode) { StateDirectory = stateDirectory, Delay = (_, _) => Task.CompletedTask };
            var outcome = await VaultSync.Run(vault, client, Remote, options, CancellationToken.None);
            Require(outcome.Result == SyncResult.RemoteAdopted, $"SYNC-001 {kind} in {mode}: {outcome.Result}, requests {mock.Requests}, probes {mock.ProbeRequests}");
            Require(mock.Requests == 1 && mock.VaultPuts == 0 && mock.ProbeRequests == 0 &&
                Vault.ReadFile(path).Hash == remote.Hash && state.Read()?.Encrypted.Hash == remote.Hash,
                "remote adoption installs exact remote bytes and advances baseline");
            var repeat = await VaultSync.Run(vault, client, Remote, options with { Mode = SyncMode.Intelligent }, CancellationToken.None);
            Require(repeat.Result == SyncResult.AlreadyCurrent && mock.Requests == 2 && mock.VaultPuts == 0,
                "repeated sync after adoption needs only GET");
        }
        Console.WriteLine("PASS SYNC-001: seven remote-only cases in both modes, exact ciphertext, one GET and no probes.");
    }

    private static void RejectMerge(Func<KdbxDocument> attempt, string label)
    {
        try { using var result = attempt(); }
        catch (PilotFailure error) when (error.Code == "semantic_integrity") { return; }
        throw new InvalidOperationException("Unsafe merge: " + label);
    }


    private static void Check100ImportedTag()
    {
        var items = new Sparta.Import.ImportedItem[]
        {
            new() { Title = "Synthetic untagged login", Category = "Login" },
            new() { Title = "Synthetic tagged login", Category = "Login", Tags = ["work", "IMPORTED", "imported"], Favorite = true },
            new() { Title = "Synthetic archived note", Category = "Secure Note", Archived = true, Tags = ["old"] }
        };
        var vaults = new[] { new Sparta.Import.ImportedVault("Synthetic account", "Synthetic import", "", items) };
        foreach (var groupPerVault in new[] { false, true })
        {
            using var model = KdbxDocument.Create("Synthetic import tag fixture", Quick);
            ImportMapping.Populate(model, vaults, groupPerVault);
            var manual = Add(model, "Synthetic manual entry");
            using var key = Key();
            using var reopened = KdbxFile.Open(KdbxFile.Save(model, key), key);
            foreach (var item in items)
            {
                var entry = reopened.RootGroup.Descendants("Entry")
                    .Single(e => KdbxDocument.Field(e, "Title") == item.Title);
                var tags = ((string?)entry.Element("Tags") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
                Require(tags.Count(t => t.Equals("imported", StringComparison.OrdinalIgnoreCase)) == 1 &&
                    tags.Contains("imported", StringComparer.Ordinal), "import tag present once after encrypted reopen");
                Require(item.Tags.Where(t => !t.Equals("imported", StringComparison.OrdinalIgnoreCase))
                    .All(t => tags.Contains(t, StringComparer.Ordinal)), "existing 1Password tags preserved");
                if (item.Favorite) Require(tags.Contains("Favorite"), "import favorite preserved");
                if (item.Category != "Login") Require(tags.Contains("1Password " + item.Category), "import category preserved");
                if (item.Archived) Require((string?)entry.Parent?.Element("Name") == "Archive", "archived import placement preserved");
            }
            Require(reopened.FindEntry(manual)!.Element("Tags") is null, "manual entry not marked imported");
        }
    }

    private static Guid Add(KdbxDocument document, string title, Guid? id = null)
    {
        var identifier = id ?? Guid.NewGuid();
        var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(identifier)), KdbxDocument.Times(At));
        document.RootGroup.Add(entry);
        KdbxDocument.SetField(entry, "Title", title, false);
        KdbxDocument.SetField(entry, "Password", "synthetic secret", true);
        return identifier;
    }

    private static Snapshot AddSnapshot(KdbxDocument shared, KdbxKey key, string title, Guid id)
    {
        using var copy = shared.Clone();
        Add(copy, title, id);
        return Save(copy, key);
    }

    private static void Modify(KdbxDocument document, Guid id, string secret, DateTimeOffset at)
    {
        var entry = document.FindEntry(id)!;
        KdbxDocument.SetField(entry, "Password", secret, true);
        entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(at));
    }

    private static Snapshot Save(KdbxDocument document, KdbxKey key) => new(KdbxFile.Save(document, key));
    private static KdbxKey Key() => KdbxKey.Create("Core disposable test password");
    private static void Require(bool expected, string label)
    {
        if (!expected) throw new InvalidOperationException("Core regression: " + label);
    }

    private sealed class Interrupted : Exception { }

    private sealed class DavFixture(byte[] initial) : HttpMessageHandler
    {
        private readonly Dictionary<string, byte[]> probes = [];
        internal byte[] Contents { get; set; } = initial;
        internal int VaultPuts { get; private set; }
        internal int Requests { get; private set; }
        internal bool Cached { get; set; }
        internal TimeSpan Latency { get; set; }
        internal bool Offline { get; set; }
        internal string TagSalt { get; set; } = "";
        internal bool WeakVault { get; set; }
        internal bool MissingVaultTag { get; set; }
        internal int ConditionalReads { get; private set; }
        internal int NotModifiedResponses { get; private set; }
        internal bool ProbePermitsTwoWinners { get; init; }
        internal int ProbeRequests { get; private set; }
        internal int VaultAttempts { get; private set; }
        internal int VaultReads { get; private set; }
        internal bool Weak { get; init; }
        internal bool Missing { get; init; }
        internal bool RejectWeak { get; init; }
        internal bool IgnoreProbePreconditions { get; init; }
        internal bool ReuseProbeValidator { get; init; }
        internal bool WeakOnFirstReadPerRevision { get; init; }
        internal bool RejectNextVaultPut { get; set; }
        internal bool LoseUploadResponse { get; init; }
        internal bool DropUpload { get; init; }
        internal int ChangeAtVaultRead { get; init; }
        internal byte[]? NextRemote { get; init; }
        internal byte[]? OnRejectionRemote { get; init; }
        internal int FailAtVaultRead { get; init; }
        internal byte[]? InterveningBeforePut { get; init; }
        internal bool InterveningInstalled { get; private set; }
        private readonly HashSet<string> showedTag = [];
        private readonly HashSet<string> competingProbes = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (Offline) throw new HttpRequestException(HttpRequestError.ConnectionError, "Synthetic outage");
            if (Latency > TimeSpan.Zero) await Task.Delay(Latency, token);
            var body = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(token);
            var path = request.RequestUri!.AbsolutePath;
            lock (probes)
            {
                Requests++;
                var isVault = path == Remote.AbsolutePath;
                if (!isVault) ProbeRequests++;
                if (isVault && request.Method == HttpMethod.Get)
                {
                    VaultReads++;
                    if (VaultReads == FailAtVaultRead) return new(HttpStatusCode.ServiceUnavailable);
                    if (VaultReads == ChangeAtVaultRead && NextRemote is not null) Contents = NextRemote;
                }
                if (isVault && request.Method == HttpMethod.Put && InterveningBeforePut is not null)
                {
                    Contents = InterveningBeforePut;
                    InterveningInstalled = true;
                }
                var bytes = isVault ? Contents : probes.GetValueOrDefault(path);
                var hash = bytes is null ? "" : ReuseProbeValidator && !isVault ? "reused" : Snapshot.ComputeHash(bytes);
                var isWeak = Weak || (WeakOnFirstReadPerRevision && request.Method == HttpMethod.Get && bytes is not null &&
                    showedTag.Add(path + hash));
                var tag = bytes is null || Missing || isVault && MissingVaultTag ? null :
                    new EntityTagHeaderValue("\"" + hash + (isVault ? TagSalt : "") + "\"", isWeak || isVault && WeakVault);
                if (request.Method == HttpMethod.Get)
                {
                    if (bytes is null) return new(HttpStatusCode.NotFound);
                    if (isVault && request.Headers.IfNoneMatch.Count > 0)
                    {
                        ConditionalReads++;
                        if (tag is { IsWeak: false } && request.Headers.IfNoneMatch.Any(value => value.Equals(tag)))
                        {
                            NotModifiedResponses++;
                            var unchanged = new HttpResponseMessage(HttpStatusCode.NotModified);
                            unchanged.Headers.ETag = tag;
                            if (Cached) unchanged.Headers.Age = TimeSpan.FromSeconds(1);
                            return unchanged;
                        }
                    }
                    var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
                    response.Headers.ETag = tag;
                    if (Cached) response.Headers.Age = TimeSpan.FromSeconds(1);
                    return response;
                }
                if (request.Method != HttpMethod.Put || body is null)
                    throw new InvalidOperationException("Unexpected request method.");
                if (isVault)
                {
                    VaultAttempts++;
                    if (RejectNextVaultPut)
                    {
                        RejectNextVaultPut = false;
                        if (OnRejectionRemote is not null) Contents = OnRejectionRemote;
                        return new(HttpStatusCode.PreconditionFailed);
                    }
                    if (DropUpload) throw new HttpRequestException("Synthetic interrupted PUT.");
                }
                var competing = !isVault && request.Headers.ConnectionClose == true && ProbePermitsTwoWinners;
                var allowSecondWinner = competing && !competingProbes.Add(path);
                if ((!allowSecondWinner && request.Headers.IfMatch.Count > 0 &&
                    !(IgnoreProbePreconditions && !isVault && bytes is not null) &&
                    (!request.Headers.IfMatch.Any(value => value.Equals(tag)) || RejectWeak && request.Headers.IfMatch.Any(value => value.IsWeak))) ||
                    (request.Headers.IfNoneMatch.Count > 0 && bytes is not null))
                    return new(HttpStatusCode.PreconditionFailed);
                if (isVault)
                {
                    Contents = body;
                    VaultPuts++;
                    if (LoseUploadResponse) throw new HttpRequestException("Synthetic lost PUT response.");
                }
                else probes[path] = body;
                return new(bytes is null ? HttpStatusCode.Created : HttpStatusCode.NoContent);
            }
        }
    }
}
