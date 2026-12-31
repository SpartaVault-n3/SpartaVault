using System.Net;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task CheckTwoInputPublication()
    {
        using var key = Key();
        using var shared = KdbxDocument.Create("Disposable R3 publication", Quick);
        _ = Add(shared, "Unchanged");
        using var local = shared.Clone();
        var own = Add(local, "Local edit");
        using var peer = shared.Clone();
        var remoteA = Add(peer, "Remote A");
        var first = Save(peer, key);
        var remoteB = Add(peer, "Remote B");
        var second = Save(peer, key);
        var started = Save(local, key);
        var folder = Directory.CreateTempSubdirectory("Sparta-r3-loop-").FullName;
        try
        {
            await VerifyPublication();
            await VerifyBound();
            await VerifyUncertainRestart();
            await VerifyPolicy();
            await VerifyDivergentReadback();
            await VerifyResidualOptimisticRace();
            Console.WriteLine("PASS R3 two-input HTTP: changed remote remerge, verified single PUT, five-iteration bound, uncertain restart and policy.");

            async Task VerifyPublication()
            {
                using var server = new DavFixture(first.Bytes) { ChangeAtVaultRead = 2, NextRemote = second.Bytes };
                using var client = new HttpClient(server);
                var managed = Directory.CreateDirectory(Path.Combine(folder, "managed-publication")).FullName;
                var credentials = new MemoryCredentials();
                var manager = new ManagedVaults(() => managed, credentials);
                var profiles = new ProfileStore(Path.Combine(folder, "publication-profiles.json"));
                var original = Path.Combine(folder, "publication.kdbx");
                File.WriteAllBytes(original, started.Bytes);
                var profile = profiles.Save(new(Guid.NewGuid(), "R3 synthetic vault", original, Remote.AbsoluteUri, "test"));
                using var vault = manager.Open(profiles, profile, Key(), default);
                var established = vault.ActiveEnvelope!.KeyId;
                var options = Options("publication");
                var result = await TwoInputSync.Run(vault, client, Remote, options, false, default);
                Require(result.Result == SyncResult.Published && result.Protection == WriteProtection.Unconditional &&
                    server.VaultPuts == 1 && server.VaultReads == 5 && server.ProbeRequests == 0,
                    "changed final GET restarts reconciliation before one eligible, verified PUT");
                using var saved = KdbxFile.Open(server.Contents, key);
                Require(saved.FindEntry(own) is not null && saved.FindEntry(remoteA) is not null && saved.FindEntry(remoteB) is not null,
                    "publication retains all revisions from successive inputs");
                var state = vault.Baseline(Remote, options.StateDirectory, null);
                Require(!File.Exists(state.Manifest) && !Directory.EnumerateFiles(state.DirectoryPath, "*.kdbx").Any(),
                    "no routine third database or baseline blob");
                Require(vault.ActiveEnvelope.KeyId == established && credentials.Records.Count == 1 &&
                    File.ReadAllBytes(vault.Path).AsSpan(0, 4).SequenceEqual("SVE!"u8) &&
                    vault.Recovery(store: RecoveryStore.PreviousVersions).List(vault.Identity).Count() == 2,
                    "successive peer inputs preserve a single active envelope generation and each distinct prior committed revision");
                var next = await TwoInputSync.Run(vault, client, Remote, options, false, default);
                Require(next.Result == SyncResult.AlreadyCurrent && server.VaultReads == 6 && server.VaultPuts == 1,
                    "exact equality uses one GET and no publication");
            }

            async Task VerifyBound()
            {
                using var changing = shared.Clone();
                var snapshots = new List<byte[]>();
                var accepted = new List<Guid>();
                for (var index = 0; index < 6; index++)
                {
                    accepted.Add(Add(changing, $"Remote revision {index}"));
                    snapshots.Add(Save(changing, key).Bytes);
                }
                using var server = new ChangingPeer(snapshots);
                using var client = new HttpClient(server);
                using var vault = OpenFixture("bounded");
                var result = await TwoInputSync.Run(vault, client, Remote, Options("bounded"), false, default);
                Require(result.Result == SyncResult.RemoteChanged && server.Reads == 6 && server.Puts == 0 &&
                    accepted.Take(5).All(id => vault.Document.FindEntry(id) is not null),
                    "continuous remote activity preserves accepted revisions at the five-iteration boundary");
            }

            async Task VerifyUncertainRestart()
            {
                using var server = new ChangingPeer([first.Bytes]) { FailReadback = true };
                using var client = new HttpClient(server);
                var options = Options("restart");
                string path;
                using (var vault = OpenFixture("restart"))
                {
                    path = vault.Path;
                    try
                    {
                        await TwoInputSync.Run(vault, client, Remote, options, false, default);
                        throw new InvalidOperationException("Expected readback failure.");
                    }
                    catch (PilotFailure error) when (error.Stage == "publish_readback") { }
                }
                server.FailReadback = false;
                using var restarted = Vault.Open(path, Key(), default);
                var result = await TwoInputSync.Run(restarted, client, Remote, options, false, default);
                Require(result.Result == SyncResult.AlreadyCurrent && server.Puts == 1, "restart verifies the intended bytes and never blindly repeats the PUT");
            }

            async Task VerifyPolicy()
            {
                using var withoutValidator = new ChangingPeer([first.Bytes]);
                using var defaultClient = new HttpClient(withoutValidator);
                using var defaultVault = OpenFixture("policy-default");
                var fallback = await TwoInputSync.Run(defaultVault, defaultClient, Remote, Options("policy-default"), true, default);
                Require(fallback.IsVerifiedCurrent && fallback.Protection == WriteProtection.Unconditional &&
                    withoutValidator.Puts == 1 && withoutValidator.Reads == 4 &&
                    defaultVault.Document.FindEntry(remoteA) is not null,
                    "a missing strong validator uses verified optimistic publication even with prior conditional proof");

                using var protectedServer = new DavFixture(first.Bytes) { RejectNextVaultPut = true, OnRejectionRemote = second.Bytes };
                using var protectedClient = new HttpClient(protectedServer);
                var options = Options("policy-protected");
                await Dav.VerifyConditions(protectedClient, new Uri(Remote, "spartasync-probe-r3.bin"), default, null, options: options);
                var probes = protectedServer.ProbeRequests;
                using var protectedVault = OpenFixture("policy-protected");
                var verified = await TwoInputSync.Run(protectedVault, protectedClient, Remote, options, true, default);
                Require(verified.Result == SyncResult.Published && verified.Protection == WriteProtection.Strong &&
                    protectedServer.VaultAttempts == 2 && protectedServer.VaultPuts == 1 && protectedServer.ProbeRequests == probes &&
                    protectedVault.Document.FindEntry(remoteB) is not null,
                    "verified atomics use If-Match, remerge after 412 and avoid automatic probes");
            }

            async Task VerifyDivergentReadback()
            {
                using var server = new DavFixture(first.Bytes) { ChangeAtVaultRead = 3, NextRemote = second.Bytes };
                using var client = new HttpClient(server);
                using var vault = OpenFixture("divergent-readback");
                var result = await TwoInputSync.Run(vault, client, Remote, Options("divergent-readback"), false, default);
                Require(result.IsVerifiedCurrent && server.VaultPuts == 2 &&
                    vault.Document.FindEntry(remoteB) is not null && vault.Document.FindEntry(own) is not null,
                    "changed authenticated readback is reconciled without blindly replaying the prior publication bytes");
            }

            async Task VerifyResidualOptimisticRace()
            {
                using var server = new ChangingPeer([first.Bytes]) { InterveningSyntheticWrite = second.Bytes };
                using var client = new HttpClient(server);
                using var vault = OpenFixture("optimistic-race");
                var result = await TwoInputSync.Run(vault, client, Remote, Options("optimistic-race"), false, default);
                Require(result.IsVerifiedCurrent && result.Protection == WriteProtection.Unconditional &&
                    server.InterveningWriteObserved && vault.Document.FindEntry(remoteB) is null,
                    "a controlled intervening write demonstrates the residual race even when exact readback succeeds");
            }

            Vault OpenFixture(string scenario)
            {
                var path = Path.Combine(folder, scenario + ".kdbx");
                File.WriteAllBytes(path, started.Bytes);
                return Vault.Open(path, Key(), default);
            }

            SyncOptions Options(string scenario) => new(SyncMode.Intelligent)
            {
                StateDirectory = Path.Combine(folder, scenario),
                Delay = static (_, _) => Task.CompletedTask
            };
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private sealed class ChangingPeer(IReadOnlyList<byte[]> bodies) : HttpMessageHandler
    {
        private byte[]? published;
        public int Reads { get; private set; }
        public int Puts { get; private set; }
        public bool FailReadback { get; set; }
        public byte[]? InterveningSyntheticWrite { get; init; }
        public bool InterveningWriteObserved { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Method == HttpMethod.Put)
            {
                Puts++;
                if (InterveningSyntheticWrite is { } concurrent)
                {
                    published = concurrent;
                    InterveningWriteObserved = true;
                }
                published = await request.Content!.ReadAsByteArrayAsync(token);
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method != HttpMethod.Get) throw new InvalidOperationException("Unexpected verification request.");
            if (published is not null && FailReadback) return new(HttpStatusCode.ServiceUnavailable);
            var bytes = published ?? bodies[Math.Min(Reads, bodies.Count - 1)];
            Reads++;
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
        }
    }
}
