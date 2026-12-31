using System.Diagnostics;
using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static void CheckManagedGenerations(string folder)
    {
        const string password = "Synthetic generation check";
        var source = Path.Combine(folder, "generations.kdbx");
        var profileStore = new ProfileStore(Path.Combine(folder, "generations-profiles.json"));
        var profile = profileStore.Save(new(Guid.NewGuid(), "Generations", source, Remote.AbsoluteUri, "test"));
        var storage = Directory.CreateDirectory(Path.Combine(folder, "generation-store")).FullName;
        var credentials = new MemoryCredentials();
        var manager = new ManagedVaults(() => storage, credentials);
        using (Vault.Create(source, "Generations", KdbxKey.Create(password), default, Quick)) { }
        using (manager.Open(profileStore, profile, KdbxKey.Create(password), default)) { }
        profile = profileStore.FindByVaultPath(source)!;
        var path = profile.VaultPath;
        var activeBytes = File.ReadAllBytes(path);
        var ancestry = new List<string>();
        var keys = new HashSet<string>();
        var ids = new HashSet<Guid>();
        Guid pinned;
        string pinHash;
        string identity;
        using (var oldest = manager.Open(profileStore, profile, KdbxKey.Create(password), default))
        {
            pinned = oldest.ActiveEnvelope!.KeyId;
            pinHash = oldest.SavedHash;
            identity = oldest.Identity;
            var snapshot = oldest.Save();
            oldest.Recovery().Preserve(snapshot, "competing_local");
            var previous = oldest.ActiveEnvelope!;
            using (var another = manager.Open(profileStore, profile, KdbxKey.Create(password), default))
            {
                Require(another.SavedHash == pinHash && another.ActiveEnvelope!.KeyId != previous.KeyId &&
                    !activeBytes.SequenceEqual(File.ReadAllBytes(path)), "authenticated opening changes only the outer generation");
                ExpectFailure(() => oldest.Save(), "vault_generation_obsolete");
                using var output = new MemoryStream();
                ExpectFailure(() => previous.Write(output, snapshot, EnvelopePurpose.Baseline, "obsolete"), "vault_generation_obsolete");
            }
        }

        // D-095-10: a recovery copy beyond the five newest survives only while a pending state record names it.
        File.WriteAllText(Path.Combine(Path.GetDirectoryName(path)!, "pending-review-synthetic.json"), $"{{\"Local\":\"{pinHash}\"}}");
        for (var index = 0; index < 7; index++)
        {
            using var opened = manager.Open(profileStore, profile, KdbxKey.Create(password), default);
            var id = opened.ActiveEnvelope!.KeyId;
            Require(ids.Add(id) && keys.Add(Snapshot.ComputeHash(credentials.Records[(profile.Id, id)])),
                "seven successful opens generate independently randomized credentials");
            ancestry.Add(opened.SavedHash);
            opened.SetEntry(new(null, opened.Document.Identity, $"Generation {index}", "", "", "", null));
            opened.Save();
        }

        using var final = manager.Open(profileStore, profile, KdbxKey.Create(password), default);
        var generation = final.ActiveEnvelope!;
        var previousVersions = final.Recovery(store: RecoveryStore.PreviousVersions);
        var ordinary = previousVersions.List(identity).ToArray();
        Require(ordinary.Select(item => item.Hash).ToHashSet().SetEquals(ancestry.TakeLast(5)),
            "exactly five most recent distinct versions, excluding active, survive");
        foreach (var version in ordinary)
            Require(previousVersions.ReadSnapshot(version.Hash)?.Hash == version.Hash, "historical keys authenticate the exact original bytes");
        Require(final.Recovery().ReadSnapshot(pinHash)?.Hash == pinHash && credentials.Records.ContainsKey((profile.Id, pinned)),
            "evidence a pending record names, and its generation, survive ordinary cleanup");
        Require(ids.Any(id => !credentials.Records.ContainsKey((profile.Id, id))),
            "unreferenced generations are retired");
        var activeHash = final.SavedHash;
        using (var wrong = KdbxKey.Create("Incorrect synthetic credential"))
        {
            try { using var result = manager.Open(profileStore, profile, wrong, default); throw new InvalidOperationException("Unexpected authentication."); }
            catch (KdbxAuthenticationException) { }
        }
        using (var alreadyCancelled = new CancellationTokenSource())
        {
            alreadyCancelled.Cancel();
            using var key = KdbxKey.Create(password);
            try { using var result = manager.Open(profileStore, profile, key, alreadyCancelled.Token); throw new InvalidOperationException("Unexpected opening."); }
            catch (OperationCanceledException) { }
        }
        Require(generation.Generations.Open().KeyId == generation.KeyId, "failed and cancelled authentication leave the generation intact");

        foreach (var step in new[] { "credential_provisioned", "candidate_verified", "anchor_committed" })
        {
            var current = generation.Generations.Open();
            var snapshot = current.Read(path, EnvelopePurpose.Active, "active");
            try
            {
                current.Generations.Rotate(snapshot, final.Document.Identity, default,
                    phase => { if (phase == step) throw new IOException("Synthetic interruption"); });
                throw new InvalidOperationException("Interruption was not reached.");
            }
            catch (IOException error) when (error.Message == "Synthetic interruption") { }
            var restarted = current.Generations.Open();
            Require(restarted.Read(path, EnvelopePurpose.Active, "active").Hash == activeHash &&
                (restarted.KeyId != current.KeyId) == (step == "anchor_committed"), "transition recovers atomically at " + step);
        }
        var live = generation.Generations.Open();
        var currentBytes = File.ReadAllBytes(path);
        File.WriteAllBytes(path, activeBytes);
        ExpectFailure(() => live.Read(path, EnvelopePurpose.Active, "active"), "vault_envelope_invalid");
        File.WriteAllBytes(path, currentBytes);
        var historicalBytes = File.ReadAllBytes(Path.Combine(final.Recovery().Folder, pinHash + ".kdbx"));
        var originalPin = credentials.Records[(profile.Id, pinned)];
        credentials.Delete(profile.Id, pinned);
        ExpectFailure(() => final.Recovery().ReadSnapshot(pinHash), "vault_envelope_key_unavailable");
        Require(File.ReadAllBytes(Path.Combine(final.Recovery().Folder, pinHash + ".kdbx")).SequenceEqual(historicalBytes),
            "missing historical credentials preserve their referenced ciphertext");
        credentials.Write(profile.Id, pinned, originalPin);

        var obsolete = generation.Generations.Open();
        var activeBeforeTrial = obsolete.Read(path, EnvelopePurpose.Active, "active");
        var replacement = obsolete.Generations.Rotate(activeBeforeTrial, final.Document.Identity, default);
        credentials.DeleteFailure = obsolete.KeyId;
        replacement.Generations.RetireUnreferenced(activeHash);
        Require(credentials.Records.ContainsKey((profile.Id, obsolete.KeyId)), "interrupted credential cleanup retains obsolete material");
        replacement.Generations.RetireUnreferenced(activeHash);
        Require(!credentials.Records.ContainsKey((profile.Id, obsolete.KeyId)) &&
            credentials.Records.ContainsKey((profile.Id, pinned)), "retry retires only the generation without references");

        live = replacement;
        currentBytes = File.ReadAllBytes(path);
        credentials.Delete(profile.Id, live.KeyId);
        ExpectFailure(() => live.Read(path, EnvelopePurpose.Active, "active"), "vault_envelope_key_unavailable");

        var selected = manager.AvailableRecovery(profile).First(item => item.Hash == pinHash);
        using (var recovered = manager.Recover(profileStore, profile, KdbxKey.Create(password), selected, null, default))
        {
            Require(recovered.SavedHash == pinHash && recovered.Identity == identity &&
                recovered.ActiveEnvelope!.KeyId != live.KeyId && recovered.Recovery().RestoreReviewPending &&
                Directory.EnumerateFiles(Path.GetDirectoryName(path)!, "retained-prior-active.kdbx", SearchOption.AllDirectories)
                    .Any(file => File.ReadAllBytes(file).SequenceEqual(currentBytes)),
                "missing active credential recovers selected authenticated history with a new key and retains prior ciphertext");
        }
        using (var current = manager.Open(profileStore, profile, KdbxKey.Create(password), default))
            credentials.Delete(profile.Id, current.ActiveEnvelope!.KeyId);
        using (var fromWebDav = manager.Recover(profileStore, profile, KdbxKey.Create(password), null, activeBeforeTrial, default))
            Require(fromWebDav.SavedHash == activeHash && fromWebDav.Identity == identity &&
                fromWebDav.Recovery().RestoreReviewPending, "explicit WebDAV recovery authenticates identity and retains the publication barrier");

        Console.WriteLine("PASS SEC-092-01-R2: seven opens, five distinct versions, pinned keys, rollback and stale writes refused, interrupted activation and cleanup, missing-key recovery.");

        static void ExpectFailure(Action action, string expected)
        {
            try { action(); }
            catch (PilotFailure error) when (error.Code == expected) { return; }
            throw new InvalidOperationException("Expected generation refusal " + expected);
        }
    }

    private static async Task MeasureManagedOpening(string folder)
    {
        const string password = "Synthetic rotation benchmark";
        using var credentials = new TimedEnvelopeCredentials();
        foreach (var size in new[] { 0, 64, 1024, 8192 })
        {
            var fixture = Directory.CreateDirectory(Path.Combine(folder, $"rotation-{size}")).FullName;
            var profiles = new ProfileStore(Path.Combine(fixture, "profiles.json"));
            var source = Path.Combine(fixture, "source.kdbx");
            var file = Path.Combine(fixture, "attachment.bin");
            File.WriteAllBytes(file, RandomNumberGenerator.GetBytes(size * 1024));
            using (var vault = Vault.Create(source, "Rotation measure", KdbxKey.Create(password), default, Quick))
            {
                var entry = vault.SetEntry(new(null, vault.Document.Identity, "Synthetic attachment", "", "", "", null));
                if (size > 0) vault.AddAttachment(entry, file);
                vault.Save();
            }

            var profile = profiles.Save(new(Guid.NewGuid(), "Measure", source, Remote.AbsoluteUri, "test"));
            var storage = Directory.CreateDirectory(Path.Combine(fixture, "managed")).FullName;
            var manager = new ManagedVaults(() => storage, credentials);
            using (manager.Open(profiles, profile, KdbxKey.Create(password), default)) { }
            profile = profiles.FindByVaultPath(source)!;
            using (var seeded = manager.Open(profiles, profile, KdbxKey.Create(password), default))
            {
                for (var index = 0; index < 7; index++)
                {
                    if (index % 2 == 0) seeded.Recovery().Preserve(seeded.Save(), "competing_local");
                    seeded.SetEntry(new(null, seeded.Document.Identity, $"Synthetic version {index}", "", "", "", null));
                    seeded.Save();
                }
                Require(seeded.Recovery(store: RecoveryStore.PreviousVersions).List(seeded.Identity).Count() == 5 &&
                    seeded.Recovery().List(seeded.Identity).Count() == 4, "benchmark retains five ordinary and four pinned versions");
            }
            credentials.ReadMilliseconds = 0;
            var measure = Stopwatch.StartNew();
            using var opened = manager.Open(profiles, profile, KdbxKey.Create(password), default, rotate: false);
            var authenticated = measure.Elapsed.TotalMilliseconds;
            var before = credentials.ReadMilliseconds;
            measure.Restart();
            opened.RotateEnvelope(default);
            var rotation = measure.Elapsed.TotalMilliseconds;
            Require(opened.Recovery(store: RecoveryStore.PreviousVersions).List(opened.Identity).Count() +
                opened.Recovery().List(opened.Identity).Count() == VaultRecovery.RetainedRecoveryCopies,
                "opening keeps five snapshots in total across previous versions and recovery copies (D-095-10)");
            Console.WriteLine($"Managed open {size} KiB attachment: authenticate {authenticated:F2} ms, rotate {rotation:F2} ms, native credential reads within rotation {credentials.ReadMilliseconds - before:F2} ms.");

            var prior = opened.Save();
            using var peer = new DavFixture(prior.Bytes);
            using var client = new HttpClient(peer);
            var keyCount = credentials.CountFor(profile.Id);
            opened.SetEntry(new(null, opened.Document.Identity, "Measured R3 publication", "", "", "", null));
            measure.Restart();
            var change = opened.Save();
            var localSave = measure.Elapsed.TotalMilliseconds;
            var sizeOnDisk = new FileInfo(opened.Path).Length;
            var measurements = new List<Dictionary<string, object?>>();
            var diagnostics = new PilotOperation(record => measurements.Add(record));
            measure.Restart();
            var outcome = await TwoInputSync.Run(opened, client, Remote, new(SyncMode.Intelligent), false, default, diagnostics);
            var operation = measure.Elapsed.TotalMilliseconds;
            var ordinary = opened.Recovery(store: RecoveryStore.PreviousVersions).List(opened.Identity).Count();
            Require(outcome.IsVerifiedCurrent && peer.VaultReads == 4 && peer.VaultPuts == 1 && peer.ProbeRequests == 0 &&
                keyCount == credentials.CountFor(profile.Id) && ordinary is > 0 and <= 5 && sizeOnDisk == change.Bytes.Length + 104,
                "measured R3 sync preserves the active generation and at most five ordinary versions using four GETs and one PUT");
            Console.WriteLine($"R3 publication {size} KiB attachment: payload={change.Bytes.Length} bytes; local_save={localSave:F1} ms; total={operation:F1} ms; GETs={peer.VaultReads}; PUTs={peer.VaultPuts}; ordinary={ordinary}; scoped credentials incl. anchor={keyCount}.");
            foreach (var row in measurements.Where(result => result.ContainsKey("duration_ms") &&
                (result["event"] is "http_body" or "two_input_kdbx_authenticated" or "two_input_model_reconciled" or "two_input_candidate_checked" ||
                 result["event"] is "http_response" && result.GetValueOrDefault("method") is "PUT")))
                Console.WriteLine($"  {row["event"]} {row.GetValueOrDefault("stage")} {row["duration_ms"]} ms");
        }
    }

    private sealed class TimedEnvelopeCredentials : IManagedKeyCredentials, IDisposable
    {
        private readonly WindowsManagedKeyCredentials native = new(vaultEnvelope: true);
        private readonly HashSet<(Guid Profile, Guid Record)> records = [];
        public double ReadMilliseconds { get; set; }
        public int CountFor(Guid profile) => records.Count(record => record.Profile == profile);

        public void Write(Guid profile, Guid record, byte[] key)
        {
            native.Write(profile, record, key);
            records.Add((profile, record));
        }

        public byte[]? Read(Guid profile, Guid record)
        {
            var timer = Stopwatch.StartNew();
            try { return native.Read(profile, record); }
            finally { ReadMilliseconds += timer.Elapsed.TotalMilliseconds; }
        }

        public void Delete(Guid profile, Guid record)
        {
            native.Delete(profile, record);
            records.Remove((profile, record));
        }

        public void Dispose()
        {
            foreach (var (profile, record) in records) native.Delete(profile, record);
        }
    }
}
