using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // D-095-08: an explicit upload publishes a vault into an empty WebDAV location with the ordinary publication guarantees.
    private static async Task Check095FirstPublication()
    {
        var folder = Directory.CreateTempSubdirectory("Sparta095-first-publication-");
        try
        {
            var profiles = new ProfileStore(Path.Combine(folder.FullName, "profiles.json"));
            var credentials = new MemoryCredentials();
            var managedRoot = Directory.CreateDirectory(Path.Combine(folder.FullName, "managed")).FullName;
            var manager = new ManagedVaults(() => managedRoot, credentials);
            var keys = new ManagedKeys(() => Path.Combine(folder.FullName, "keyfiles"), credentials, _ => { });
            using var key = KdbxKey.Create("Synthetic first publication password");
            using var seed = KdbxDocument.Create("Disposable first publication vault", Quick);
            _ = Add(seed, "Entry to upload");
            var initial = Save(seed, key);
            var path = Path.Combine(folder.FullName, "first.kdbx");
            Vault.SaveEncryptedCopy(path, initial);
            var profile = profiles.Save(new(Guid.NewGuid(), "Disposable first publication vault", path, Remote.AbsoluteUri, "test"));
            await using var session = new VaultSession();
            await session.OpenProfileAsync(profiles, profile, keys, manager, "Synthetic first publication password", null, true, false, default);
            var ordinary = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
            var upload = ordinary with { PublishToEmptyLocation = true };

            async Task<string?> Failure(Task attempt)
            {
                try { await attempt; return null; }
                catch (VaultOperationException error) { return error.Code; }
            }

            using (var empty = new DavFixture(null!))
            {
                Require(await Failure(session.SynchronizeAsync(ordinary, transport: empty, trigger: "open")) == "remote_missing" &&
                    empty.VaultPuts == 0, "an ordinary synchronization never publishes into an empty location");
            }

            // A PUT whose request fails before the server stores it: the read-back finds nothing, the intent is withdrawn.
            using (var dropped = new DavFixture(null!) { DropUpload = true })
            {
                Require(await Failure(session.SynchronizeAsync(upload, transport: dropped, trigger: "manual")) == "first_publication_not_stored" &&
                    dropped.VaultPuts == 0 && dropped.Contents is null, "an upload that never arrived is reported and leaves nothing behind");
            }

            // A lost response after the server stored the bytes: the read-back proves the upload, no second PUT.
            using (var lost = new DavFixture(null!) { LoseUploadResponse = true })
            {
                var outcome = await session.SynchronizeAsync(upload, transport: lost, trigger: "manual");
                Require(outcome.Result == SyncResult.Published && lost.VaultPuts == 1 && lost.VaultAttempts == 1 &&
                    Snapshot.ComputeHash(lost.Contents) == await session.LocalEncryptedHashAsync(),
                    "a lost PUT response is settled by exact read-backs without replaying the PUT");
            }

            // Each further case uses its own vault (its own identity and baseline) at the fixture's URL.
            KdbxProfile Separate(string name)
            {
                using var document = KdbxDocument.Create(name, Quick);
                _ = Add(document, name + " entry");
                var file = Path.Combine(folder.FullName, Guid.NewGuid().ToString("N") + ".kdbx");
                Vault.SaveEncryptedCopy(file, Save(document, key));
                return new(profiles.Save(new(Guid.NewGuid(), name, file, Remote.AbsoluteUri, "test")));
            }
            var profile2 = Separate("Second disposable vault").Profile;
            await using var second = new VaultSession();
            await second.OpenProfileAsync(profiles, profile2, keys, manager, "Synthetic first publication password", null, true, false, default);
            var secondUpload = new SyncRequest(profile2.Endpoint!, "test", "synthetic server secret", SyncMode.Intelligent, PublishToEmptyLocation: true);
            using (var fresh = new DavFixture(null!))
            {
                var outcome = await second.SynchronizeAsync(secondUpload, transport: fresh, trigger: "manual");
                var inspected = await second.InspectLocalSynchronizationAsync(profile2.Endpoint!);
                var again = await second.SynchronizeAsync(secondUpload with { PublishToEmptyLocation = false }, transport: fresh, trigger: "interval");
                Require(outcome.Result == SyncResult.Published && fresh.VaultPuts == 1 &&
                    inspected == LocalSynchronizationState.MatchesLastVerification && again.Result == SyncResult.AlreadyCurrent && fresh.VaultPuts == 1,
                    $"an upload into an empty location publishes once, verifies and becomes the baseline, observed {outcome.Result}, " +
                    $"{inspected}, {again.Result}, {fresh.VaultPuts} PUTs");
            }

            // A different database already at the URL: the upload request never replaces it.
            using var otherKey = KdbxKey.Create("Another synthetic vault password");
            using var other = KdbxDocument.Create("Unrelated synthetic vault", Quick);
            _ = Add(other, "Unrelated entry");
            var unrelated = Save(other, otherKey).Bytes;
            var profile3 = Separate("Third disposable vault").Profile;
            await using var third = new VaultSession();
            await third.OpenProfileAsync(profiles, profile3, keys, manager, "Synthetic first publication password", null, true, false, default);
            using (var occupied = new DavFixture(unrelated))
            {
                var code = await Failure(third.SynchronizeAsync(new SyncRequest(profile3.Endpoint!, "test", "synthetic server secret",
                    SyncMode.Intelligent, PublishToEmptyLocation: true), transport: occupied, trigger: "manual"));
                Require(code == "incorrect_database_credentials" && occupied.VaultPuts == 0 && occupied.Contents.SequenceEqual(unrelated),
                    "an upload request never replaces a different database at the URL");
            }
        }
        finally { folder.Delete(true); }
    }

    private sealed record KdbxProfile(VaultProfile Profile);
}
