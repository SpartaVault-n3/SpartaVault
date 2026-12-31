using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // D-095-11: changing the master password re-encrypts the vault and, for a WebDAV vault, reaches the server through an
    // ordinary verified publication. Until then the previous key still authenticates the server copy; after a restart the
    // user supplies it once.
    private static async Task Check095MasterPasswordChange()
    {
        const string Old = "Synthetic old master password", New = "Synthetic new master password", Newer = "Synthetic newer password";
        var folder = Directory.CreateTempSubdirectory("Sparta095-master-password-");
        try
        {
            var profiles = new ProfileStore(Path.Combine(folder.FullName, "profiles.json"));
            var credentials = new MemoryCredentials();
            var managedRoot = Directory.CreateDirectory(Path.Combine(folder.FullName, "managed")).FullName;
            var manager = new ManagedVaults(() => managedRoot, credentials);
            var keys = new ManagedKeys(() => Path.Combine(folder.FullName, "keyfiles"), credentials, _ => { });
            using var oldKey = KdbxKey.Create(Old);
            using var seed = KdbxDocument.Create("Disposable master password vault", Quick);
            _ = Add(seed, "Entry kept across the change");
            var initial = Save(seed, oldKey);
            var path = Path.Combine(folder.FullName, "rekey.kdbx");
            Vault.SaveEncryptedCopy(path, initial);
            var profile = profiles.Save(new(Guid.NewGuid(), "Disposable master password vault", path, Remote.AbsoluteUri, "test"));
            var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
            using var server = new DavFixture(initial.Bytes);

            static bool Opens(byte[] bytes, string password)
            {
                try { using var key = KdbxKey.Create(password); using var model = KdbxFile.Open(bytes, key, default); return true; }
                catch (KdbxAuthenticationException) { return false; }
            }
            async Task<string?> Failure(Task attempt)
            {
                try { await attempt; return null; }
                catch (VaultOperationException error) { return error.Code; }
            }

            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, profiles.FindByVaultPath(path)!, keys, manager, Old, null, true, false, default);
                Require((await session.SynchronizeAsync(request, transport: server, trigger: "open")).IsVerifiedCurrent,
                    "the vault starts verified with the server");
                Require(await Failure(session.ChangeMasterPasswordAsync("Wrong synthetic password", New, null)) == "incorrect_database_credentials",
                    "a master password change requires the current password");
                await session.ChangeMasterPasswordAsync(Old, New, null);
                var local = await session.LocalEncryptedHashAsync();
                Require((await session.MasterKeyChangeStateAsync()) is (true, true) && server.VaultPuts == 0 &&
                    Opens(server.Contents, Old), "a changed password is pending until it reaches WebDAV");
                var outcome = await session.SynchronizeAsync(request, transport: server, trigger: "manual");
                Require(outcome.Result == SyncResult.Published && server.VaultPuts == 1 && Opens(server.Contents, New) &&
                    !Opens(server.Contents, Old) && Snapshot.ComputeHash(server.Contents) == local &&
                    (await session.MasterKeyChangeStateAsync()) is (false, false),
                    $"synchronization publishes the re-encrypted vault once, verified, and completes the change ({outcome.Result}, " +
                    $"{server.VaultPuts} PUTs, new {Opens(server.Contents, New)}, old {Opens(server.Contents, Old)}, " +
                    $"same {Snapshot.ComputeHash(server.Contents) == local}, state {await session.MasterKeyChangeStateAsync()})");
                var entries = await session.SearchAsync("Entry kept across the change");
                Require(entries.Count == 1, "the change keeps the vault contents");
            }

            // Restart between the change and the upload: the previous password is asked for once.
            await using (var session = new VaultSession())
            {
                Require(await Failure(session.OpenProfileAsync(profiles, profiles.FindByVaultPath(path)!, keys, manager, Old, null, true, false, default))
                    == "incorrect_database_credentials", "the previous password no longer opens the vault");
                await session.OpenProfileAsync(profiles, profiles.FindByVaultPath(path)!, keys, manager, New, null, true, false, default);
                await session.ChangeMasterPasswordAsync(New, Newer, null);
            }
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, profiles.FindByVaultPath(path)!, keys, manager, Newer, null, true, false, default);
                var puts = server.VaultPuts;
                Require((await session.MasterKeyChangeStateAsync()) is (true, false) &&
                    await Failure(session.SynchronizeAsync(request, transport: server, trigger: "open")) == "incorrect_database_credentials" &&
                    server.VaultPuts == puts, "after a restart the old server copy is not authenticated and nothing is sent");
                await session.UsePreviousMasterPasswordAsync(New, null);
                var outcome = await session.SynchronizeAsync(request, transport: server, trigger: "manual");
                Require(outcome.Result == SyncResult.Published && server.VaultPuts == puts + 1 && Opens(server.Contents, Newer) &&
                    (await session.MasterKeyChangeStateAsync()) is (false, false),
                    "with the previous password supplied, the pending change is published and completed");
            }

            // A vault unlocked with the protected key file copy: the copy supplies the key file for both credentials.
            var keyPath = Path.Combine(folder.FullName, "rekey.key");
            File.WriteAllBytes(keyPath, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            using (var keyed = KdbxKey.Create(Old.AsSpan(), true, File.ReadAllBytes(keyPath)))
            {
                using var document = KdbxDocument.Create("Disposable keyed vault", Quick);
                _ = Add(document, "Keyed entry");
                Vault.SaveEncryptedCopy(Path.Combine(folder.FullName, "keyed.kdbx"), Save(document, keyed));
            }
            var keyedProfile = profiles.Save(new(Guid.NewGuid(), "Disposable keyed vault", Path.Combine(folder.FullName, "keyed.kdbx"),
                null, null, UsesKeyFile: true));
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, keyedProfile, keys, manager, Old, keyPath, true, false, default);
                keyedProfile = profiles.List().Single(item => item.Id == keyedProfile.Id);
                await session.EnrollManagedKeyAsync(profiles, keyedProfile, keys, keyPath, Old, true);
                await session.ChangeMasterPasswordAsync(Old, New, null, keys, keyedProfile.Id);
            }
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, profiles.List().Single(item => item.Id == keyedProfile.Id), keys, manager,
                    New, null, true, true, default);
                Require((await session.SearchAsync("Keyed entry")).Count == 1,
                    "a vault using the protected key file copy changes only its master password and reopens with the copy");

                // D-095-12: replace the key file; the protected copy is enrolled again with the new file.
                var newKeyPath = Path.Combine(folder.FullName, "replacement.key");
                File.WriteAllBytes(newKeyPath, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
                Require(await Failure(session.ChangeCredentialsAsync(New, keyPath, null, keyPath)) == "same_key_file",
                    "the same key file is refused as a replacement");
                await session.ChangeCredentialsAsync(New, null, null, newKeyPath, keys, keyedProfile.Id);
            }
            var stored = profiles.List().Single(item => item.Id == keyedProfile.Id);
            await using (var session = new VaultSession())
            {
                Require(await Failure(session.OpenProfileAsync(profiles, stored, keys, manager, New, keyPath, true, false, default)) ==
                    "incorrect_database_credentials", "the previous key file no longer opens the vault");
            }
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, stored, keys, manager, New, null, true, true, default);
                Require((await session.SearchAsync("Keyed entry")).Count == 1, "the re-enrolled protected copy opens the vault");
            }
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, stored, keys, manager, New, Path.Combine(folder.FullName, "replacement.key"), true, false, default);
                Require((await session.SearchAsync("Keyed entry")).Count == 1, "the new key file opens the vault");
            }

            // D-095-12 on WebDAV: a key file change is published like a password change and records that the key file changed.
            var remoteKey = Path.Combine(folder.FullName, "remote.key");
            var remoteNewKey = Path.Combine(folder.FullName, "remote-new.key");
            File.WriteAllBytes(remoteKey, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            File.WriteAllBytes(remoteNewKey, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            Snapshot remoteInitial;
            using (var keyed = KdbxKey.Create(Old.AsSpan(), true, File.ReadAllBytes(remoteKey)))
            {
                using var document = KdbxDocument.Create("Disposable WebDAV keyed vault", Quick);
                _ = Add(document, "Remote keyed entry");
                remoteInitial = Save(document, keyed);
                Vault.SaveEncryptedCopy(Path.Combine(folder.FullName, "remote-keyed.kdbx"), remoteInitial);
            }
            var remoteProfile = profiles.Save(new(Guid.NewGuid(), "Disposable WebDAV keyed vault", Path.Combine(folder.FullName, "remote-keyed.kdbx"),
                Remote.AbsoluteUri, "test", UsesKeyFile: true));
            using var keyedServer = new DavFixture(remoteInitial.Bytes);
            static bool OpensWithFile(byte[] bytes, string password, string file)
            {
                try { using var key = KdbxKey.Create(password.AsSpan(), true, File.ReadAllBytes(file)); using var model = KdbxFile.Open(bytes, key, default); return true; }
                catch (KdbxAuthenticationException) { return false; }
            }
            await using (var session = new VaultSession())
            {
                await session.OpenProfileAsync(profiles, remoteProfile, keys, manager, Old, remoteKey, true, false, default);
                Require((await session.SynchronizeAsync(request, transport: keyedServer, trigger: "open")).IsVerifiedCurrent, "keyed WebDAV vault verified");
                await session.ChangeCredentialsAsync(Old, remoteKey, null, remoteNewKey);
                Require(await session.PendingChangeReplacedKeyFileAsync(), "a pending key file change is recorded as such");
                var outcome = await session.SynchronizeAsync(request, transport: keyedServer, trigger: "manual");
                Require(outcome.Result == SyncResult.Published && keyedServer.VaultPuts == 1 &&
                    OpensWithFile(keyedServer.Contents, Old, remoteNewKey) && !OpensWithFile(keyedServer.Contents, Old, remoteKey) &&
                    (await session.MasterKeyChangeStateAsync()) is (false, false),
                    "a key file change reaches WebDAV with one verified PUT");
            }
        }
        finally { folder.Delete(true); }
    }
}
