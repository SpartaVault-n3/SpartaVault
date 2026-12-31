using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task RecoveryCorruption(string folder, string stateDirectory)
    {
        using var key = Key();
        using var model = KdbxDocument.Create("Recovery evidence", Quick);
        var original = Save(model, key);
        var file = Path.Combine(folder, "corrupt-recovery.kdbx");
        File.WriteAllBytes(file, original.Bytes);

        var recovery = new VaultRecovery(file, null);
        var prior060Backup = file + ".sparta060.previous.kdbx";
        var historicalBackup = Save(model, key);
        File.WriteAllBytes(prior060Backup, historicalBackup.Bytes);
        recovery.Preserve(original, "local_before_save");
        var found = recovery.List(model.Identity.ToString("N")).Single();
        var metadata = Path.Combine(recovery.Folder, original.Hash + ".json");
        File.Delete(metadata);
        Require(recovery.List(found.VaultIdentity).Single().Origin == "Unknown" &&
            recovery.ReadSnapshot(original.Hash)?.Hash == original.Hash, "missing provenance preserves encrypted evidence");
        File.WriteAllText(metadata, "{broken");
        Require(recovery.List(found.VaultIdentity).Single().Origin == "Unknown" &&
            recovery.ReadSnapshot(original.Hash)?.Hash == original.Hash, "bad provenance cannot change trusted snapshot hash");

        using (var vault = Vault.Open(file, Key(), default))
        {
            var result = vault.InspectArchive(recovery.ReadSnapshot(original.Hash)!, default);
            Require(result.Hash == original.Hash && Vault.ReadFile(file).Hash == original.Hash, "inspect encrypted copy without changes");
            var stale = vault.SetEntry(new(null, model.Identity, "Interrupted save", "", "", "", null));
            using (var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                try
                {
                    vault.Save(beforeSave: encrypted => recovery.Preserve(encrypted, "local_before_save"));
                    throw new InvalidOperationException("Replace succeeded despite a reader denying delete sharing.");
                }
                catch (IOException) { }
                Require(Vault.ReadFile(file).Hash == original.Hash && vault.HasUnsavedChanges &&
                    vault.Document.FindEntry(stale) is not null && !Directory.EnumerateFiles(folder, ".sp-*.tmp").Any(),
                    "failed replacement leaves original ciphertext and discards only the staging file");
            }
            using var restarted = Vault.Open(file, Key(), default);
            Require(restarted.Document.FindEntry(stale) is null && recovery.ReadSnapshot(original.Hash)?.Hash == original.Hash,
                "restart sees last verified save and its preserved ciphertext");
            vault.Save();
            Require(Vault.ReadFile(file).Hash != original.Hash && Vault.ReadFile(prior060Backup).Hash == historicalBackup.Hash &&
                vault.RecoveryPath != prior060Backup && Vault.ReadFile(vault.RecoveryPath).Hash == original.Hash,
                "new encrypted save leaves the older version's fallback intact");
        }

        var snapshotPath = Path.Combine(recovery.Folder, original.Hash + ".kdbx");
        var corrupt = original.Bytes.ToArray();
        corrupt[^10] ^= 1;
        File.WriteAllBytes(snapshotPath, corrupt);
        var active = Vault.ReadFile(file);
        await using (var session = new VaultSession())
        {
            await session.OpenAsync(file, "Core disposable test password");
            var damaged = (await session.RecoveryAsync()).Single(item => item.Hash == original.Hash && item.Store == RecoveryStore.Current);
            try
            {
                await session.InspectSnapshotAsync(damaged);
                throw new InvalidOperationException("Corrupt encrypted snapshot was accepted.");
            }
            catch (VaultOperationException error) when (error.Code == "recovery_missing_or_changed") { }
        }
        Require(Vault.ReadFile(file).Hash == active.Hash, "corrupt snapshot inspection never modifies active ciphertext");

        var uncertainPath = Path.Combine(folder, "invalid-publication.kdbx");
        File.WriteAllBytes(uncertainPath, active.Bytes);
        var state = new VerifiedBaseline(uncertainPath, Remote, Convert.ToHexString(model.Identity.ToByteArray()), stateDirectory, null);
        Require(state.Commit(original, original, WriteProtection.None, "synthetic"), "original baseline before broken journal");
        VerifiedBaseline.WriteRecord(Path.Combine(state.DirectoryPath, "publication.json"), new { Unknown = "damaged" });
        using var remote = new DavFixture(original.Bytes);
        using var http = new HttpClient(remote, disposeHandler: false);
        for (var restart = 0; restart < 2; restart++)
        {
            using var reopened = Vault.Open(uncertainPath, Key(), default);
            var outcome = await VaultSync.Run(reopened, http, Remote, new(SyncMode.Intelligent, true)
                { StateDirectory = stateDirectory }, default);
            Require(outcome.Review?.Reason == SyncReviewReason.Publication && remote.VaultAttempts == 0 &&
                remote.ProbeRequests == 0 && state.Read()?.Encrypted.Hash == original.Hash &&
                Vault.ReadFile(uncertainPath).Hash == active.Hash, "invalid publication evidence blocks replay or baseline promotion");
        }
        var legacy = new VaultRecovery(file, null, RecoveryStore.Version070);
        Require(!string.Equals(recovery.Folder, legacy.Folder, StringComparison.OrdinalIgnoreCase) &&
            !Directory.Exists(legacy.Folder) &&
            new VerifiedBaseline(file, Remote, Convert.ToHexString(model.Identity.ToByteArray()), null, null)
                .DirectoryPath.Contains("\\SpartaVault080\\sync-state\\", StringComparison.OrdinalIgnoreCase),
            "active defaults isolate 0.8.0 synchronization and recovery from 0.7.0");
        Console.WriteLine("PASS recovery corruption and restart: failed atomic replacement, provenance fallback, invalid snapshot and publication record, and version-isolated state.");
    }
}
