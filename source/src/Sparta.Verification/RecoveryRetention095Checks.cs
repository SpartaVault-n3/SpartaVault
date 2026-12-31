using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // D-095-10 (amends D-095-06): five newest snapshots per vault in total, across recovery copies and previous local
    // versions, plus copies a pending state record names. An archived restore record keeps nothing.
    private static void Check095RecoveryRetention()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-retention-");
        try
        {
            using var key = Key();
            using var model = KdbxDocument.Create("Retention fixture", Quick);
            var file = Path.Combine(directory.FullName, "retention.kdbx");
            var recovery = new VaultRecovery(file, null);
            var previous = new VaultRecovery(file, null, RecoveryStore.PreviousVersions);
            var copies = Enumerable.Range(0, 7).Select(_ => Save(model, key)).ToArray();
            var versions = Enumerable.Range(0, 3).Select(_ => Save(model, key)).ToArray();
            for (var index = 0; index < copies.Length; index++)
            {
                recovery.Preserve(copies[index], index == 0 ? "two_input_review_local" : "local_before_save");
                File.SetLastWriteTimeUtc(Path.Combine(recovery.Folder, copies[index].Hash + ".kdbx"), At.UtcDateTime.AddMinutes(index));
            }
            for (var index = 0; index < versions.Length; index++)
            {
                previous.Preserve(versions[index], "local_before_save");
                File.SetLastWriteTimeUtc(Path.Combine(previous.Folder, versions[index].Hash + ".kdbx"), At.UtcDateTime.AddMinutes(10 + index));
            }
            var state = Directory.CreateDirectory(Path.Combine(directory.FullName, "sync-state")).FullName;
            File.WriteAllText(Path.Combine(state, "two-input-synthetic.json"), $"{{\"Intent\":{{\"Expected\":\"{copies[2].Hash}\"}}}}");
            File.WriteAllText(Path.Combine(recovery.Folder, "restore-review-retired-20261211T000000000Z.json"),
                $"{{\"Intended\":\"{copies[1].Hash}\"}}");
            var identity = model.Identity.ToString("N");

            var removed = recovery.PruneRecoveryCopies(identity, [state, directory.FullName], previous);
            var kept = recovery.List(identity).Concat(previous.List(identity)).Select(item => item.Hash).ToHashSet();
            var expected = versions.Select(item => item.Hash).Concat(new[] { 2, 5, 6 }.Select(index => copies[index].Hash)).ToHashSet();
            Require(removed == 4 && kept.SetEquals(expected) &&
                !File.Exists(Path.Combine(recovery.Folder, copies[0].Hash + ".json")),
                "retention keeps the five newest snapshots per vault in total and the copies pending state names");
            Require(recovery.PruneRecoveryCopies(identity, [state, directory.FullName], previous) == 0, "retention is idempotent");
        }
        finally { directory.Delete(recursive: true); }
    }

    // Recovery Center compares a snapshot with the current vault, read-only, entry by entry.
    private static void Check095RecoveryComparison()
    {
        var directory = Directory.CreateTempSubdirectory("Sparta095-compare-");
        try
        {
            using var key = Key();
            using var model = KdbxDocument.Create("Comparison fixture", Quick);
            var removed = Add(model, "Only in snapshot");
            var edited = Add(model, "Edited later");
            var same = Add(model, "Unchanged");
            var snapshot = Save(model, key);
            model.FindEntry(removed)!.Remove();
            KdbxDocument.SetField(model.FindEntry(edited)!, "Title", "Edited now", false);
            var added = Add(model, "Only in current");
            var path = Path.Combine(directory.FullName, "compare.kdbx");
            Vault.SaveEncryptedCopy(path, Save(model, key));
            using var vault = Vault.Open(path, Key(), default);
            var before = Vault.ReadFile(path).Hash;
            var result = vault.CompareSnapshot(snapshot, default);
            var byId = result.Differences.ToDictionary(item => item.Id);
            Require(result.Inspection.Entries == 3 && result.CurrentEntries == 3 && byId.Count == 3 && !byId.ContainsKey(same) &&
                byId[removed] is { CurrentTitle: null, SnapshotTitle: "Only in snapshot" } &&
                byId[added] is { SnapshotTitle: null, CurrentTitle: "Only in current" } &&
                byId[edited].Fields.Contains("Title") && Vault.ReadFile(path).Hash == before && !vault.HasUnsavedChanges,
                "recovery comparison lists entries only in the snapshot, only in the vault and changed, without changing the vault");
        }
        finally { directory.Delete(recursive: true); }
    }
}
