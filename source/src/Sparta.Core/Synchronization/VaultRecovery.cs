namespace Sparta.Core;

/// <summary>
/// The encrypted recovery store for one vault: preserves snapshots before risky saves and syncs, lists and reads them,
/// and enforces retention. Backs Recovery Center.
/// </summary>
internal sealed class VaultRecovery
{
    private readonly string root;
    private readonly PilotOperation? log;

    private readonly RecoveryStore store;
    private readonly LocalVaultEnvelope? envelope;

    public VaultRecovery(string vaultPath, PilotOperation? log, RecoveryStore store = RecoveryStore.Current,
        LocalVaultEnvelope? envelope = null)
    {
        root = ExtendedPath(vaultPath + (store switch
        {
            RecoveryStore.Current => ".sparta080-recovery",
            RecoveryStore.Version070 => ".sparta070-recovery",
            RecoveryStore.Version060 => ".sparta060-recovery",
            RecoveryStore.Version051 => ".spartavault-recovery",
            RecoveryStore.PreviousVersions => ".sparta080-previous-versions",
            _ => throw new ArgumentOutOfRangeException(nameof(store))
        }));
        this.log = log;
        this.store = store;
        this.envelope = envelope;
    }

    internal string Folder => root.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + root[8..] : root[4..];
    private string RestoreManifest => Path.Combine(root, "restore-review.json");

    internal bool RestoreReviewPending => File.Exists(RestoreManifest);

    internal void RecordRestore(Snapshot intended, Snapshot previous) =>
        RecordRestore(intended, previous.Hash);

    internal void RecordRestore(Snapshot intended, string? previousHash) =>
        VerifiedBaseline.WriteRecord(RestoreManifest, new RestoredVaultRecord(intended.Hash, previousHash, DateTimeOffset.UtcNow.ToString("O")));

    /// <summary>
    /// S-8: after a verified Intelligent Sync the restored generation has been reconciled with the server, so the
    /// marker no longer describes pending work. It is archived (not deleted) as recovery evidence; snapshots are untouched.
    /// </summary>
    internal string? RetireRestoreRecord()
    {
        if (!File.Exists(RestoreManifest)) return null;
        var archived = Path.Combine(root, "restore-review-retired-" + DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssfffZ",
            System.Globalization.CultureInfo.InvariantCulture) + ".json");
        File.Move(RestoreManifest, archived);
        return archived;
    }

    internal void ClearRestoreReview()
    {
        if (File.Exists(RestoreManifest))
            File.Delete(RestoreManifest);
    }

    internal IEnumerable<RecoveryItem> List(string identity)
    {
        if (!Directory.Exists(root))
            yield break;
        foreach (var path in Directory.EnumerateFiles(root, "*.kdbx"))
        {
            var hash = Path.GetFileNameWithoutExtension(path);
            if (!VerifiedBaseline.ValidHash(hash))
                continue;
            var info = new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                continue;
            var source = store switch
            {
                RecoveryStore.Version070 => "Historical · 0.7.0",
                RecoveryStore.Version060 => "Historical · 0.6.0",
                RecoveryStore.Version051 => "Historical · 0.5.1",
                RecoveryStore.PreviousVersions => "Previous local version",
                _ => "Unknown"
            };
            if (store == RecoveryStore.Current)
            {
                try
                {
                    var provenance = VerifiedBaseline.ReadRecord<SnapshotOrigin>(Path.Combine(root, hash + ".json"));
                    if (provenance is { Role.Length: > 0 and <= 64 } &&
                        provenance.Role.All(character => char.IsAsciiLetterOrDigit(character) || character == '_'))
                        source = provenance.Role;
                }
                catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
            }
            yield return new(hash, info.Length, info.LastWriteTimeUtc, store, source, identity);
        }
    }

    private sealed record SnapshotOrigin(string Role);

    internal static string ExtendedPath(string path)
    {
        var absolute = Path.GetFullPath(path);
        return absolute.StartsWith(@"\\?\", StringComparison.Ordinal) ? absolute :
            absolute.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + absolute.Substring(2) : @"\\?\" + absolute;
    }

    public string Inventory()
    {
        if (!Directory.Exists(root))
            return "There are no encrypted recovery snapshots for this local vault.";
        var files = Directory.EnumerateFiles(root, "*.kdbx").Select(path => new FileInfo(path)).ToArray();
        if (files.Length == 0)
            return "There are no encrypted recovery snapshots for this local vault.";
        return $"{files.Length} encrypted snapshots ({files.Sum(file => file.Length):N0} bytes).\r\n" +
            $"Oldest: {files.Min(file => file.LastWriteTime):g}. Newest: {files.Max(file => file.LastWriteTime):g}.\r\n" +
            "Snapshots are kept beside the vault in its Sparta Vault recovery folder. Automatic deletion is disabled.";
    }

    public IDisposable Lock(bool network = false)
    {
        PrivateDirectory.Ensure(root);
        try
        {
            // Keep the lock file so two processes cannot race against deletion and recreation.
            return new FileStream(Path.Combine(root, network ? "network-sync.lock" : "sync.lock"),
                FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        }
        catch (IOException error) when ((error.HResult & 0xFFFF) is 32 or 33)
        {
            throw new PilotFailure("sync_in_progress", "Another synchronization is running for this local vault.");
        }
    }

    public bool HasSnapshot(string hash) => VerifiedBaseline.ValidHash(hash) && File.Exists(SnapshotPath(hash));

    public Snapshot? ReadSnapshot(string hash)
    {
        if (!HasSnapshot(hash) || (File.GetAttributes(SnapshotPath(hash)) & FileAttributes.ReparsePoint) != 0)
            return null;
        var snapshot = Vault.ReadFile(SnapshotPath(hash), envelope, EnvelopePurpose.Recovery, Binding(store, hash));
        Snapshot.RequireVault(snapshot.Bytes);
        return snapshot.Hash == hash ? snapshot : null;
    }

    internal static string Binding(RecoveryStore store, string hash) => $"{(int)store}:{hash}";

    private string SnapshotPath(string hash) => Path.Combine(root, hash + ".kdbx");

    internal void PrunePreviousVersions(string activeHash, string identity)
    {
        if (store != RecoveryStore.PreviousVersions) throw new InvalidOperationException("Only ordinary previous versions can be pruned.");
        try
        {
            var previous = List(identity).OrderByDescending(item => item.LastWriteTime).ThenBy(item => item.Hash, StringComparer.Ordinal);
            foreach (var obsolete in previous.Where(item => item.Hash != activeHash).Skip(5))
                RemoveOrdinary(obsolete.Hash);
            if (previous.Any(item => item.Hash == activeHash)) RemoveOrdinary(activeHash);
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            new PilotLog(PilotLog.DefaultFolder).Begin().Write("historical_cleanup_failed", ("reason", "artifact_retained"));
        }

        void RemoveOrdinary(string hash)
        {
            // Delete only a successfully authenticated ordinary backup. Unavailable or
            // suspect evidence remains available for explicit review.
            if (ReadSnapshot(hash) is null) return;
            File.Delete(SnapshotPath(hash));
            File.Delete(Path.Combine(root, hash + ".json"));
        }
    }

    internal const int RetainedRecoveryCopies = 5;

    /// <summary>
    /// D-095-10 (amends D-095-06): a vault keeps its <see cref="RetainedRecoveryCopies"/> newest snapshots in total, counting
    /// recovery copies (this store) and previous local versions (<paramref name="previous"/>) together, plus every copy a
    /// pending state record under <paramref name="stateRoots"/> still names (an unfinished restore, review or publication,
    /// the restore approval, the verified sync state). Archived restore records no longer describe pending work and do not
    /// keep copies. Copies are removed only after they authenticate, so the envelope keys only they used can be retired.
    /// </summary>
    internal int PruneRecoveryCopies(string identity, IEnumerable<string> stateRoots, VaultRecovery? previous = null)
    {
        if (store != RecoveryStore.Current) throw new InvalidOperationException("Only current recovery copies are pruned.");
        if (previous is not null && previous.store != RecoveryStore.PreviousVersions)
            throw new InvalidOperationException("Previous local versions are pruned together with recovery copies.");
        var removed = 0;
        try
        {
            var referenced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var stateRoot in stateRoots.Where(Directory.Exists))
                foreach (var record in Directory.EnumerateFiles(stateRoot, "*.json", SearchOption.AllDirectories))
                {
                    if ((File.GetAttributes(record) & FileAttributes.ReparsePoint) != 0 ||
                        Path.GetFileName(record).StartsWith("restore-review-retired-", StringComparison.OrdinalIgnoreCase)) continue;
                    // Sparta's state records are small. An oversized one is not read; every copy is then kept (see the catch).
                    if (new FileInfo(record).Length > MaxRecordBytes) throw new InvalidDataException();
                    foreach (System.Text.RegularExpressions.Match match in ReferencedHash.Matches(File.ReadAllText(record)))
                        referenced.Add(match.Value);
                }
            var copies = List(identity).Select(item => (Store: this, Item: item))
                .Concat(previous?.List(identity).Select(item => (Store: previous, Item: item)) ?? [])
                .OrderByDescending(copy => copy.Item.LastWriteTime).ThenBy(copy => copy.Item.Hash, StringComparer.Ordinal).ToArray();
            foreach (var (owner, old) in copies.Skip(RetainedRecoveryCopies))
            {
                if (referenced.Contains(old.Hash)) continue;
                // Delete only a copy that authenticates; unreadable or suspect evidence stays for explicit review.
                if (owner.ReadSnapshot(old.Hash) is null) continue;
                File.Delete(owner.SnapshotPath(old.Hash));
                File.Delete(Path.Combine(owner.root, old.Hash + ".json"));
                removed++;
            }
            if (removed > 0) log?.Write("recovery_copies_pruned", ("removed", removed), ("retained", copies.Length - removed));
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error) || error is InvalidDataException or PilotFailure)
        {
            new PilotLog(PilotLog.DefaultFolder).Begin().Write("recovery_prune_failed", ("reason", "copies_retained"));
        }
        return removed;
    }

    private const int MaxRecordBytes = 4 * 1024 * 1024;

    // Each start position looks at no more than 65 characters, so the time grows linearly with the record.
    private static readonly System.Text.RegularExpressions.Regex ReferencedHash =
        new("(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public void Preserve(Snapshot snapshot, string role) => Preserve(snapshot, role, relabel: false);

    /// <summary>With <paramref name="relabel"/>, an existing copy of the same bytes takes the new role, so it is listed under it.</summary>
    public void Preserve(Snapshot snapshot, string role, bool relabel)
    {
        // Store encrypted KDBX envelopes only. This is not a trust or identity check.
        try { Snapshot.RequireVault(snapshot.Bytes); }
        catch (InvalidDataException) { return; }

        PrivateDirectory.Ensure(root);
        var destination = SnapshotPath(snapshot.Hash);
        if (File.Exists(destination))
        {
            if (Vault.ReadFile(destination, envelope, EnvelopePurpose.Recovery, Binding(store, snapshot.Hash)).Hash != snapshot.Hash)
                throw new PilotFailure("recovery_conflict", "An encrypted recovery copy does not match its recorded hash.");
            if (store == RecoveryStore.PreviousVersions || relabel) File.SetLastWriteTimeUtc(destination, DateTime.UtcNow);
            if (relabel)
            {
                VerifiedBaseline.WriteRecord(Path.Combine(root, snapshot.Hash + ".json"), new SnapshotOrigin(role));
                log?.Write("recovery_relabelled", ("role", role), ("sha256", snapshot.Hash));
            }
            return;
        }

        var temporary = Path.Combine(root, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (envelope is not null) envelope.Write(output, snapshot, EnvelopePurpose.Recovery, Binding(store, snapshot.Hash));
                else output.Write(snapshot.Bytes, 0, snapshot.Bytes.Length);
                output.Flush(flushToDisk: true);
            }
            if (envelope is not null && envelope.Read(temporary, EnvelopePurpose.Recovery, Binding(store, snapshot.Hash)).Hash != snapshot.Hash)
                throw new InvalidDataException("Protected recovery verification failed.");
            File.Move(temporary, destination);
            try { VerifiedBaseline.WriteRecord(Path.Combine(root, snapshot.Hash + ".json"), new SnapshotOrigin(role)); }
            catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
            log?.Write("recovery_preserved", ("role", role), ("sha256", snapshot.Hash));
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
