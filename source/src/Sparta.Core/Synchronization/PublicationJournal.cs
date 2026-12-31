namespace Sparta.Core;

// One record per existing vault and endpoint scope. A record conveys evidence, never permission.
internal sealed class PublicationJournal(VerifiedBaseline state, VaultRecovery recovery, Vault vault, PilotOperation? log)
{
    internal string Manifest => Path.Combine(state.DirectoryPath, "publication.json");

    /// <summary>
    /// The unfinished upload, or null when there is none. A record that cannot be verified against its snapshots and
    /// the baseline stops synchronization for review; it is never discarded.
    /// </summary>
    internal PublicationRecord? Read()
    {
        if (!File.Exists(Manifest))
            return null;
        try
        {
            var record = VerifiedBaseline.ReadRecord<PublicationRecord>(Manifest);
            if (record is null || record.Schema != 1 || record.Scope != Path.GetFileName(state.DirectoryPath) ||
                record.Identity != vault.Identity || record.Endpoint != state.Url ||
                record.Operation is not { Length: >= 1 and <= 64 } ||
                record.Phase is not ("prepared" or "uncertain" or "remote_verified" or "baseline_committed" or "aborted") ||
                record.Protection is not ("Strong" or "Weak" or "Unconditional") ||
                !VerifiedBaseline.ValidHash(record.Expected) || !VerifiedBaseline.ValidHash(record.Intended) ||
                (record.BaselineRemote is not null && !VerifiedBaseline.ValidHash(record.BaselineRemote)) ||
                (record.BaselineLocal is not null && !VerifiedBaseline.ValidHash(record.BaselineLocal)) ||
                (record.ReconciliationOutput is not null && !VerifiedBaseline.ValidHash(record.ReconciliationOutput)))
                throw new InvalidDataException();

            if (record.Phase is "baseline_committed" or "aborted")
                return null;
            var expected = recovery.ReadSnapshot(record.Expected!);
            var intended = recovery.ReadSnapshot(record.Intended!);
            if (expected is null || intended is null || !vault.CanVerify(expected) || !vault.CanVerify(intended))
                throw new InvalidDataException();
            var baseline = state.Read()?.Record;
            if (!(baseline?.LocalHash == record.BaselineLocal && baseline?.RemoteHash == record.BaselineRemote) &&
                !(baseline?.LocalHash == record.Intended && baseline?.RemoteHash == record.Intended))
                throw new InvalidDataException();
            if (record.ReconciliationOutput is not null && record.ReconciliationOutput != record.Intended)
                throw new InvalidDataException();
            return record;
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error) ||
            error is Sparta.Kdbx.KdbxAuthenticationException or System.Security.Cryptography.CryptographicException)
        {
            throw new PilotFailure("publication_journal_needs_review",
                "Previous publication evidence needs review. Encrypted recovery files were retained.");
        }
    }

    internal PublicationRecord Prepare(Snapshot remote, Snapshot intended, BaselineRecord? baseline,
        ReconciliationRecord? reconciliation, WriteProtection protection)
    {
        recovery.Preserve(remote, "publication_expected");
        recovery.Preserve(intended, "publication_intended");
        var record = new PublicationRecord
        {
            Schema = 1, Scope = Path.GetFileName(state.DirectoryPath), Identity = vault.Identity, Endpoint = state.Url,
            Operation = log?.Id ?? Guid.NewGuid().ToString("N"),
            Expected = remote.Hash, Intended = intended.Hash, BaselineRemote = baseline?.RemoteHash,
            BaselineLocal = baseline?.LocalHash, ReconciliationOutput = reconciliation?.LocalOutput,
            Protection = protection.ToString(), Phase = "prepared"
        };
        VerifiedBaseline.WriteRecord(Manifest, record);
        log?.Write("publication_intent_prepared", ("expected_sha256", record.Expected), ("intended_sha256", record.Intended));
        return record;
    }

    internal void Mark(PublicationRecord record, string phase)
    {
        record.Phase = phase;
        try { VerifiedBaseline.WriteRecord(Manifest, record); }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            // The last durable phase still points to both encrypted snapshots. Restart must read the server.
            log?.Write("publication_journal_persist_failed", ("requested_phase", phase));
        }
    }
}

/// <summary>The durable intent written before a vault PUT: what is being published, to which scope, and from which base.</summary>
internal sealed class PublicationRecord
{
    public int Schema { get; set; }
    public string? Scope { get; set; }
    public string? Identity { get; set; }
    public string? Endpoint { get; set; }
    public string? Operation { get; set; }
    public string? Expected { get; set; }
    public string? Intended { get; set; }
    public string? BaselineLocal { get; set; }
    public string? BaselineRemote { get; set; }
    public string? ReconciliationOutput { get; set; }
    public string? Protection { get; set; }
    public string? Phase { get; set; }
}
