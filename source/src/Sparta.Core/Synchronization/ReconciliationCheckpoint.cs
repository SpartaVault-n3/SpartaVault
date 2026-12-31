using System.Globalization;

namespace Sparta.Core;

/// <summary>
/// Records each reconciliation's inputs and output hashes before installing them, so an interrupted sync can be
/// classified on restart.
/// </summary>
internal sealed class ReconciliationCheckpoint
{
    private readonly Vault vault;
    private readonly VaultRecovery recovery;
    private readonly VerifiedBaseline state;
    private readonly PilotOperation? log;

    public ReconciliationCheckpoint(Vault vault, VaultRecovery recovery, VerifiedBaseline state, PilotOperation? log)
    {
        this.vault = vault;
        this.recovery = recovery;
        this.state = state;
        this.log = log;
    }

    internal string Manifest => Path.Combine(state.DirectoryPath, "reconciliation.json");

    public ReconciliationRecord Prepare(Snapshot input, Snapshot remote, Snapshot output, BaselineRecord? baseline,
        string origin = "sparta_merge", ReconciliationEvidence? compared = null)
    {
        // All referenced ciphertext must be durable before writing the journal and installing the output.
        recovery.Preserve(input, "reconciliation_local_input");
        recovery.Preserve(remote, "reconciliation_remote_input");
        recovery.Preserve(output, "reconciliation_output");
        var record = new ReconciliationRecord
        {
            Schema = 1,
            Scope = Path.GetFileName(state.DirectoryPath),
            Identity = vault.Identity,
            Url = state.Url,
            Operation = log?.Id ?? Guid.NewGuid().ToString("N"),
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            BaselineLocal = baseline?.LocalHash,
            BaselineRemote = baseline?.RemoteHash,
            LocalInput = input.Hash,
            RemoteInput = remote.Hash,
            LocalOutput = output.Hash,
            Origin = origin,
            Phase = "prepared",
            Publishing = "not_published",
            ComparedLocal = compared?.LocalOutput.Hash,
            ComparedRemote = compared?.RemoteInput.Hash,
            Prior = PriorInstalled()
        };
        Save(record);
        log?.Write("reconciliation_checkpoint_created", ("origin", origin), ("output_sha256", output.Hash),
            ("remote_sha256", remote.Hash), ("baseline_sha256", baseline?.RemoteHash));
        return record;
    }

    public void Installed(ReconciliationRecord record, bool equivalent)
    {
        record.Phase = "installed";
        record.Prior = null;
        record.LogicalEquivalence = equivalent;
        TrySave(record, "reconciliation_checkpoint_installed");
    }

    public void Publication(ReconciliationRecord? record, string outcome)
    {
        if (record is null)
            return;
        record.Publishing = outcome;
        TrySave(record, "reconciliation_publication");
    }

    /// <summary>
    /// Returns the evidence of an earlier merge when all of it can still be proven: the record is complete, belongs to
    /// this vault, server and baseline, and every snapshot it names is readable. Otherwise null, and the merge is
    /// decided again from the current copies.
    /// </summary>
    public ReconciliationEvidence? Read(Snapshot local, Snapshot remote,
        (BaselineRecord Record, Snapshot Encrypted)? baseline)
    {
        if (!File.Exists(Manifest))
            return null;

        try
        {
            var record = VerifiedBaseline.ReadRecord<ReconciliationRecord>(Manifest);
            if (record is { Phase: "prepared" } && record.LocalOutput != local.Hash && record.Prior is { Phase: "installed" } saved)
                record = saved;
            if (record is null || record.Schema != 1 || record.Scope != Path.GetFileName(state.DirectoryPath) ||
                record.Identity != vault.Identity || record.Url != state.Url || record.ConfirmedUnresolved ||
                record.Origin is not ("sparta_merge" or "verified_040_replay") ||
                record.Publishing is not ("not_published" or "refused" or "uncertain" or "published") ||
                !DateTimeOffset.TryParseExact(record.CreatedUtc, "O", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
                record.Operation is not { Length: >= 1 and <= 64 } || record.Phase is not ("prepared" or "installed") ||
                !VerifiedBaseline.ValidHash(record.LocalInput) || !VerifiedBaseline.ValidHash(record.RemoteInput) ||
                !VerifiedBaseline.ValidHash(record.LocalOutput))
                return Invalid("invalid_record");

            log?.Write("reconciliation_checkpoint_loaded", ("phase", record.Phase), ("origin", record.Origin));
            if (record.Publishing == "published" || record.LogicalEquivalence ||
                record.BaselineLocal != baseline?.Record.LocalHash || record.BaselineRemote != baseline?.Record.RemoteHash)
                return Invalid("completed_or_baseline_changed");

            var localMatches = record.LocalOutput == local.Hash;
            var remoteMatches = record.RemoteInput == remote.Hash;
            if (record.Phase != "installed" && (record.Phase != "prepared" || !localMatches))
                return Invalid("output_installation_unproven");

            var input = recovery.ReadSnapshot(record.LocalInput!);
            var remoteInput = recovery.ReadSnapshot(record.RemoteInput!);
            var output = recovery.ReadSnapshot(record.LocalOutput!);
            if ((record.ComparedLocal is null) != (record.ComparedRemote is null) ||
                (record.ComparedLocal is not null && (!VerifiedBaseline.ValidHash(record.ComparedLocal) ||
                 !VerifiedBaseline.ValidHash(record.ComparedRemote))))
                return Invalid("invalid_comparison_reference");
            var comparedLocal = record.ComparedLocal is null ? null : recovery.ReadSnapshot(record.ComparedLocal);
            var comparedRemote = record.ComparedRemote is null ? null : recovery.ReadSnapshot(record.ComparedRemote);
            if (record.ComparedLocal is not null && (comparedLocal is null || comparedRemote is null))
                return Invalid("missing_comparison_reference");
            var encrypted = new[] { input, remoteInput, output, baseline?.Encrypted, comparedLocal, comparedRemote };
            if (input is null || remoteInput is null || output is null ||
                encrypted.OfType<Snapshot>().GroupBy(item => item.Hash).Any(group => !vault.HasIdentity(group.First())))
                return Invalid("recovery_missing_or_unreadable");

            if (record.Phase == "prepared")
                Installed(record, equivalent: false);
            log?.Write("reconciliation_checkpoint_validated", ("local_matches", localMatches), ("remote_matches", remoteMatches));
            if (!localMatches || !remoteMatches)
                log?.Write("reconciliation_checkpoint_reassess", ("local_matches", localMatches), ("remote_matches", remoteMatches));
            return new ReconciliationEvidence(record, output, remoteInput, localMatches, remoteMatches, comparedLocal, comparedRemote);
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            return Invalid("invalid_or_inaccessible");
        }
    }

    private ReconciliationRecord? PriorInstalled()
    {
        if (!File.Exists(Manifest))
            return null;
        ReconciliationRecord? record;
        try { record = VerifiedBaseline.ReadRecord<ReconciliationRecord>(Manifest); }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { return null; }
        if (record?.Phase == "prepared")
            record = record.Prior;
        if (record is not { Phase: "installed" })
            return null;
        record.Prior = null;
        return record;
    }

    private ReconciliationEvidence? Invalid(string reason)
    {
        log?.Write("reconciliation_checkpoint_invalidated", ("reason", reason));
        return null;
    }

    private void Save(ReconciliationRecord record) => VerifiedBaseline.WriteRecord(Manifest, record);

    private void TrySave(ReconciliationRecord record, string diagnostic)
    {
        try
        {
            Save(record);
            log?.Write(diagnostic, ("publishing", record.Publishing), ("logical_equivalence", record.LogicalEquivalence));
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            log?.Write("reconciliation_checkpoint_persist_failed", ("stage", diagnostic));
        }
    }
}

/// <summary>The hashes that prove what a reconciliation consumed and produced.</summary>
internal sealed record ReconciliationEvidence(ReconciliationRecord Record, Snapshot LocalOutput, Snapshot RemoteInput,
    bool LocalMatches, bool RemoteMatches, Snapshot? ComparedLocal = null, Snapshot? ComparedRemote = null);

/// <summary>Stored form of a reconciliation checkpoint.</summary>
internal sealed class ReconciliationRecord
{
    public ReconciliationRecord() { }
    public int Schema { get; set; }
    public string? Scope { get; set; }
    public string? Identity { get; set; }
    public string? Url { get; set; }
    public string? Operation { get; set; }
    public string? CreatedUtc { get; set; }
    public string? BaselineLocal { get; set; }
    public string? BaselineRemote { get; set; }
    public string? LocalInput { get; set; }
    public string? RemoteInput { get; set; }
    public string? LocalOutput { get; set; }
    public string? Origin { get; set; }
    public string? Phase { get; set; }
    public string? Publishing { get; set; }
    public bool LogicalEquivalence { get; set; }
    public bool ConfirmedUnresolved { get; set; }
    public string? ComparedLocal { get; set; }
    public string? ComparedRemote { get; set; }
    public ReconciliationRecord? Prior { get; set; }
}
