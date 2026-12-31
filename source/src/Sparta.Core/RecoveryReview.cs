using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>Which recovery area a snapshot lives in (current snapshots or previous versions).</summary>
public enum RecoveryStore { Current, Version060, Version051, Version070, PreviousVersions }
/// <summary>One encrypted snapshot listed in Recovery Center.</summary>
public sealed record RecoveryItem(string Hash, long EncryptedBytes, DateTimeOffset LastWriteTime,
    RecoveryStore Store, string Origin, string VaultIdentity)
{
    public string ShortId => Hash[..12];
    public string Label => $"{LastWriteTime.ToLocalTime():g} · {Origin} · {EncryptedBytes:N0} bytes · {ShortId}";
}
/// <summary>What an authenticated snapshot contains (entry and group counts, format, identity).</summary>
public sealed record RecoveryInspection(string Hash, string VaultIdentity, uint KdbxVersion, int Entries, int Groups,
    string Cipher, string KeyDerivation, bool CanRewrite);
/// <summary>The fresh, authenticated server copy saved in Recovery before a restore that overwrites the server version.</summary>
public sealed record RestoreServerCopy(string Hash, int Entries, DateTimeOffset RetrievedAt)
{
    internal string Endpoint { get; init; } = "";
    internal string UserName { get; init; } = "";
}
/// <summary>The verified outcome of restoring a snapshot.</summary>
public sealed record RestoreVerification(bool Matches, bool IsReady, bool CanReturnToVerified,
    string LocalHash, string ServerHash, int LocalEntries, int ServerEntries);
/// <summary>Why synchronization stopped for the user's review.</summary>
public enum SyncReviewReason { Ancestry, CompetingChanges, Rollback, Metadata, Integrity, Publication, RestoredVault }
/// <summary>A pending synchronization review shown in the status bar and Recovery Center.</summary>
public sealed record SyncReview(SyncReviewReason Reason, string Cause, string LocalHash, string? RemoteHash, string? BaselineHash,
    bool DirectEntryResolution = false)
{
    internal ConflictResolutionTrace? Trace { get; set; }
    internal IReadOnlyList<Guid>? AuthoritativeEntries { get; init; }
    internal bool LocalPreviouslyVerified { get; init; }
    internal bool RemotePreviouslyVerified { get; init; }
}
/// <summary>One entry that differs between a recovery snapshot and the current vault. A null title means absent there.</summary>
public sealed record RecoveryDifference(Guid Id, string? SnapshotTitle, string? CurrentTitle, IReadOnlyList<string> Fields)
{
    public string Title => SnapshotTitle ?? CurrentTitle ?? "Untitled";
}
/// <summary>A snapshot compared with the open vault: which entries restoring would change.</summary>
public sealed record RecoveryComparison(RecoveryInspection Inspection, int CurrentEntries, IReadOnlyList<RecoveryDifference> Differences);
/// <summary>One entry changed on both sides, with its local and remote revisions.</summary>
public sealed record ConflictEntry(Guid Id, string LocalTitle, string RemoteTitle, IReadOnlyList<string> ChangedFields, bool CanChooseRemote)
{
    public string Label => $"{LocalTitle}  /  {RemoteTitle} · {string.Join(", ", ChangedFields)}";
    public string? RevisionStamp { get; init; }
}
/// <summary>One field's local and remote values in a conflict comparison.</summary>
public sealed record ConflictField(string Name, string? LocalValue, string? RemoteValue, bool LocalProtected, bool RemoteProtected, bool Different,
    bool LocalAttributeProtected = false, bool RemoteAttributeProtected = false);
/// <summary>The full conflict review: every entry the user must decide.</summary>
public sealed record ConflictComparison(DateTimeOffset? LocalModified, DateTimeOffset? RemoteModified, int LocalHistory,
    int RemoteHistory, IReadOnlyList<ConflictField> Fields, IReadOnlyList<string> LocalAttachments,
    IReadOnlyList<string> RemoteAttachments, IReadOnlyList<string> DifferentAttachments);
/// <summary>Evidence written when a restored version replaces the local vault.</summary>
internal sealed record RestoredVaultRecord(string Hash, string? PreviousHash, string Utc);

// VaultSession, part: Recovery Center (list, inspect, compare and restore snapshots) and conflict review.
public sealed partial class VaultSession
{
    private static readonly RecoveryStore[] RecoveryStores = Enum.GetValues<RecoveryStore>();

    public Task<IReadOnlyList<RecoveryItem>> RecoveryAsync(CancellationToken token = default) =>
        Run<IReadOnlyList<RecoveryItem>>(() =>
        {
            var vault = RequireVault();
            return RecoveryStores.SelectMany(store => vault.Recovery(store: store).List(vault.Identity))
                .Where(item => item.Store != RecoveryStore.PreviousVersions || item.Hash != vault.SavedHash)
                .OrderByDescending(item => item.LastWriteTime).ToArray();
        }, token);

    public Task<string> RecoveryDirectoryAsync(CancellationToken token = default) =>
        Run(() => RequireVault().Recovery().Folder, token);

    public Task<RecoveryInspection> InspectSnapshotAsync(RecoveryItem item, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            return vault.InspectArchive(FindRecovery(vault, item), token);
        }, token);

    /// <summary>Read-only: authenticates the snapshot and lists, entry by entry, what restoring it would change.</summary>
    public Task<RecoveryComparison> CompareSnapshotAsync(RecoveryItem item, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            return vault.CompareSnapshot(FindRecovery(vault, item), token);
        }, token);

    public Task<IReadOnlyList<string>> OpenSnapshotEntriesAsync(RecoveryItem item, CancellationToken token = default) =>
        Run<IReadOnlyList<string>>(() =>
        {
            var vault = RequireVault();
            return vault.SnapshotEntries(FindRecovery(vault, item), token);
        }, token);

    public Task ExportCurrentAsync(string destination, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            using var held = vault.Recovery().Lock();
            var snapshot = Vault.ReadFile(vault.Path, vault.ActiveEnvelope);
            // InspectArchive authenticates read-only databases too. Export preserves their bytes verbatim.
            _ = vault.InspectArchive(snapshot, token);
            Vault.SaveEncryptedCopy(destination, snapshot);
            return true;
        }, token);

    public Task ExportSnapshotAsync(RecoveryItem item, string destination, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            Vault.SaveEncryptedCopy(destination, FindRecovery(vault, item));
            return true;
        }, token);

    /// <summary>
    /// Downloads a fresh copy of the server vault, authenticates it and saves it in Recovery as the WebDAV copy taken
    /// before a restore. Required before a restore may overwrite the server version. Changes nothing else.
    /// </summary>
    public async Task<RestoreServerCopy> PrepareRestoreOverwriteAsync(SyncRequest request, HttpMessageHandler? transport = null,
        CancellationToken token = default)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        var log = new PilotLog(PilotLog.DefaultFolder).Begin();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var vault = RequireVault();
            RequireNetworkSession();
            vault.Document.RequireWritable();
            _ = MatchScope(request);
            var resource = VaultSync.ParseResource(request.Endpoint);
            using var client = VaultSync.Connect(request.UserName, request.Password, transport);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(60));
            var server = await new Dav(client, resource, log).Get("restore_server_copy", deadline.Token).ConfigureAwait(false)
                ?? throw new PilotFailure("remote_missing", "The server vault could not be found.");
            var inspection = vault.InspectArchive(server, deadline.Token);
            var recovery = vault.Recovery(log);
            using (recovery.Lock()) recovery.Preserve(server, RestoreServerCopyRole, relabel: true);
            log.Write("restore_server_copy_preserved", ("sha256", server.Hash), ("remote_entry_count", inspection.Entries));
            return new(server.Hash, inspection.Entries, DateTimeOffset.UtcNow) { Endpoint = request.Endpoint, UserName = request.UserName };
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            var failure = PilotOperation.Describe(error, token);
            log.Failure("restore_server_copy_failed", failure);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
        finally { gate.Release(); }
    }

    /// <summary>Recovery role of the server copy saved before an overwriting restore.</summary>
    public const string RestoreServerCopyRole = "webdav_before_restore";

    public Task<LocalSaveReceipt> RestoreSnapshotAsync(RecoveryItem item, string confirmedHash, CancellationToken token = default) =>
        RestoreSnapshotAsync(item, confirmedHash, null, token);

    /// <summary>
    /// Restores <paramref name="item"/> as the new local version. With <paramref name="overwrite"/> (from
    /// <see cref="PrepareRestoreOverwriteAsync"/>), the next sync replaces exactly that server copy with the restored one.
    /// </summary>
    public async Task<LocalSaveReceipt> RestoreSnapshotAsync(RecoveryItem item, string confirmedHash, RestoreServerCopy? overwrite,
        CancellationToken token = default)
    {
        if (overwrite is null) return await RestoreSnapshot(item, confirmedHash, null, token).ConfigureAwait(false);
        // A sync in progress releases the session gate while it waits for the network and records its result when it
        // finishes. Wait for it, so that result cannot replace the overwrite approval recorded here.
        await synchronizationGate.WaitAsync(token).ConfigureAwait(false);
        try { return await RestoreSnapshot(item, confirmedHash, overwrite, token).ConfigureAwait(false); }
        finally { synchronizationGate.Release(); }
    }

    /// <summary>
    /// 1.1 Recovery Center, "Replace local copy with the WebDAV version": the opposite of an overwriting restore. A fresh
    /// copy of the server vault is downloaded, authenticated with this vault's credentials and identity, and kept in
    /// Recovery (<see cref="RestoreServerCopyRole"/>); it is then restored as the new local version exactly like a
    /// snapshot, so the current local copy, including changes never synchronized, is kept in Recovery first
    /// ("before_restore"). The server is not written. Nothing changes when the download or authentication fails.
    /// </summary>
    public async Task<LocalSaveReceipt> ReplaceLocalWithServerAsync(SyncRequest request, HttpMessageHandler? transport = null,
        CancellationToken token = default)
    {
        // Like an overwriting restore: a sync in progress finishes first, and none starts between the two steps.
        await synchronizationGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var copy = await PrepareRestoreOverwriteAsync(request, transport, token).ConfigureAwait(false);
            var item = (await RecoveryAsync(token).ConfigureAwait(false))
                .FirstOrDefault(candidate => candidate.Store == RecoveryStore.Current &&
                    string.Equals(candidate.Hash, copy.Hash, StringComparison.OrdinalIgnoreCase)) ??
                throw new VaultOperationException("recovery_missing_or_changed", "The downloaded WebDAV copy is missing from Recovery.");
            return await RestoreSnapshot(item, item.Hash, null, token).ConfigureAwait(false);
        }
        finally { synchronizationGate.Release(); }
    }

    private Task<LocalSaveReceipt> RestoreSnapshot(RecoveryItem item, string confirmedHash, RestoreServerCopy? overwrite,
        CancellationToken token) =>
        Run(() =>
        {
            var vault = RequireVault();
            RequireWritableSession();
            vault.Document.RequireWritable();
            if (vault.HasUnsavedChanges) throw new PilotFailure("uncommitted_revision", "Complete or cancel the current edit before restoring.");
            if (!string.Equals(item.Hash, confirmedHash, StringComparison.OrdinalIgnoreCase))
                throw new PilotFailure("confirmation_required", "Confirm the selected snapshot before restoring it.");
            Uri? overwriteResource = null;
            if (overwrite is not null)
            {
                if (managedAccess is not { Suspended: false, Profile.Endpoint: { } endpoint } scope ||
                    VaultSync.ParseResource(endpoint) != VaultSync.ParseResource(overwrite.Endpoint) ||
                    !string.Equals(scope.Profile.WebDavUser ?? "", overwrite.UserName, StringComparison.Ordinal))
                    throw new PilotFailure("sync_scope_changed", "The active vault or WebDAV settings changed. Start the restore again.");
                overwriteResource = VaultSync.ParseResource(overwrite.Endpoint);
            }
            var id = Guid.NewGuid();
            var log = new PilotLog(PilotLog.DefaultFolder).Begin(id);
            var recovery = vault.Recovery(log);
            using var held = recovery.Lock();
            var snapshot = FindRecovery(vault, item);
            var current = vault.Save(beforeSave: previous => recovery.Preserve(previous, "local_before_save"), ct: token);
            vault.ValidateRestore(snapshot, token);
            recovery.Preserve(current, "before_restore");
            recovery.Preserve(snapshot, "restore_selected");
            recovery.RecordRestore(snapshot, current);
            vault.RotateEnvelope(token);
            vault.Adopt(current, snapshot, log);
            localIntegrityBlocked = false;
            if (overwrite is not null)
            {
                TwoInputSync.RecordRestoreOverwrite(vault, overwriteResource!, overwrite.UserName, overwrite.Hash, snapshot.Hash);
                log.Write("restore_overwrite_recorded", ("approved_remote_sha256", overwrite.Hash), ("candidate_sha256", snapshot.Hash));
            }
            if (managedAccess is { } access)
            {
                access.VerifiedAt = null;
                access.PendingResolution = null;
            }
            latestReview = null;
            var changed = current.Hash != snapshot.Hash;
            var receipt = new LocalSaveReceipt(id, managedAccess is { Suspended: false } ? Guid.NewGuid() : null, snapshot.Hash, changed);
            log.Write("restore_local_committed", ("generation_before_sha256", current.Hash),
                ("generation_after_sha256", snapshot.Hash), ("save_operation", receipt.OperationId),
                ("sync_operation", receipt.SynchronizationId),
                ("next_action", overwrite is null ? "ordinary_intelligent_sync" : "approved_restore_overwrite"));
            return receipt;
        }, token);

    // Retained for the historical restore verifier. The managed application uses ordinary sync.
    public Task<bool> RestoreVerificationPendingAsync(CancellationToken token = default) =>
        Run(() => managedAccess is not null && RequireVault().Recovery().RestoreReviewPending, token);

    // Verification is deliberately a one-GET path with no reconciliation or publication.
    public async Task<RestoreVerification> VerifyRestoredServerAsync(SyncRequest request, string? returnToVerifiedHash = null,
        HttpMessageHandler? transport = null, CancellationToken token = default)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        var log = new PilotLog(PilotLog.DefaultFolder).Begin();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            RequireNetworkSession();
            var vault = RequireVault();
            var access = MatchScope(request);
            var recovery = vault.Recovery(log);
            using var held = recovery.Lock();
            if (!recovery.RestoreReviewPending || vault.HasUnsavedChanges || localIntegrityBlocked)
                throw new PilotFailure("restore_verification_unavailable", "Reopen the restored vault before verifying the server.");

            var local = Vault.ReadFile(vault.Path, vault.ActiveEnvelope);
            if (local.Hash != vault.SavedHash)
                throw new PilotFailure("local_changed", "The local vault changed. Reopen it before continuing.");
            var localInfo = vault.InspectArchive(local, token);
            var resource = VaultSync.ParseResource(request.Endpoint);
            using var client = VaultSync.Connect(request.UserName, request.Password, transport);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            var server = await new Dav(client, resource, log).Get("restore_verify_server", deadline.Token).ConfigureAwait(false)
                ?? throw new PilotFailure("remote_missing", "The server vault could not be found.");
            var serverInfo = vault.InspectArchive(server, deadline.Token);
            recovery.Preserve(local, "restore_verify_local");
            recovery.Preserve(server, "restore_verify_server");

            var scope = vault.Baseline(resource, null, log);
            var hasPublication = TwoInputSync.Inspect(vault, resource, request.UserName) == LocalSynchronizationState.PublicationUncertain ||
                new[] { "SpartaVault", "SpartaVault060", "SpartaVault070" }.Any(version =>
                    LegacyPublicationPending(new VerifiedBaseline(vault.SyncScope, resource, vault.Identity,
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), version, "sync-state"), null)));
            var canReturn = !hasPublication && serverInfo.CanRewrite &&
                TwoInputSync.VerifiedRemoteHash(vault, resource, request.UserName) == server.Hash;
            var matches = local.Hash == server.Hash;
            if (returnToVerifiedHash is not null)
            {
                if (!canReturn || server.Hash != returnToVerifiedHash)
                    throw new PilotFailure("restore_verified_version_changed", "The server version changed. Verify it again before replacing your local copy.");
                if (!matches)
                {
                    vault.ValidateRestore(server, deadline.Token);
                    recovery.RecordRestore(server, local);
                    vault.Adopt(local, server, log);
                }
                matches = true;
            }

            var ready = matches && !hasPublication;
            if (ready)
            {
                vault.VerifyOnDisk(server);
                TwoInputSync.Seed(vault, resource, request.UserName, server.Hash);
                recovery.ClearRestoreReview();
                access.VerifiedAt = System.Diagnostics.Stopwatch.GetTimestamp();
                access.Connection = request;
                access.Transport = transport;
                latestReview = null;
            }
            log.Write("restore_verification_completed", ("result", ready ? "verified" : matches ? "publication_pending" : "different"),
                ("local_sha256", local.Hash), ("remote_sha256", server.Hash));
            return new(matches, ready, canReturn && !matches, local.Hash, server.Hash, localInfo.Entries, serverInfo.Entries);
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            var failure = PilotOperation.Describe(error, token);
            log.Failure("restore_verification_failed", failure);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
        finally { gate.Release(); }
    }

    public Task<IReadOnlyList<ConflictEntry>> InspectConflictAsync(SyncReview review, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            var recovery = vault.Recovery();
            var trace = review.Trace = new ConflictResolutionTrace();
            trace.Step("review_started");
            try
            {
                var candidates = vault.InspectCompeting(RequireSnapshot(recovery, review.LocalHash),
                    RequireSnapshot(recovery, review.RemoteHash),
                    review.DirectEntryResolution && review.BaselineHash is not null ? RequireSnapshot(recovery, review.BaselineHash) : null,
                    token, directTwoInput: review.DirectEntryResolution && review.BaselineHash is null,
                    authoritative: review.AuthoritativeEntries);
                trace.Count = candidates.Count(entry => entry.CanChooseRemote);
                trace.Step("review_candidates_classified");
                return candidates;
            }
            catch (Exception error)
            {
                trace.Fail(error, token);
                throw;
            }
        }, token);

    public Task CancelConflictReviewAsync(SyncReview review, int reviewedCount, CancellationToken token = default) =>
        Run(() =>
        {
            if (ReferenceEquals(latestReview, review) && review.Trace is { } trace)
            {
                trace.Count = reviewedCount;
                trace.Step("review_cancelled");
                review.Trace = null;
            }
            return true;
        }, token);

    public Task<ConflictComparison> CompareConflictEntryAsync(SyncReview review, Guid id, CancellationToken token = default) =>
        Run(() =>
        {
            if (!ReferenceEquals(latestReview, review) || review.AuthoritativeEntries is { } ids && !ids.Contains(id))
                throw new PilotFailure("conflict_review_changed", "Refresh the comparison before viewing this revision.");
            var vault = RequireVault();
            var recovery = vault.Recovery();
            return vault.CompareConflict(RequireSnapshot(recovery, review.LocalHash), RequireSnapshot(recovery, review.RemoteHash), id, token);
        }, token);

    public Task<string> RevealConflictFieldAsync(SyncReview review, Guid id, string field, bool remote, CancellationToken token = default) =>
        Run(() =>
        {
            if (!ReferenceEquals(latestReview, review)) throw new PilotFailure("conflict_review_required", "Reopen the conflict comparison.");
            var vault = RequireVault();
            return vault.ReadConflictField(RequireSnapshot(vault.Recovery(), remote ? review.RemoteHash : review.LocalHash), id, field, token);
        }, token);

    public Task ChooseRemoteEntryAsync(SyncReview review, Guid entryId, CancellationToken token = default) =>
        ChooseConflictEntryAsync(review, entryId, true, token);

    public Task ChooseConflictEntryAsync(SyncReview review, Guid entryId, bool useRemote, CancellationToken token = default) =>
        ResolveConflictEntriesAsync(review, new Dictionary<Guid, bool> { [entryId] = useRemote }, token);

    public Task ResolveConflictEntriesAsync(SyncReview review, IReadOnlyDictionary<Guid, bool> choices, CancellationToken token = default)
    {
        var decisions = new Dictionary<Guid, bool>(choices);
        return Run(() =>
        {
            RequireWritableSession();
            var trace = review.Trace ?? new ConflictResolutionTrace();
            review.Trace = null;
            trace.Count = decisions.Count;
            trace.Step("decisions_collected");
            trace.Step("batch_apply_started");
            try
            {
                ApplyConflictBatch(review, decisions, trace, token);
                latestReview = null;
                return true;
            }
            catch (Exception error)
            {
                trace.Fail(error, token);
                throw;
            }
        }, token);
    }

    private void ApplyConflictBatch(SyncReview review, IReadOnlyDictionary<Guid, bool> decisions,
        ConflictResolutionTrace trace, CancellationToken token)
    {
        if (!ReferenceEquals(latestReview, review) || review.Reason != SyncReviewReason.CompetingChanges || !review.DirectEntryResolution)
            throw new PilotFailure("conflict_review_required", "This conflict does not support a per-entry resolution.");
        var vault = RequireVault();
        var recovery = vault.Recovery();
        using var held = recovery.Lock();
        var local = RequireSnapshot(recovery, review.LocalHash);
        var remote = RequireSnapshot(recovery, review.RemoteHash);
        trace.EvidenceRetained = true;
        trace.Step("verify_local_revision");
        vault.VerifyOnDisk(local);
        if (review.BaselineHash is not null)
        {
            if (decisions.Count != 1 || !decisions.Single().Value)
                throw new PilotFailure("conflict_review_required", "This historical review supports accepting one remote entry only.");
            vault.ResolveRemoteEntry(local, remote, RequireSnapshot(recovery, review.BaselineHash), decisions.Single().Key, recovery, token);
            trace.LocalChanged = trace.DecisionsApplied = trace.EvidenceRetained = true;
            trace.Step("completed");
        }
        else
        {
            RequireNetworkSession();
            var access = managedAccess;
            var connection = access?.Connection ?? throw new PilotFailure("managed_read_only", "Reconnect to WebDAV before resolving the conflict.");
            using var client = VaultSync.Connect(connection.UserName, connection.Password, access!.Transport);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(8));
            Snapshot? peer;
            try
            {
                trace.Step("remote_download_started");
                peer = new Dav(client, VaultSync.ParseResource(connection.Endpoint), trace.Log)
                    .Get("conflict_resolution_check", deadline.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                throw new PilotFailure("network_timeout", "WebDAV timed out. Review decisions were not applied.");
            }
            if (peer is null) throw new PilotFailure("remote_missing", "The remote vault is unavailable. Review decisions were not applied.");
            trace.Step("remote_downloaded");
            var verified = TwoInputSync.VerifiedRemoteHash(vault, VaultSync.ParseResource(connection.Endpoint), connection.UserName);
            var resource = VaultSync.ParseResource(connection.Endpoint);
            var remoteVerified = peer.Hash == verified;
            vault.ResolveTwoInputEntries(local, remote, peer, decisions, recovery, token, trace,
                review.AuthoritativeEntries, review.LocalPreviouslyVerified, remoteVerified,
                (candidate, at) => TwoInputSync.RecordApprovedResolution(vault, resource, connection.UserName,
                    local, peer, candidate, at, decisions, review.LocalPreviouslyVerified, remoteVerified));
            trace.Log.Write("conflict_batch_committed", ("count", decisions.Count), ("matches_remote", peer.Hash == remote.Hash));
            access.PendingResolution = trace;
        }
    }

    private static Snapshot FindRecovery(Vault vault, RecoveryItem item) =>
        RequireSnapshot(vault.Recovery(store: item.Store), item.Hash);

    private static Snapshot RequireSnapshot(VaultRecovery recovery, string? hash) =>
        hash is not null && recovery.ReadSnapshot(hash) is { } snapshot ? snapshot :
            throw new PilotFailure("recovery_missing_or_changed", "This encrypted snapshot is missing or its SHA-256 has changed.");
}

// Vault, part: snapshot inspection, comparison and restore.
internal sealed partial class Vault
{
    internal static void SaveEncryptedCopy(string destination, Snapshot snapshot)
    {
        if (!System.IO.Path.IsPathFullyQualified(destination) || !destination.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
            throw new PilotFailure("invalid_destination", "Choose an absolute .kdbx destination.");
        if (File.Exists(destination))
            throw new PilotFailure("destination_exists", "Choose a new path for the encrypted copy.");
        WriteNewFile(destination, snapshot);
    }

    internal void VerifyApprovedResolution(Snapshot current, Snapshot peer, string previousHash, DateTimeOffset at,
        IReadOnlyDictionary<Guid, bool> decisions, bool localVerified, bool remoteVerified, VaultRecovery recovery,
        CancellationToken token)
    {
        var original = recovery.ReadSnapshot(previousHash) ??
            throw Integrity("approved_resolution_source_unavailable");
        using var source = ReadTrusted(original, token);
        using var remote = ReadTrusted(peer, token);
        using var candidate = ReadTrusted(current, token);
        Reconciler.VerifyTwoInputs(source, remote, candidate, at, localVerified, remoteVerified, decisions);
    }

    internal RecoveryInspection InspectArchive(Snapshot snapshot, CancellationToken token)
    {
        using var model = ReadTrusted(snapshot, token);
        return new(snapshot.Hash, Identity, model.FormatVersion, model.Entries().Count, model.RootGroup.DescendantsAndSelf("Group").Count(),
            model.Settings.Cipher.ToString(), model.Settings.Derivation.ToString(), model.CanWrite);
    }

    internal RecoveryComparison CompareSnapshot(Snapshot snapshot, CancellationToken token)
    {
        using var model = ReadTrusted(snapshot, token);
        var restored = Reconciler.Index(model);
        var current = Reconciler.Index(document);
        var differences = new List<RecoveryDifference>();
        foreach (var id in restored.Keys.Union(current.Keys))
        {
            token.ThrowIfCancellationRequested();
            var a = restored.GetValueOrDefault(id);
            var b = current.GetValueOrDefault(id);
            if (a?.Node.Name != "Entry" && b?.Node.Name != "Entry") continue;
            var fields = Reconciler.DifferingFields(a, b);
            if (fields.Count != 0) differences.Add(new(id, EntryTitle(a), EntryTitle(b), fields));
        }
        var inspection = new RecoveryInspection(snapshot.Hash, Identity, model.FormatVersion, model.Entries().Count,
            model.RootGroup.DescendantsAndSelf("Group").Count(), model.Settings.Cipher.ToString(), model.Settings.Derivation.ToString(), model.CanWrite);
        return new(inspection, document.Entries().Count, differences.OrderBy(item => item.Title, StringComparer.CurrentCultureIgnoreCase).ToArray());

        static string? EntryTitle(Reconciler.Item? item)
        {
            if (item is null) return null;
            var value = item.Node.Elements("String").FirstOrDefault(field => (string?)field.Element("Key") == "Title")?.Element("Value");
            if (value is null || value.Value.Length == 0) return "Untitled";
            return KdbxDocument.IsProtected(value) ? "Protected title" : value.Value;
        }
    }

    internal IReadOnlyList<string> SnapshotEntries(Snapshot snapshot, CancellationToken token)
    {
        using var model = ReadTrusted(snapshot, token);
        return model.Entries().Select(entry => entry.Title).ToArray();
    }

    internal void ValidateRestore(Snapshot snapshot, CancellationToken token)
    {
        using var model = ReadTrusted(snapshot, token);
        model.RequireWritable();
        if (!Reconciler.SecurityMatches(document, model))
            throw new PilotFailure("recovery_security_differs", "Protection settings differ. Export and open this snapshot as a separate vault.");
    }

    /// <summary>
    /// Lists the entries that differ between two copies, with the names of the fields and never their values.
    /// </summary>
    internal IReadOnlyList<ConflictEntry> InspectCompeting(Snapshot local, Snapshot remote, Snapshot? baseline, CancellationToken token,
        bool directTwoInput = false, IReadOnlyList<Guid>? authoritative = null)
    {
        using var left = ReadTrusted(local, token);
        using var right = ReadTrusted(remote, token);
        var l = Reconciler.Index(left);
        var r = Reconciler.Index(right);
        using var ancestor = baseline is null ? null : ReadTrusted(baseline, token);
        var common = ancestor is null ? null : Reconciler.Index(ancestor);
        var variants = new List<ConflictEntry>();
        foreach (var id in authoritative ?? l.Keys.Union(r.Keys))
        {
            token.ThrowIfCancellationRequested();
            var a = l.GetValueOrDefault(id);
            var b = r.GetValueOrDefault(id);
            if (a?.Node.Name != "Entry" && b?.Node.Name != "Entry")
                continue;
            var names = directTwoInput && a is not null && b is not null
                ? Reconciler.R3DifferingFields(a, b) : Reconciler.DifferingFields(a, b);
            if (names.Count == 0 && authoritative is null) continue;
            variants.Add(new(id, Title(a), Title(b), names, directTwoInput
                ? authoritative is not null : CanResolve(a, b, common?.GetValueOrDefault(id)))
            {
                RevisionStamp = directTwoInput && a is not null && b is not null
                    ? Reconciler.EntryRevisionStamp(a) + Reconciler.EntryRevisionStamp(b) : null
            });
        }
        return variants;
        static string Title(Reconciler.Item? item)
        {
            if (item is null) return "Absent";
            var value = item.Node.Elements("String").FirstOrDefault(field => (string?)field.Element("Key") == "Title")?.Element("Value");
            if (value is null || value.Value.Length == 0) return "Untitled";
            return KdbxDocument.IsProtected(value) ? "Protected title" : value.Value;
        }
    }

    internal ConflictComparison CompareConflict(Snapshot local, Snapshot remote, Guid id, CancellationToken token)
    {
        using var left = ReadTrusted(local, token);
        using var right = ReadTrusted(remote, token);
        var a = left.FindEntry(id);
        var b = right.FindEntry(id);
        var first = Fields(a);
        var second = Fields(b);
        var projectedFirst = Reconciler.Index(left).GetValueOrDefault(id);
        var projectedSecond = Reconciler.Index(right).GetValueOrDefault(id);
        var exactDifferences = Reconciler.R3DifferentStringKeys(projectedFirst, projectedSecond);
        var fields = first.Keys.Union(second.Keys).Order(StringComparer.Ordinal).Select(name =>
        {
            var one = first.GetValueOrDefault(name);
            var two = second.GetValueOrDefault(name);
            var protectOne = one is not null && KdbxDocument.IsProtected(one);
            var protectTwo = two is not null && KdbxDocument.IsProtected(two);
            var mask = name.Equals("Password", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("OTP", StringComparison.OrdinalIgnoreCase) || name.Contains("Passkey", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("WebAuthn", StringComparison.OrdinalIgnoreCase);
            var maskOne = one is not null && (protectOne || mask);
            var maskTwo = two is not null && (protectTwo || mask);
            return new ConflictField(name, maskOne ? null : one?.Value, maskTwo ? null : two?.Value,
                maskOne, maskTwo, exactDifferences.Contains(name), protectOne, protectTwo);
        }).ToArray();
        var attachmentsA = Attachments(a, left);
        var attachmentsB = Attachments(b, right);
        var different = attachmentsA.Keys.Union(attachmentsB.Keys).Where(name =>
            attachmentsA.GetValueOrDefault(name) != attachmentsB.GetValueOrDefault(name)).ToArray();
        return new(Modified(a), Modified(b), a?.Element("History")?.Elements("Entry").Count() ?? 0,
            b?.Element("History")?.Elements("Entry").Count() ?? 0, fields, attachmentsA.Keys.ToArray(), attachmentsB.Keys.ToArray(), different);

        static DateTimeOffset? Modified(System.Xml.Linq.XElement? entry) =>
            KdbxDocument.ReadTime(entry?.Element("Times")?.Element("LastModificationTime"));
        static Dictionary<string, System.Xml.Linq.XElement> Fields(System.Xml.Linq.XElement? entry) =>
            (entry?.Elements("String") ?? []).ToDictionary(field => field.Element("Key")!.Value, field => field.Element("Value")!, StringComparer.Ordinal);
        static Dictionary<string, string> Attachments(System.Xml.Linq.XElement? entry, KdbxDocument source) =>
            (entry?.Elements("Binary") ?? []).ToDictionary(item => item.Element("Key")!.Value,
                item => Snapshot.ComputeHash(source.Binaries[(int)item.Element("Value")!.Attribute("Ref")!]), StringComparer.Ordinal);
    }

    internal string ReadConflictField(Snapshot source, Guid id, string field, CancellationToken token)
    {
        using var database = ReadTrusted(source, token);
        return database.FindEntry(id) is { } entry ? KdbxDocument.Field(entry, field) : "";
    }

    /// <summary>
    /// Applies the user's per-entry decisions to the copies they were made for. If the server copy changed since the
    /// review, the decisions still apply only when none of the reviewed entries is different.
    /// </summary>
    internal void ResolveTwoInputEntries(Snapshot local, Snapshot reviewedRemote, Snapshot freshRemote,
        IReadOnlyDictionary<Guid, bool> decisions, VaultRecovery recovery, CancellationToken token, ConflictResolutionTrace? trace = null,
        IReadOnlyList<Guid>? authoritative = null, bool localVerified = false, bool remoteVerified = false,
        Action<Snapshot, DateTimeOffset>? beforeInstall = null)
    {
        trace?.Step("authenticate_inputs");
        if (HasUnsavedChanges) throw Integrity("uncommitted_revision");
        using var model = ReadTrusted(local, token);
        using var peer = ReadTrusted(freshRemote, token);
        using var reviewed = freshRemote.Hash == reviewedRemote.Hash ? null : ReadTrusted(reviewedRemote, token);
        var left = Reconciler.Index(model);
        var right = Reconciler.Index(peer);
        var oldRight = reviewed is null ? right : Reconciler.Index(reviewed);
        trace?.Step("inputs_authenticated");
        trace?.Step("remote_hash_checked");
        if (decisions.Count == 0 || authoritative is not null && !decisions.Keys.ToHashSet().SetEquals(authoritative) ||
            decisions.Keys.Any(id => !left.ContainsKey(id) || !oldRight.TryGetValue(id, out var old) ||
                !right.TryGetValue(id, out var current) ||
                Reconciler.EntryRevisionStamp(old) != Reconciler.EntryRevisionStamp(current)))
            throw new PilotFailure("conflict_review_changed",
                "The affected revisions changed. Only unchanged decisions can be reused.", "reviewed_revision_changed");

        trace?.Step("decisions_revalidated");
        var now = DateTimeOffset.UtcNow;
        trace?.Step("construct_model");
        using var merged = Construct();
        trace?.Step("model_constructed");

        KdbxDocument Construct()
        {
            try
            {
                return Reconciler.MergeTwoInputs(model, peer, now, localVerified, remoteVerified, trace?.Log, decisions);
            }
            catch (PilotFailure error) when (error.Stage is "competing_substantive_changes" or "stale_conflict_decision")
            {
                throw new PilotFailure("conflict_review_changed",
                    "The set of affected revisions changed. Only unchanged decisions can be reused.", error.Stage);
            }
        }
        trace?.Step("serialize");
        var verified = SerializeApproved(merged, token);
        trace?.Step("serialized");
        using var reopened = ReadTrusted(verified, token);
        Reconciler.VerifyTwoInputs(model, peer, reopened, now, localVerified, remoteVerified, decisions);
        trace?.Step("history_verified");
        trace?.Step("metadata_verified");
        trace?.Step("candidate_verified");
        recovery.Preserve(local, "conflict_local");
        recovery.Preserve(reviewedRemote, "conflict_reviewed_remote");
        if (freshRemote.Hash != reviewedRemote.Hash) recovery.Preserve(freshRemote, "conflict_remote");
        if (trace is not null) trace.EvidenceRetained = true;
        token.ThrowIfCancellationRequested();
        beforeInstall?.Invoke(verified, now);
        token.ThrowIfCancellationRequested();
        trace?.Step("install_local");
        Install(verified, local, trace?.Log);
        if (trace is not null)
        {
            trace.LocalChanged = trace.DecisionsApplied = true;
            trace.Step("local_installed");
        }
    }

    internal void ResolveRemoteEntry(Snapshot local, Snapshot remote, Snapshot baseline, Guid id, VaultRecovery recovery, CancellationToken token)
    {
        document.RequireWritable();
        if (HasUnsavedChanges)
            throw new PilotFailure("unsaved_changes", "Save local edits and reassess the conflict first.");
        using var peer = ReadTrusted(remote, token);
        using var model = ReadTrusted(local, token);
        if (!Reconciler.SecurityMatches(model, peer) || !peer.CanWrite)
            throw Integrity("candidate_identity_or_security");
        var left = Reconciler.Index(model).GetValueOrDefault(id);
        var right = Reconciler.Index(peer).GetValueOrDefault(id);
        using var ancestor = ReadTrusted(baseline, token);
        var common = Reconciler.Index(ancestor).GetValueOrDefault(id);
        if (!CanResolve(left, right, common))
            throw new PilotFailure("conflict_review_required", "Both copies must have competing edits to this entry in the same group.");
        recovery.Preserve(local, "conflict_local");
        recovery.Preserve(remote, "conflict_remote");
        left!.Node.ReplaceWith(Reconciler.ImportEntry(right!, model));
        var verified = SerializeApproved(model, token);
        recovery.Preserve(verified, "conflict_resolution");
        token.ThrowIfCancellationRequested();
        Install(verified, local, null);
    }

    private static bool CanResolve(Reconciler.Item? local, Reconciler.Item? remote, Reconciler.Item? ancestor) =>
        local?.Node.Name == "Entry" && remote?.Node.Name == "Entry" && ancestor?.Node.Name == "Entry" &&
        local.Parent == remote.Parent && local.Parent == ancestor.Parent &&
        !Reconciler.ValueEqual(local, remote) && !Reconciler.ValueEqual(local, ancestor) &&
        !Reconciler.ValueEqual(remote, ancestor);
}
