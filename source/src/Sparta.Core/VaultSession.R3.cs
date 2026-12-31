using System.Diagnostics;
using System.Net.Http;

namespace Sparta.Core;

// VaultSession, part: Intelligent Sync (R3) and Local Merge Only.
public sealed partial class VaultSession
{
    private ManagedAccess? managedAccess;
    private readonly SemaphoreSlim synchronizationGate = new(1, 1);

    /// <summary>How long a reconciled candidate waits for the workspace before the attempt defers and retries.</summary>
    internal static TimeSpan LocalInstallWaitLimit { get; set; } = TimeSpan.FromSeconds(30);
    internal static TimeSpan LocalInstallPollInterval { get; set; } = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// The open WebDAV vault's connection and what is known about its server in this session. Never stored.
    /// </summary>
    private sealed class ManagedAccess(VaultProfile profile)
    {
        internal VaultProfile Profile = profile;
        internal SyncRequest? Connection;
        internal HttpMessageHandler? Transport;
        internal long? VerifiedAt;
        internal long? AtomicProofAt;
        internal bool Offline;
        internal string? OpenOperation;
        internal bool Suspended;
        internal ConflictResolutionTrace? PendingResolution;
    }

    // A save made after an approved overwriting restore, before its publication, stays part of the approved version.
    private void CarryRestoreOverwrite(Vault vault, string? before, string after, PilotOperation? log)
    {
        if (before is null || before == after || managedAccess is not { Profile.Endpoint: { } endpoint } access) return;
        try
        {
            if (TwoInputSync.AdvanceRestoreOverwrite(vault, VaultSync.ParseResource(endpoint), access.Profile.WebDavUser, before, after))
                log?.Write("restore_overwrite_carried", ("generation_before_sha256", before), ("generation_after_sha256", after));
        }
        catch (Exception error) when (error is PilotFailure or IOException or UnauthorizedAccessException or UriFormatException)
        {
            // The save is committed. Without the carried approval the next sync withdraws it and asks for review.
            log?.Write("restore_overwrite_carry_failed", ("reason", PilotOperation.Describe(error).Code));
        }
    }

    private bool LocalMutationAvailable => active?.CanEdit == true && !localIntegrityBlocked && !Restrictions.ReadOnly;

    /// <summary>True while a restore that replaces the WebDAV version waits for the user's manual sync.</summary>
    public Task<bool> RestorePublicationPausedAsync(CancellationToken token = default) =>
        Run(() => active is { } vault && managedAccess is { Profile.Endpoint: { } endpoint } access &&
            TwoInputSync.RestoreOverwritePending(vault, VaultSync.ParseResource(endpoint), access.Profile.WebDavUser), token);

    public Task<bool> CanModifyAsync(CancellationToken token = default) =>
        Run(() => LocalMutationAvailable, token);

    public Task UpdateManagedPolicyAsync(VaultProfile profile, bool credentialsChanged, CancellationToken token = default) =>
        Run(() =>
        {
            if (managedAccess is not { } access || access.Profile.Id != profile.Id) return false;
            if (profile.Endpoint != access.Profile.Endpoint || profile.WebDavUser != access.Profile.WebDavUser)
            {
                Suspend(access);
                return false;
            }
            access.Profile = profile;
            if (credentialsChanged)
            {
                access.VerifiedAt = null;
                access.Connection = null;
                access.AtomicProofAt = null;
            }
            return true;
        }, token);

    public Task SuspendManagedAccessAsync(CancellationToken token = default) => Run(() =>
    {
        if (managedAccess is { } access) Suspend(access);
        return true;
    }, token);

    private static void Suspend(ManagedAccess access)
    {
        access.Suspended = true;
        access.VerifiedAt = null;
        access.Connection = null;
        access.AtomicProofAt = null;
    }

    public Task<SyncOutcome> SynchronizeAsync(SyncRequest request, IProgress<SyncProgress>? progress = null,
        CancellationToken cancellationToken = default, HttpMessageHandler? transport = null, string trigger = "manual",
        LocalSaveReceipt? save = null, int retryAttempt = 1, Func<IReadOnlySet<Guid>, LocalInstallDecision>? allowLocalUpdate = null) =>
        RunSynchronization(request, progress, cancellationToken, transport, trigger, save, retryAttempt, allowLocalUpdate);

    public Task<SyncOutcome> RefreshOnOpenAsync(string endpoint, string user, string password,
        CancellationToken cancellationToken, HttpMessageHandler? transport = null, IProgress<SyncProgress>? progress = null) =>
        RunSynchronization(new(endpoint, user, password, SyncMode.Intelligent), progress, cancellationToken, transport, "open");

    private async Task<SyncOutcome> RunSynchronization(SyncRequest request, IProgress<SyncProgress>? progress,
        CancellationToken token, HttpMessageHandler? transport, string trigger, LocalSaveReceipt? save = null,
        int retryAttempt = 1, Func<IReadOnlySet<Guid>, LocalInstallDecision>? allowLocalUpdate = null)
    {
        // 1.1.8: no WebDAV request at all in a read-only or local-only session, checked before anything else.
        try { RequireNetworkSession(); }
        catch (PilotFailure refused) { throw new VaultOperationException(refused.Code, refused.Message); }
        await synchronizationGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            return await SynchronizeWithLocalAccess(request, progress, token, transport, trigger, save, retryAttempt,
                allowLocalUpdate).ConfigureAwait(false);
        }
        finally { synchronizationGate.Release(); }
    }

    /// <summary>
    /// Runs one synchronization for the open vault and turns its result into what the workspace shows. The session gate
    /// is held only for local work: WaitForNetwork releases it during each network wait and afterwards checks that the
    /// same vault and settings are still active. Network failures leave the local vault usable and are retried; a
    /// failed local integrity check blocks further synchronization until the file has been reviewed.
    /// </summary>
    private async Task<SyncOutcome> SynchronizeWithLocalAccess(SyncRequest request, IProgress<SyncProgress>? progress,
        CancellationToken token, HttpMessageHandler? transport, string trigger, LocalSaveReceipt? save,
        int retryAttempt, Func<IReadOnlySet<Guid>, LocalInstallDecision>? allowLocalUpdate)
    {
        var elapsed = Stopwatch.StartNew();
        await gate.WaitAsync(token).ConfigureAwait(false);
        var wait = elapsed.ElapsedMilliseconds;
        var log = new PilotLog(PilotLog.DefaultFolder).Begin(retryAttempt == 1 ? save?.SyncId : null);
        log.RetryAttempt = retryAttempt;
        var terminal = "failed";
        string? failureReason = null;
        var pending = true;
        var retry = false;
        ConflictResolutionTrace? resolution = null;
        var deferredForDraft = false;
        ManagedAccess? currentAccess = null;
        Vault? currentVault = null;
        trigger = trigger is "open" or "save" or "restore" or "reconnection" or "interval" or "activation" or "confirmed_edit" or
            "conflict_resolution" ? trigger : "manual";
        log.Stage = "local_access";
        log.Write("two_input_sync_started", ("trigger", trigger), ("gate_wait_ms", wait),
            ("save_operation", save?.OperationId), ("generation_before_sha256", save?.Generation),
            ("profile_id", managedAccess?.Profile.Id.ToString("N")), ("local_exists", active is not null),
            ("open_operation", trigger is "open" or "restore" ? managedAccess?.OpenOperation : null));
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (localIntegrityBlocked)
                throw new PilotFailure("local_integrity_review", "Use Recovery or reopen the verified encrypted file before synchronizing.");
            var vault = currentVault = RequireVault();
            log.Stage = "scope_validation";
            var access = currentAccess = MatchScope(request);
            var resource = VaultSync.ParseResource(request.Endpoint);
            resolution = request.Mode == SyncMode.Intelligent ? access.PendingResolution : null;
            if (resolution is not null)
            {
                resolution.Step("resolution_publication_started");
                resolution.Log.Write("resolution_sync_linked", ("sync_operation", log.Id));
            }
            if (access.Connection is { } prior && prior.Password != request.Password)
            {
                access.AtomicProofAt = null;
                access.VerifiedAt = null;
            }
            access.Connection = request;
            access.Transport = transport;
            // D-095-02: after a restore that replaces the WebDAV version, only the user's own Sync publishes it, so
            // there is time to inspect the restored copy. Automatic checks make no request while it waits.
            if (trigger != "manual" && TwoInputSync.RestoreOverwritePending(vault, resource, request.UserName))
            {
                terminal = "restore_paused";
                pending = true;
                log.Write("restore_overwrite_paused", ("trigger", trigger), ("next_action", "manual_sync"));
                return new(SyncResult.PublicationPending) { RestorePaused = true };
            }
            log.Stage = "earlier_publication_journal";
            foreach (var legacy in new[] { "SpartaVault", "SpartaVault060", "SpartaVault070" })
            {
                var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), legacy, "sync-state");
                if (LegacyPublicationPending(new VerifiedBaseline(vault.SyncScope, resource, vault.Identity, root, null)))
                    throw new PilotFailure("legacy_publication_pending", "Resolve the earlier version's pending publication before synchronizing here.");
            }
            using var client = VaultSync.Connect(request.UserName, request.Password, transport);
            var options = new SyncOptions(request.Mode)
            {
                AuthenticationIdentity = request.UserName,
                ConflictResolution = resolution,
                PublishWhenMissing = request.PublishToEmptyLocation && request.Mode == SyncMode.Intelligent,
                Progress = stage => progress?.Report(new(log.Id, stage))
            };
            var atomic = access.AtomicProofAt is { } proof && Stopwatch.GetElapsedTime(proof) < TimeSpan.FromHours(1);
            log.Stage = "initial_download";
            var outcome = await Task.Run(() => TwoInputSync.Run(vault, client, resource, options,
                atomic, token, log, WaitForNetwork, allowLocalUpdate is null ? null : LocalInstallReady), token).ConfigureAwait(false);

            // Only the install step consults the workspace. The reconciled candidate is kept while the
            // workspace finishes its current action; a newer local generation still aborts the attempt.
            Task LocalInstallReady(IReadOnlySet<Guid> changed, CancellationToken ct) => allowLocalUpdate!(changed) switch
            {
                LocalInstallDecision.Install => Task.CompletedTask,
                LocalInstallDecision.DeferForDraft => Task.FromException(DeferForDraft()),
                _ => WaitForLocalUpdate(changed, ct)
            };

            async Task WaitForLocalUpdate(IReadOnlySet<Guid> changed, CancellationToken ct)
            {
                var waited = Stopwatch.StartNew();
                log.Write("sync_local_install_waiting", ("reason", "workspace_busy"), ("changed_entry_count", changed.Count));
                while (allowLocalUpdate!(changed) is var decision && decision != LocalInstallDecision.Install)
                {
                    if (decision == LocalInstallDecision.DeferForDraft) throw DeferForDraft();
                    if (waited.Elapsed >= LocalInstallWaitLimit)
                        throw new PilotFailure("local_changed_during_sync", "Local changes are pending synchronization.",
                            "local_installation_wait");
                    await Task.Delay(LocalInstallPollInterval, ct).ConfigureAwait(false);
                }
                log.Write("sync_local_install_resumed", ("waited_ms", waited.ElapsedMilliseconds));
            }

            PilotFailure DeferForDraft()
            {
                deferredForDraft = true;
                log.Write("sync_local_install_deferred", ("reason", "open_draft_entry_changed_on_server"));
                return new PilotFailure("local_changed_during_sync", "The server has a newer version of the entry being edited.",
                    "local_installation_wait");
            }

            async Task WaitForNetwork(Task pending)
            {
                await WaitWithoutLocalGate(pending).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                if (disposed || !ReferenceEquals(active, vault) || !ReferenceEquals(managedAccess, access) ||
                    access.Suspended || !ReferenceEquals(access.Connection, request))
                    throw new PilotFailure("sync_scope_changed", "The active vault or WebDAV settings changed.", "scope_validation");
                if (localIntegrityBlocked)
                    throw new PilotFailure("local_integrity_review", "Use Recovery or reopen the verified encrypted file.");
            }
            latestReview = outcome.Review;
            if (outcome.IsVerifiedCurrent) access.VerifiedAt = Stopwatch.GetTimestamp();
            else if (outcome.Review is not null) access.VerifiedAt = null;
            if (access.Offline && log.Gets > 0)
                log.Write("sync_connectivity_restored", ("trigger", trigger), ("result", outcome.Result.ToString()));
            access.Offline = false;
            log.Write("sync_local_access", ("result", LocalMutationAvailable ? "editable" : "read_only"));
            if (resolution is not null)
            {
                if (outcome.IsVerifiedCurrent)
                {
                    resolution.Step("resolution_publication_verified");
                    resolution.Step("resolution_completed");
                    access.PendingResolution = null;
                }
                else
                {
                    resolution.Fail(resolution.Stage, outcome.Review?.Cause ?? outcome.Result.ToString());
                    if (outcome.Review is not null) access.PendingResolution = null;
                }
            }
            pending = !outcome.IsVerifiedCurrent;
            retry = outcome.Result is SyncResult.RemoteChanged or SyncResult.PublicationPending;
            failureReason = outcome.Review?.Cause;
            terminal = outcome.Result switch
            {
                SyncResult.AlreadyCurrent or SyncResult.Equivalent => "already_synchronized",
                SyncResult.RemoteAdopted => "remote_changes_adopted",
                SyncResult.Published => "reconciled_and_published",
                SyncResult.RemoteChanged => "remote_continuously_changing",
                SyncResult.ReviewRequired when outcome.Review?.Reason == SyncReviewReason.CompetingChanges => "conflict_requires_review",
                SyncResult.ReviewRequired when outcome.Review?.Reason == SyncReviewReason.Publication => "publication_verification_failed",
                SyncResult.ReviewRequired => "reconciliation_refused",
                _ => "publication_pending"
            };
            log.Write("two_input_sync_classified", ("result", terminal), ("reason", failureReason));
            return outcome with { AddedEntries = log.Added, ModifiedEntries = log.Modified, DeletedEntries = log.Deleted };
        }
        catch (Exception error) when (token.IsCancellationRequested)
        {
            terminal = "cancelled";
            failureReason = "caller_cancelled";
            resolution?.Fail(error, token);
            throw new OperationCanceledException("Synchronization cancelled.", error, token);
        }
        catch (PilotFailure error) when (error.Code == "local_changed_during_sync")
        {
            terminal = "local_update_pending";
            failureReason = error.Code;
            retry = true;
            log.Write("sync_local_update_deferred", ("reason", deferredForDraft ? "open_draft_entry_changed" : error.Code),
                ("stage", log.Stage), ("pending", true));
            return new(SyncResult.PublicationPending) { DeferredForDraft = deferredForDraft };
        }
        catch (Exception error)
        {
            var failure = PilotOperation.Describe(error, token);
            failureReason = failure.Code;
            log.Stage = failure.Stage ?? log.Stage;
            retry = VaultOperationException.IsNetworkUnavailable(failure.Code);
            if (currentAccess is not null)
            {
                currentAccess.Offline = retry;
                if (!retry) currentAccess.VerifiedAt = null;
            }
            if (log.Stage is "local_open" or "local_installation" or "publish_prepare" &&
                failure.Code is "local_changed" or "vault_envelope_invalid" or "vault_generation_review" or
                    "vault_envelope_key_unavailable" or "invalid_data" or "incorrect_database_credentials")
                localIntegrityBlocked = true;
            terminal = retry ? "offline_local_available" : failure.Code switch
            {
                "webdav_authentication_failed" or "incorrect_database_credentials" => "authentication_failed",
                _ when log.Stage == "local_installation" => "local_persistence_failed",
                _ when log.Stage?.StartsWith("publish_", StringComparison.Ordinal) == true => "publication_verification_failed",
                _ => "synchronization_failed"
            };
            if (retry)
                log.Write("sync_offline", ("reason", failure.Code), ("local_exists", currentVault is not null),
                    ("local_access", LocalMutationAvailable ? "editable" : "read_only"), ("pending", pending));
            log.Write("sync_failed", ("reason", failure.Code), ("stage", log.Stage));
            resolution?.Fail(error, token);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
        finally
        {
            log.Write("two_input_sync_finished", ("result", terminal), ("trigger", trigger), ("reason", failureReason),
                ("stage", log.Stage), ("duration_ms", elapsed.ElapsedMilliseconds), ("gate_wait_ms", wait),
                ("get_count", log.Gets), ("put_count", log.Puts), ("added_count", log.Added), ("modified_count", log.Modified),
                ("deleted_count", log.Deleted), ("pruned_history_count", log.Pruned), ("conflict_count", log.Conflicts),
                ("local_sha256", currentVault?.SavedHash), ("generation_after_sha256", currentVault?.SavedHash),
                ("verified_remote_sha256", log.VerifiedRemoteHash), ("pending", pending),
                ("local_access", LocalMutationAvailable ? "editable" : "read_only"), ("retry_scheduled", retry),
                ("save_operation", save?.OperationId));
            gate.Release();
        }
    }

    private async Task WaitWithoutLocalGate(Task pending)
    {
        gate.Release();
        try { await pending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing); }
        finally { await gate.WaitAsync().ConfigureAwait(false); }
    }

    public async Task VerifyConditionalWritesAsync(SyncRequest request, CancellationToken token = default,
        HttpMessageHandler? transport = null)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            RequireNetworkSession();
            var access = MatchScope(request);
            access.AtomicProofAt = null;
            var resource = VaultSync.ParseResource(request.Endpoint);
            using var client = VaultSync.Connect(request.UserName, request.Password, transport);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(40));
            var current = await new Dav(client, resource).Get("conditional_validation", deadline.Token).ConfigureAwait(false);
            if (current is null || current.TagClass != "strong")
                throw new PilotFailure("conditional_not_verified", "This WebDAV resource did not supply a strong validator.");
            RequireVault().HasIdentity(current, deadline.Token);
            await Dav.VerifyConditions(client, new Uri(resource, "spartasync-probe-" + Guid.NewGuid().ToString("N") + ".bin"),
                deadline.Token, new PilotLog(PilotLog.DefaultFolder).Begin()).ConfigureAwait(false);
            access.AtomicProofAt = Stopwatch.GetTimestamp();
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            var failure = PilotOperation.Describe(error, token);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
        finally { gate.Release(); }
    }

    private ManagedAccess MatchScope(SyncRequest request)
    {
        if (managedAccess is not { Suspended: false } access || access.Profile.Endpoint is not { } endpoint ||
            VaultSync.ParseResource(endpoint) != VaultSync.ParseResource(request.Endpoint) ||
            !string.Equals(access.Profile.WebDavUser ?? "", request.UserName, StringComparison.Ordinal))
            throw new PilotFailure("sync_scope_changed", "Reopen the managed vault with its saved WebDAV settings before synchronizing.");
        return access;
    }

    public Task<string?> EntryRevisionStampAsync(Guid id, CancellationToken token = default) => Run(() =>
    {
        var vault = RequireVault();
        return Reconciler.Index(vault.Document).TryGetValue(id, out var entry) && entry.Node.Name == "Entry"
            ? Reconciler.EntryRevisionStamp(entry) : null;
    }, token);

    // Local mutation depends on the authenticated local file. Publication verifies its own scope and peer.
    private Vault RequireMutableVault(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var vault = RequireVault();
        if (vault.ReadOnlyView)
            throw new PilotFailure("backup_read_only", "This backup is open read-only. Open the vault itself to make changes.");
        RequireWritableSession();
        if (localIntegrityBlocked)
            throw new PilotFailure("local_integrity_review", "The local vault is read-only. Use Recovery or reopen the verified encrypted file.");

        return vault;
    }
}
