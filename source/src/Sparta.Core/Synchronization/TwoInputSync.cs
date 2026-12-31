using System.Net;
using System.Net.Http;

namespace Sparta.Core;

/// <summary>Reconcile the active vault and a fresh peer snapshot without staging a routine third database.</summary>
internal static class TwoInputSync
{
    private const int MaximumIterations = 5;
    internal const string PublicationConfirmedStage = "Publication confirmed";

    /// <summary>
    /// Synchronizes the active vault with its WebDAV copy. At most five rounds and two minutes.
    /// 1. Save locally, then ask the server whether anything changed (a conditional read when the last verified state
    /// allows it).
    /// 2. Settle what an interrupted run left: its upload arrived, never arrived, or needs review.
    /// 3. In each round, merge the two copies entry by entry and install the result locally before anything is
    /// uploaded.
    /// 4. Read the server again. If it moved, start another round with the new copy.
    /// 5. If the server lacks something, write the intent to disk, upload, and read the result back twice (at once and
    /// after two seconds).
    /// Nothing is reported as synchronized without that proof, and an upload with an unknown outcome is never simply
    /// repeated.
    /// The local lock is released during network waits (WaitForWebDav), so the user can keep working; a local save made
    /// meanwhile ends the attempt, which is then retried.
    /// </summary>
    internal static async Task<SyncOutcome> Run(Vault vault, HttpClient client, Uri resource, SyncOptions options,
        bool verifiedAtomic, CancellationToken token, PilotOperation? log = null, Func<Task, Task>? waitForWebDav = null,
        Func<IReadOnlySet<Guid>, CancellationToken, Task>? localInstallReady = null)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        if (log is not null) { log.IterationLimit = MaximumIterations; log.Stage = "local_open"; }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromMinutes(2));
        var ct = budget.Token;
        var recovery = vault.Recovery(log);
        using var synchronization = recovery.Lock(network: true);
        using var held = new LocalAccess(recovery);
        if (vault.HasUnsavedChanges)
            throw new PilotFailure("local_changed_during_sync", "Local changes are pending synchronization.");
        var local = vault.Save(ct: ct);
        var envelope = vault.Envelope;
        var scope = vault.Baseline(resource, options.StateDirectory, log);
        var manifest = Manifest(scope, options.AuthenticationIdentity);
        if (log is not null) log.Stage = "sync_state";
        var state = ReadState(manifest, vault.Identity);
        var restoreHistory = recovery.RestoreReviewPending;
        log?.Write("two_input_local_state", ("local_exists", true), ("authentication", "authenticated_active_hash"),
            ("local_sha256", local.Hash), ("generation_after_sha256", local.Hash), ("bytes", local.Bytes.Length),
            ("local_entry_count", vault.Document.Entries().Count), ("local_format", vault.Document.FormatVersion),
            ("pending", state.Intent is not null || state.LocalHash != local.Hash),
            ("legacy_restore", restoreHistory), ("reason", restoreHistory ? "restore_record_retained_for_recovery" : null),
            ("next_action", "ordinary_intelligent_sync"),
            ("operation_timeout_ms", 120000));
        var dav = new Dav(client, resource, log, token);
        var authenticatedRemote = local.Hash;
        string? reconciledLocalReference = null;
        var legacy = new PublicationJournal(scope, recovery, vault, log);
        var legacyPending = legacy.Read();
        var unchangedLocal = state.LocalHash == local.Hash && state.Intent is null && state.Approval is null && state.Overwrite is null &&
            legacyPending is null;
        // S-6: a verified local generation with a recorded strong validator first asks the server whether anything
        // changed. A confirmed, uncached 304 proves the verified remote is still current: no body, no key derivation.
        Snapshot? conditionalBody = null;
        if (unchangedLocal && options.Mode == SyncMode.Intelligent && StrongTag(state.RemoteTag) is { } known)
        {
            if (log is not null) log.Stage = "initial_download";
            var probe = await ReadWebDavResult(PreparedConditional());
            async Task<DavRead> PreparedConditional()
            {
                var read = await dav.GetUnlessMatch("initial_download", known, ct).ConfigureAwait(false);
                if (read.Snapshot is { } body && body.Hash != authenticatedRemote && waitForWebDav is not null)
                    await Task.Run(() => vault.PrepareKey(body, ct), ct).ConfigureAwait(false);
                return read;
            }
            if (probe.Status == DavReadStatus.NotModified)
            {
                if (log is not null) { log.Stage = "verified_baseline"; log.VerifiedRemoteHash = state.RemoteHash; }
                vault.VerifyOnDisk(local);
                RetireRestoreRecord();
                log?.Write("two_input_sync_completed", ("reason", SyncResult.AlreadyCurrent.ToString()),
                    ("protection", WriteProtection.None.ToString()), ("validation", "if_none_match_304"),
                    ("duration_ms", elapsed.ElapsedMilliseconds));
                return new(SyncResult.AlreadyCurrent);
            }
            if (probe.Status == DavReadStatus.Missing)
                throw new PilotFailure("remote_missing", "The remote WebDAV vault was not found.", "initial_download");
            if (probe.Status == DavReadStatus.Body) conditionalBody = Accept(probe.Snapshot!);
        }
        Snapshot remote;
        if (conditionalBody is not null) remote = conditionalBody;
        else if (options.PublishWhenMissing)
        {
            // D-095-08: only an explicit upload request treats a fresh 404 as an empty location to publish into.
            if (log is not null) log.Stage = "initial_download";
            if (await ReadWebDavResult(GetPrepared("initial_download")) is { } existing) remote = Accept(existing);
            else
            {
                remote = local;
                return await PublishFirst();
            }
        }
        else remote = await ReadFresh("initial_download");
        if (legacyPending is { } legacyIntent)
        {
            if (remote.Hash != legacyIntent.Expected && remote.Hash != legacyIntent.Intended)
                return Review(SyncReviewReason.Publication, "legacy_publication_requires_review");
            if (remote.Hash == legacyIntent.Intended)
            {
                await WaitForWebDav(options.Delay(TimeSpan.FromSeconds(2), ct));
                var confirmation = await ReadFresh("legacy_publish_follow_up");
                if (confirmation.Hash != remote.Hash)
                    return Review(SyncReviewReason.Publication, "legacy_publication_requires_review", confirmation);
            }
            legacy.Mark(legacyIntent, "aborted");
            if (legacy.Read() is not null)
                return Review(SyncReviewReason.Publication, "legacy_publication_record_unavailable");
        }

        if (state.Intent is { } interrupted)
        {
            log?.Write("publication_restart_assessed", ("matches_expected", remote.Hash == interrupted.Expected),
                ("matches_intended", remote.Hash == interrupted.Intended));
            if (remote.Hash == interrupted.Intended)
            {
                await WaitForWebDav(options.Delay(TimeSpan.FromSeconds(2), ct));
                var settled = await ReadFresh("publish_follow_up");
                log?.Write("publication_delayed_readback", ("expected_sha256", interrupted.Intended),
                    ("actual_sha256", settled.Hash), ("matched", settled.Hash == interrupted.Intended));
                if (settled.Hash != interrupted.Intended)
                    return Review(SyncReviewReason.Publication, "interrupted_publication_diverged", settled);

                // A later local Save may already have replaced the intended local generation.
                // Verify the previous publication without marking those later edits synchronized.
                state = new(vault.Identity, interrupted.Intended, settled.Hash, options.Clock(), null);
                remote = settled;
            }
            else if (remote.Hash == interrupted.Expected)
                state = state with { Intent = null };
            else
                return Review(SyncReviewReason.Publication, "interrupted_publication_diverged");
            Persist();
        }

        var installedLocalChanges = false;
        for (var iteration = 1; iteration <= MaximumIterations; iteration++)
        {
            ct.ThrowIfCancellationRequested();
            if (log is not null) { log.Iteration = iteration; log.Stage = "entry_reconciliation"; }
            options.Progress?.Invoke("Comparing database entries");
            var matchedLocal = state.LocalHash == local.Hash || reconciledLocalReference == local.Hash;
            var matchedRemote = state.RemoteHash == remote.Hash;
            var classification = (state.LocalHash is not null && state.RemoteHash is not null, matchedLocal, matchedRemote) switch
            {
                (false, _, _) => "unknown_ancestry",
                (true, true, true) => "both_unchanged",
                (true, true, false) => "remote_changed",
                (true, false, true) => "local_changed",
                _ => "both_changed"
            };
            log?.Write("two_input_iteration", ("iteration", iteration), ("local_sha256", local.Hash), ("remote_sha256", remote.Hash),
                ("matches_local", matchedLocal), ("matches_remote", matchedRemote), ("stage", classification),
                ("verified_local_sha256", state.LocalHash), ("verified_remote_sha256", state.RemoteHash),
                ("iterations_remaining", MaximumIterations - iteration),
                ("deadline_remaining_ms", Math.Max(0, 120000 - elapsed.ElapsedMilliseconds)));

            var exactMatch = local.Hash == remote.Hash;
            // S-6: both inputs still match the last verified pair, or the local and remote bytes are identical (as on a
            // profile's first sync), so nothing can be installed or published and a final stability read would add
            // nothing. Requirement 4 re-checks the server only after an update.
            if ((classification == "both_unchanged" || exactMatch) && iteration == 1 && !installedLocalChanges &&
                state.Intent is null && state.Approval is null)
            {
                log?.Write("two_input_entry_comparison", ("reason", classification == "both_unchanged"
                    ? "verified_pair_unchanged" : "identical_inputs"));
                return Verified(SyncResult.AlreadyCurrent, confirmed: remote);
            }
            Snapshot candidate;
            bool remoteComplete;
            IReadOnlySet<Guid> changedEntries = new HashSet<Guid>();
            try
            {
                if (exactMatch)
                {
                    (candidate, remoteComplete) = (local, true);
                    log?.Write("two_input_entry_comparison", ("reason", "identical_encrypted_inputs"),
                        ("identical_count", vault.Document.Entries().Count));
                }
                else if (state.Overwrite is { } overwrite)
                {
                    // D-095-02: the user typed a confirmation to replace the server version with a restored copy,
                    // after Sparta saved that exact server version in Recovery. Publish only over that version.
                    if (overwrite.Candidate != local.Hash || overwrite.Peer != remote.Hash)
                    {
                        var cause = overwrite.Peer != remote.Hash ? "restore_server_changed" : "restore_local_changed";
                        state = state with { Overwrite = null };
                        Persist();
                        log?.Write("restore_overwrite_withdrawn", ("reason", cause), ("approved_remote_sha256", overwrite.Peer),
                            ("remote_sha256", remote.Hash));
                        return Review(SyncReviewReason.RestoredVault, cause);
                    }
                    (candidate, remoteComplete) = (local, false);
                    log?.Write("restore_overwrite_approved", ("approved_remote_sha256", overwrite.Peer),
                        ("candidate_sha256", local.Hash));
                }
                else if (state.Approval is { } approved && approved.Candidate == local.Hash && approved.Peer == remote.Hash)
                {
                    vault.VerifyApprovedResolution(local, remote, approved.Source, approved.At, approved.Decisions,
                        approved.LocalVerified, approved.RemoteVerified, recovery, ct);
                    (candidate, remoteComplete) = (local, false);
                    log?.Write("approved_resolution_revalidated");
                }
                else
                    (candidate, remoteComplete, changedEntries) = vault.ReconcileTwoInputs(local, remote, options.Clock(),
                        matchedLocal, matchedRemote, ct, log);
            }
            catch (PilotFailure error) when (error.Code == "semantic_integrity")
            {
                var reason = error.Stage switch
                {
                    "verified_local_state_missing_from_remote" or "verified_remote_revision_older" => SyncReviewReason.Rollback,
                    "competing_substantive_changes" or "delete_versus_edit" or "competing_group_movements" or
                        "untrusted_revision_chronology" => SyncReviewReason.CompetingChanges,
                    _ => SyncReviewReason.Metadata
                };
                return Review(reason, error.Stage ?? error.Code, entries: error.ConflictEntries,
                    localVerified: matchedLocal, remoteVerified: matchedRemote);
            }
            // D-095-11: after a master password change the server copy may hold the same entries under the previous key.
            // It is complete in content but must still be replaced, through the ordinary publication below.
            if (remoteComplete && options.Mode == SyncMode.Intelligent && vault.KeyChangePending && !vault.UsesCurrentKey(remote, ct))
            {
                remoteComplete = false;
                log?.Write("master_key_change_publication", ("remote_sha256", remote.Hash), ("candidate_sha256", candidate.Hash));
            }
            log?.Write("two_input_candidate_verified", ("iteration", iteration), ("remote_complete", remoteComplete),
                ("candidate_sha256", candidate.Hash));

            var changed = candidate.Hash != local.Hash;
            var beforeInstall = local.Hash;
            log?.Write("two_input_local_installation", ("local_changed", changed), ("candidate_sha256", candidate.Hash),
                ("generation_before_sha256", beforeInstall));
            if (changed)
            {
                // The workspace is consulted only when a candidate must be installed. Read-only and
                // no-op rounds never wait for, or abort because of, an open editor or a busy workspace.
                if (localInstallReady is not null)
                {
                    if (log is not null) log.Stage = "local_installation_wait";
                    await WaitForWebDav(localInstallReady(changedEntries, ct));
                }
                if (log is not null) log.Stage = "local_installation";
                options.Progress?.Invoke("Saving encrypted local database");
                var persistence = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    vault.Adopt(local, candidate, log, stage =>
                        log?.Write("two_input_installation_stage", ("stage", stage), ("candidate_sha256", candidate.Hash)));
                }
                catch (Exception error)
                {
                    var failure = PilotOperation.Describe(error, ct);
                    log?.Write("two_input_installation_failed", ("reason", failure.Code), ("stage", failure.Stage ?? "local_installation"));
                    throw;
                }
                local = candidate;
                installedLocalChanges = true;
                vault.VerifyOnDisk(local);
                log?.Write("two_input_local_persisted", ("duration_ms", persistence.ElapsedMilliseconds), ("result", "installed"),
                    ("generation_before_sha256", beforeInstall), ("generation_after_sha256", local.Hash), ("sha256", local.Hash));
            }
            if (options.Mode == SyncMode.LocalOnly)
                return remoteComplete ? Verified(confirmed: remote, result: exactMatch ? SyncResult.AlreadyCurrent :
                    changed ? SyncResult.RemoteAdopted : SyncResult.Equivalent) : new(SyncResult.LocalChangesSaved);
            var conditional = !remoteComplete && verifiedAtomic && remote.TagClass == "strong";
            options.Progress?.Invoke("Checking remote stability");
            var fresh = await ReadFresh("final_remote_check");
            var stable = fresh.Hash == remote.Hash && (!conditional || Equals(fresh.Tag, remote.Tag));
            log?.Write("two_input_remote_stability", ("previous_sha256", remote.Hash),
                ("fresh_sha256", fresh.Hash), ("matched", fresh.Hash == remote.Hash),
                ("etag_class", remote.TagClass), ("fresh_etag_class", fresh.TagClass), ("etag_matched", Equals(fresh.Tag, remote.Tag)),
                ("reason", stable ? "matching_remote_reference" : "remote_reference_changed"),
                ("next_action", stable ? remoteComplete ? "complete_without_publication" : "publish" :
                    iteration == MaximumIterations ? "defer_and_retry" : "repeat_reconciliation"));
            if (!stable)
            {
                if (remoteComplete) reconciledLocalReference = local.Hash;
                options.Progress?.Invoke("Remote changed — reconciling again");
                remote = fresh;
                continue;
            }

            if (remoteComplete) return Verified(installedLocalChanges ? SyncResult.RemoteAdopted :
                exactMatch ? SyncResult.AlreadyCurrent : SyncResult.Equivalent, confirmed: fresh);

            ct.ThrowIfCancellationRequested();
            if (log is not null) log.Stage = "publish_prepare";
            vault.VerifyOnDisk(local);
            state = state with { Intent = new(remote.Hash, local.Hash) };
            Persist();
            log?.Write("publication_ready", ("local_sha256", local.Hash), ("result", "intent_persisted_and_local_verified"));
            var protection = conditional ? WriteProtection.Strong : WriteProtection.Unconditional;
            log?.Write("two_input_publication_policy", ("protection", protection.ToString()),
                ("reason", "reconciled_local_changes_missing_from_remote"), ("intended_sha256", local.Hash),
                ("remote_sha256", remote.Hash));
            HttpStatusCode status;
            options.Progress?.Invoke("Publishing");
            try
            {
                if (log is not null) log.Stage = "publish_put";
                if (options.ConflictResolution is { } resolution) resolution.Publication = "attempted";
                status = await ReadWebDavResult(conditional ? dav.Replace(local.Bytes, fresh.Tag!, "publish", ct) :
                    dav.ReplaceUnconditionally(local.Bytes, ct));
            }
            catch (Exception error) when (!ct.IsCancellationRequested &&
                (error is IOException or HttpRequestException) &&
                VaultOperationException.IsNetworkUnavailable(PilotOperation.Describe(error, ct).Code))
            {
                log?.Write("two_input_put_uncertain", ("reason", PilotOperation.Describe(error, ct).Code));
                var uncertain = await ReadFresh("publish_uncertain_readback");
                log?.Write("publication_immediate_readback", ("expected_sha256", local.Hash),
                    ("actual_sha256", uncertain.Hash), ("matched", uncertain.Hash == local.Hash));
                if (uncertain.Hash != local.Hash)
                    return Review(SyncReviewReason.Publication, "publication_unconfirmed", uncertain);
                return await VerifyFollowUp(protection);
            }
            log?.Write("publication_put_result", ("status", (int)status), ("intended_sha256", local.Hash));
            if (status == HttpStatusCode.PreconditionFailed)
            {
                log?.Write("sync_iteration_retry", ("reason", "conditional_rejected"), ("iteration", iteration));
                state = state with { Intent = null };
                Persist();
                if (iteration < MaximumIterations) remote = await ReadFresh("conditional_rejected");
                continue;
            }

            if (Dav.ReplacementSucceeded(status) && options.ConflictResolution is { } confirmed)
                confirmed.Publication = "acknowledged";
            options.Progress?.Invoke("Verifying published database");
            var immediate = await ReadFresh("publish_readback");
            log?.Write("publication_immediate_readback", ("expected_sha256", local.Hash),
                ("actual_sha256", immediate.Hash), ("matched", local.Hash == immediate.Hash));
            if (!Dav.ReplacementSucceeded(status))
                return Review(SyncReviewReason.Publication, "unexpected_publish_readback", immediate);
            var observed = immediate;
            if (observed.Hash == local.Hash)
            {
                // S-11: the server returned the exact intended bytes. The save is reported as published now; the 2 s
                // follow-up read-back still runs (outside the session gate) and still decides the verified outcome.
                log?.Write("publication_confirmed_immediately", ("intended_sha256", local.Hash), ("duration_ms", elapsed.ElapsedMilliseconds));
                options.Progress?.Invoke(PublicationConfirmedStage);
                await WaitForWebDav(options.Delay(TimeSpan.FromSeconds(2), ct));
                observed = await ReadFresh("publish_follow_up");
                log?.Write("publication_delayed_readback", ("expected_sha256", local.Hash),
                    ("actual_sha256", observed.Hash), ("matched", local.Hash == observed.Hash));
                if (observed.Hash == local.Hash) return Verified(SyncResult.Published, protection, observed);
            }
            // A successful response still needs exact readback. A divergent authenticated
            // peer can enter the next bounded reconciliation, never a blind replay.
            recovery.Preserve(remote, "two_input_publish_prior");
            recovery.Preserve(local, "two_input_publish_intended");
            recovery.Preserve(observed, "two_input_publish_diverged");
            state = state with { Intent = null };
            Persist();
            options.Progress?.Invoke("Remote changed — reconciling again");
            remote = observed;
        }
        log?.Write("sync_iteration_limit", ("iteration", MaximumIterations), ("reason", "peer_changes_or_preconditions"),
            ("next_action", "defer_and_retry"));
        return new(SyncResult.RemoteChanged);

        // D-095-08 first publication: a fresh GET found no file. Same guarantees as every publication: durable intent
        // before the PUT, exact immediate and follow-up read-backs, review instead of replay when they differ.
        async Task<SyncOutcome> PublishFirst()
        {
            log?.Write("first_publication_target_absent", ("local_sha256", local.Hash), ("bytes", local.Bytes.Length));
            if (log is not null) log.Stage = "publish_prepare";
            vault.VerifyOnDisk(local);
            state = state with { Intent = new(AbsentRemote, local.Hash) };
            Persist();
            log?.Write("publication_ready", ("local_sha256", local.Hash), ("result", "intent_persisted_and_local_verified"));
            log?.Write("two_input_publication_policy", ("protection", WriteProtection.Unconditional.ToString()),
                ("reason", "first_publication_to_empty_location"), ("intended_sha256", local.Hash), ("remote_sha256", null));
            options.Progress?.Invoke("Publishing");
            HttpStatusCode status;
            try
            {
                if (log is not null) log.Stage = "publish_put";
                status = await ReadWebDavResult(dav.ReplaceUnconditionally(local.Bytes, ct));
            }
            catch (Exception error) when (!ct.IsCancellationRequested && (error is IOException or HttpRequestException) &&
                VaultOperationException.IsNetworkUnavailable(PilotOperation.Describe(error, ct).Code))
            {
                log?.Write("two_input_put_uncertain", ("reason", PilotOperation.Describe(error, ct).Code));
                return await SettleFirst(await ReadWebDavResult(GetPrepared("publish_uncertain_readback")), accepted: null);
            }
            log?.Write("publication_put_result", ("status", (int)status), ("intended_sha256", local.Hash));
            options.Progress?.Invoke("Verifying published database");
            return await SettleFirst(await ReadWebDavResult(GetPrepared("publish_readback")), Dav.ReplacementSucceeded(status));
        }

        async Task<SyncOutcome> SettleFirst(Snapshot? readback, bool? accepted)
        {
            log?.Write("publication_immediate_readback", ("expected_sha256", local.Hash),
                ("actual_sha256", readback?.Hash), ("matched", readback?.Hash == local.Hash));
            if (readback is null)
            {
                if (accepted == true)
                    throw new PilotFailure("publication_unconfirmed",
                        "The server accepted the upload but did not return it yet. Sparta checks again at the next synchronization.",
                        log?.Stage);
                // Nothing reached the location: the intent is withdrawn, so a later upload starts from a fresh 404 again.
                state = state with { Intent = null };
                Persist();
                throw new PilotFailure("first_publication_not_stored", accepted == false
                    ? "The WebDAV server did not store the upload. Check that the folder exists and that this account can write to it."
                    : "The upload did not reach the WebDAV server. Nothing was written; try again.", log?.Stage);
            }
            remote = Accept(readback);
            if (readback.Hash != local.Hash)
                return Review(SyncReviewReason.Publication, "unexpected_publish_readback", readback);
            log?.Write("publication_confirmed_immediately", ("intended_sha256", local.Hash), ("duration_ms", elapsed.ElapsedMilliseconds));
            options.Progress?.Invoke(PublicationConfirmedStage);
            return await VerifyFollowUp(WriteProtection.Unconditional);
        }

        async Task<SyncOutcome> VerifyFollowUp(WriteProtection protection)
        {
            await WaitForWebDav(options.Delay(TimeSpan.FromSeconds(2), ct));
            var followUp = await ReadFresh("publish_follow_up");
            log?.Write("publication_delayed_readback", ("expected_sha256", local.Hash),
                ("actual_sha256", followUp.Hash), ("matched", followUp.Hash == local.Hash));
            return followUp.Hash == local.Hash ? Verified(SyncResult.Published, protection, followUp) :
                Review(SyncReviewReason.Publication, "different_follow_up_readback", followUp);
        }

        async Task WaitForWebDav(Task pending)
        {
            if (waitForWebDav is not null && !pending.IsCompleted)
            {
                held.Dispose();
                await waitForWebDav(pending);
                held.Acquire();
                if (vault.HasUnsavedChanges || vault.SavedHash != local.Hash || !ReferenceEquals(envelope, vault.Envelope))
                    throw new PilotFailure("local_changed_during_sync", "Local changes are pending synchronization.", log?.Stage);
            }
            await pending;
        }

        async Task<T> ReadWebDavResult<T>(Task<T> pending)
        {
            await WaitForWebDav(pending);
            return await pending;
        }

        async Task<Snapshot> ReadFresh(string stage)
        {
            if (log is not null) log.Stage = stage;
            var snapshot = await ReadWebDavResult(GetPrepared(stage)) ??
                throw new PilotFailure("remote_missing", "The remote WebDAV vault was not found.", stage);
            return Accept(snapshot);
        }

        // S-4: the remote key derivation runs with the network read, outside the session gate, so a user action never
        // waits behind it. Authentication itself still happens afterwards, under the gate, before any decryption.
        async Task<Snapshot?> GetPrepared(string stage)
        {
            var snapshot = await dav.Get(stage, ct).ConfigureAwait(false);
            if (snapshot is not null && snapshot.Hash != authenticatedRemote && waitForWebDav is not null)
                await Task.Run(() => vault.PrepareKey(snapshot, ct), ct).ConfigureAwait(false);
            return snapshot;
        }

        Snapshot Accept(Snapshot snapshot)
        {
            if (snapshot.Hash != authenticatedRemote)
                vault.HasIdentity(snapshot, ct, log, "remote");
            else
                log?.Write("kdbx_authentication_reused", ("role", "remote"), ("sha256", snapshot.Hash),
                    ("reason", "identical_authenticated_ciphertext"));
            authenticatedRemote = snapshot.Hash;
            return snapshot;
        }

        SyncOutcome Verified(SyncResult result, WriteProtection protection = WriteProtection.None, Snapshot? confirmed = null)
        {
            if (log is not null) log.Stage = "verified_baseline";
            vault.VerifyOnDisk(local);
            var verifiedRemote = state.Intent?.Intended ?? remote.Hash;
            // Only a strong validator observed on the exact verified remote bytes may back a later If-None-Match.
            var tag = confirmed is { TagClass: "strong", Tag: { IsWeak: false } strong } && confirmed.Hash == verifiedRemote
                ? strong.ToString() : null;
            state = new(vault.Identity, local.Hash, verifiedRemote, options.Clock(), null, RemoteTag: tag);
            Persist();
            // D-095-11: once the verified server copy uses the current key, a pending master password change is complete.
            if (vault.KeyChangePending) vault.CompleteKeyChange(verifiedRemote == local.Hash ? local : remote, ct);
            if (log is not null) log.VerifiedRemoteHash = state.RemoteHash;
            if (result == SyncResult.Published && options.ConflictResolution is { } resolution)
                resolution.Publication = "verified";
            if (options.Mode == SyncMode.Intelligent) RetireRestoreRecord();
            log?.Write("two_input_sync_completed", ("reason", result.ToString()), ("protection", protection.ToString()),
                ("duration_ms", elapsed.ElapsedMilliseconds));
            return new(result, protection);
        }

        SyncOutcome Review(SyncReviewReason reason, string cause, Snapshot? evidence = null,
            IReadOnlyList<Guid>? entries = null, bool localVerified = false, bool remoteVerified = false)
        {
            recovery.Preserve(local, "two_input_review_local");
            recovery.Preserve(remote, "two_input_review_remote");
            if (evidence is not null)
            {
                try
                {
                    vault.HasIdentity(evidence, ct);
                    recovery.Preserve(evidence, "two_input_review_readback");
                }
                catch (Exception error) when (error is PilotFailure or InvalidDataException or
                    Sparta.Kdbx.KdbxAuthenticationException or Sparta.Kdbx.KdbxCompatibilityException)
                {
                    log?.Write("two_input_readback_rejected", ("reason", PilotOperation.Describe(error, ct).Code));
                    evidence = null;
                }
            }
            log?.Write("unresolved_conflict", ("reason", cause), ("duration_ms", elapsed.ElapsedMilliseconds),
                ("next_action", reason == SyncReviewReason.CompetingChanges ? "review_conflict" : "synchronization_failed"));
            return new(SyncResult.ReviewRequired, Review: new(reason, cause, local.Hash, evidence?.Hash ?? remote.Hash, null,
                DirectEntryResolution: entries is { Count: > 0 })
            {
                AuthoritativeEntries = entries,
                LocalPreviouslyVerified = localVerified,
                RemotePreviouslyVerified = remoteVerified
            });
        }

        void Persist() => VerifiedBaseline.WriteRecord(manifest, state);

        void RetireRestoreRecord()
        {
            if (!restoreHistory) return;
            try
            {
                if (recovery.RetireRestoreRecord() is not null)
                    log?.Write("restore_record_retired", ("reason", "verified_intelligent_sync"), ("local_sha256", local.Hash));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                log?.Write("restore_record_retire_failed", ("reason", PilotOperation.Describe(error, ct).Code));
            }
            restoreHistory = false;
        }

    }

    /// <summary>The local file lock, which can be given up during a network wait and taken again.</summary>
    private sealed class LocalAccess(VaultRecovery recovery) : IDisposable
    {
        private IDisposable? held = recovery.Lock();

        internal void Acquire() => held = recovery.Lock();

        public void Dispose()
        {
            held?.Dispose();
            held = null;
        }
    }

    internal static LocalSynchronizationState Inspect(Vault vault, Uri resource, string? user)
    {
        var scope = vault.Baseline(resource, null, null);
        if (File.Exists(Path.Combine(scope.DirectoryPath, "publication.json")) &&
            new PublicationJournal(scope, vault.Recovery(), vault, null).Read() is not null)
            return LocalSynchronizationState.PublicationUncertain;
        var state = ReadState(Manifest(scope, user), vault.Identity);
        if (state.Intent is not null) return LocalSynchronizationState.PublicationUncertain;
        if (vault.HasUnsavedChanges || state.LocalHash is not null && state.LocalHash != vault.SavedHash)
            return LocalSynchronizationState.ChangesPending;
        return state.LocalHash is null ? LocalSynchronizationState.Unverified : LocalSynchronizationState.MatchesLastVerification;
    }

    internal static string? VerifiedRemoteHash(Vault vault, Uri resource, string? user) =>
        ReadState(Manifest(vault.Baseline(resource, null, null), user), vault.Identity).RemoteHash;

    internal static void Seed(Vault vault, Uri resource, string? user, string hash) =>
        VerifiedBaseline.WriteRecord(Manifest(vault.Baseline(resource, null, null), user),
            new State(vault.Identity, hash, hash, DateTimeOffset.UtcNow, null));

    internal static void RecordApprovedResolution(Vault vault, Uri resource, string? user,
        Snapshot original, Snapshot peer, Snapshot candidate, DateTimeOffset at,
        IReadOnlyDictionary<Guid, bool> decisions, bool localVerified, bool remoteVerified, string? stateDirectory = null)
    {
        var file = Manifest(vault.Baseline(resource, stateDirectory, null), user);
        var state = ReadState(file, vault.Identity);
        VerifiedBaseline.WriteRecord(file, state with
        {
            Approval = new(original.Hash, peer.Hash, candidate.Hash, at, new(decisions), localVerified, remoteVerified)
        });
    }

    /// <summary>
    /// Records the user's typed approval to replace the server copy <paramref name="peerHash"/> with the restored local copy
    /// <paramref name="candidateHash"/>. The next Intelligent sync publishes it only while the server still holds that copy.
    /// </summary>
    internal static void RecordRestoreOverwrite(Vault vault, Uri resource, string? user, string peerHash, string candidateHash,
        string? stateDirectory = null)
    {
        var file = Manifest(vault.Baseline(resource, stateDirectory, null), user);
        var state = ReadState(file, vault.Identity);
        VerifiedBaseline.WriteRecord(file, state with { Overwrite = new(peerHash, candidateHash, DateTimeOffset.UtcNow) });
    }

    /// <summary>A local save after the restore and before its publication stays part of the approved version.</summary>
    internal static bool AdvanceRestoreOverwrite(Vault vault, Uri resource, string? user, string fromHash, string toHash,
        string? stateDirectory = null)
    {
        var file = Manifest(vault.Baseline(resource, stateDirectory, null), user);
        var state = ReadState(file, vault.Identity);
        if (state.Overwrite is not { } overwrite || overwrite.Candidate != fromHash) return false;
        VerifiedBaseline.WriteRecord(file, state with { Overwrite = overwrite with { Candidate = toHash } });
        return true;
    }

    internal static bool RestoreOverwritePending(Vault vault, Uri resource, string? user, string? stateDirectory = null) =>
        ReadState(Manifest(vault.Baseline(resource, stateDirectory, null), user), vault.Identity).Overwrite is not null;

    private static string Manifest(VerifiedBaseline scope, string? user) =>
        Path.Combine(scope.DirectoryPath, "two-input-" + Snapshot.ComputeHash(System.Text.Encoding.UTF8.GetBytes(user ?? "")) + ".json");

    /// <summary>
    /// The record of the last verified pair and any unfinished work. A record that is not completely valid is refused,
    /// not repaired: guessing here could hide an unfinished upload.
    /// </summary>
    private static State ReadState(string manifest, string identity)
    {
        if (!File.Exists(manifest)) return new(identity, null, null, null, null);
        var value = VerifiedBaseline.ReadRecord<State>(manifest);
        if (value is null || value.Identity != identity ||
            (value.LocalHash is null) != (value.RemoteHash is null) ||
            value.LocalHash is not null && (!VerifiedBaseline.ValidHash(value.LocalHash) || !VerifiedBaseline.ValidHash(value.RemoteHash)) ||
            value.Intent is { } intent && (!VerifiedBaseline.ValidHash(intent.Expected) || !VerifiedBaseline.ValidHash(intent.Intended)) ||
            value.Approval is { } approval && (!VerifiedBaseline.ValidHash(approval.Source) || !VerifiedBaseline.ValidHash(approval.Peer) ||
                !VerifiedBaseline.ValidHash(approval.Candidate) || approval.Decisions is not { Count: > 0 }) ||
            value.Overwrite is { } overwrite && (!VerifiedBaseline.ValidHash(overwrite.Peer) || !VerifiedBaseline.ValidHash(overwrite.Candidate)))
            throw new PilotFailure("invalid_sync_metadata", "Synchronization metadata requires review.");
        return value;
    }

    /// <summary>
    /// What is stored between runs: the last verified pair of hashes, an unfinished upload, and decisions the user
    /// approved.
    /// </summary>
    private sealed record State(string Identity, string? LocalHash, string? RemoteHash, DateTimeOffset? VerifiedAt, Intent? Intent,
        ApprovedResolution? Approval = null, string? RemoteTag = null, RestoreOverwrite? Overwrite = null);

    private static System.Net.Http.Headers.EntityTagHeaderValue? StrongTag(string? value) =>
        value is not null && System.Net.Http.Headers.EntityTagHeaderValue.TryParse(value, out var tag) && !tag.IsWeak && tag.Tag != "*"
            ? tag : null;

    /// <summary>
    /// The user's per-entry conflict decisions, valid only for exactly the versions they were made for.
    /// </summary>
    private sealed record ApprovedResolution(string Source, string Peer, string Candidate, DateTimeOffset At,
        Dictionary<Guid, bool> Decisions, bool LocalVerified, bool RemoteVerified);
    private sealed record Intent(string Expected, string Intended);

    /// <summary>The Expected hash of a first-publication intent: no file existed at the location (D-095-08).</summary>
    private const string AbsentRemote = "absent";
    private sealed record RestoreOverwrite(string Peer, string Candidate, DateTimeOffset At);
}
