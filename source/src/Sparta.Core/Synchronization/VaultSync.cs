using System.Net.Http;
using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Sparta.Core;

/// <summary>
/// WebDAV address parsing and the hardened HttpClient used for every vault transfer (HTTPS only, no redirects, no
/// embedded credentials, bounded timeouts).
/// </summary>
internal static class VaultSync
{
    public static Uri ParseResource(string value)
    {
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            !uri.AbsolutePath.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) ||
            uri.AbsolutePath.IndexOf("%2f", StringComparison.OrdinalIgnoreCase) >= 0 ||
            uri.AbsolutePath.IndexOf("%5c", StringComparison.OrdinalIgnoreCase) >= 0)
            throw new PilotFailure("invalid_webdav_url", "Enter a direct HTTPS URL ending in .kdbx, without embedded credentials, a query or a fragment.");

        return uri;
    }

    /// <summary>A WebDAV folder address: HTTPS, no credentials, query, fragment or encoded separators; ends with "/".</summary>
    public static Uri ParseFolder(string value)
    {
        var text = value.Trim();
        if (text.Length != 0 && !text.EndsWith('/')) text += "/";
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            uri.AbsolutePath.IndexOf("%2f", StringComparison.OrdinalIgnoreCase) >= 0 ||
            uri.AbsolutePath.IndexOf("%5c", StringComparison.OrdinalIgnoreCase) >= 0)
            throw new PilotFailure("invalid_webdav_url", "Enter an HTTPS folder address, without embedded credentials, a query or a fragment.");
        return uri;
    }

    /// <summary>The vault address for <paramref name="fileName"/> inside <paramref name="folder"/>.</summary>
    public static Uri VaultInFolder(string folder, string fileName)
    {
        var name = fileName.Trim();
        if (name.Length == 0 || name.IndexOfAny(['/', '\\', ':', '*', '?', '"', '<', '>', '|']) >= 0 || name is "." or ".." ||
            name.Length > 255 || !name.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
            throw new PilotFailure("invalid_webdav_file_name", "Enter a file name ending in .kdbx, without slashes or reserved characters.");
        return ParseResource(new Uri(ParseFolder(folder), Uri.EscapeDataString(name)).AbsoluteUri);
    }

    public static HttpClient Connect(string user, string password, HttpMessageHandler? transport = null)
    {
        if (user.Contains(":"))
            throw new PilotFailure("invalid_webdav_user", "The WebDAV username cannot contain a colon.");

        var client = transport is null
            ? new HttpClient(SharedHandler.Value, disposeHandler: false) { Timeout = RequestTimeout }
            : new HttpClient(transport, disposeHandler: false);
        if (transport is null) Hardened.AddOrUpdate(client, Marker);
        if (user.Length != 0 || password.Length != 0)
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + password)));
        return client;
    }

    // S-9: one pooled handler for the process. TLS 1.3 only, platform certificate validation, a 10 s
    // connect limit, a 60 s limit per request, and bounded connection lifetime so DNS or certificate changes apply.
    internal static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);
    internal static readonly TimeSpan ConnectionLifetime = TimeSpan.FromMinutes(5);
    private static readonly Lazy<SocketsHttpHandler> SharedHandler = new(CreateHandler);
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<HttpClient, object> Hardened = new();
    private static readonly object Marker = new();
    private static int handshakes;
    private static string? negotiatedProtocol;
    private static string? negotiatedCipher;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5398",
        Justification = "Sparta requires TLS 1.3 on purpose and never falls back to an earlier version (S-9).")]
    internal static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = ConnectTimeout,
        PooledConnectionLifetime = ConnectionLifetime,
        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions
        {
            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls13,
            RemoteCertificateValidationCallback = ObserveHandshake
        }
    };

    // Platform chain validation is unchanged: the connection is accepted only when Windows reports no policy error.
    // The callback runs once per new TLS connection and records what was actually negotiated.
    private static bool ObserveHandshake(object sender, System.Security.Cryptography.X509Certificates.X509Certificate? certificate,
        System.Security.Cryptography.X509Certificates.X509Chain? chain, System.Net.Security.SslPolicyErrors errors)
    {
        if (sender is System.Net.Security.SslStream stream)
        {
            try
            {
                negotiatedProtocol = stream.SslProtocol.ToString();
                negotiatedCipher = stream.NegotiatedCipherSuite.ToString();
            }
            catch (Exception error) when (error is InvalidOperationException or NotSupportedException) { }
            Interlocked.Increment(ref handshakes);
        }
        return errors == System.Net.Security.SslPolicyErrors.None;
    }

    /// <summary>
    /// Classifies a refused TLS 1.3 handshake. Opens one TLS 1.2-only handshake to the same host and port and closes it
    /// immediately: no HTTP request, credentials or vault data are sent. The certificate is not trusted for anything here,
    /// so it is not checked; the ordinary connection keeps full validation. Returns true only when the server completes a
    /// TLS 1.2 handshake, meaning it does not offer TLS 1.3.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359",
        Justification = "Nothing is sent or trusted on this connection; it only learns which TLS version the server offers.")]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5398",
        Justification = "TLS 1.2 is the version being asked about. The connection that carries data accepts TLS 1.3 only.")]
    internal static async Task<bool> OffersOnlyLegacyTls(Uri resource, CancellationToken ct)
    {
        if (resource.Scheme != Uri.UriSchemeHttps) return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(LegacyTlsProbeTimeout);
        try
        {
            using var tcp = new System.Net.Sockets.TcpClient();
            await tcp.ConnectAsync(resource.IdnHost, resource.Port, deadline.Token).ConfigureAwait(false);
            await using var tls = new System.Net.Security.SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions
            {
                TargetHost = resource.IdnHost,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12,
                RemoteCertificateValidationCallback = static (_, _, _, _) => true
            }, deadline.Token).ConfigureAwait(false);
            return tls.SslProtocol == System.Security.Authentication.SslProtocols.Tls12;
        }
        catch (Exception error) when (error is IOException or System.Net.Sockets.SocketException or
            System.Security.Authentication.AuthenticationException ||
            error is OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    private static readonly TimeSpan LegacyTlsProbeTimeout = TimeSpan.FromSeconds(5);

    /// <summary>TLS details of the most recent handshake, when <paramref name="client"/> uses the shared handler.</summary>
    internal static (bool Observed, int Handshakes, string? Protocol, string? Cipher) Tls(HttpClient client) =>
        Hardened.TryGetValue(client, out _)
            ? (true, Volatile.Read(ref handshakes), negotiatedProtocol, negotiatedCipher)
            : (false, 0, null, null);

    private const int AdditionalReconciliations = 3;
    private static readonly TimeSpan FollowUpDelay = TimeSpan.FromSeconds(2);

    /// <summary>
    /// The ancestry-based synchronization of versions before 1.0. The app calls TwoInputSync.Run instead; this one
    /// stays for the regression checks that prove records and vaults from those versions are still handled. In order:
    /// save and preserve the local vault, download the server copy, settle an interrupted publication, then up to four
    /// rounds of assess, merge, find out which conditional writes the server supports, re-read, record the intent and
    /// upload. Every exit is a verified state, an unchanged server or a request for review.
    /// </summary>
    public static async Task<SyncOutcome> Run(Vault vault, HttpClient client, Uri resource, SyncOptions options,
        CancellationToken ct, PilotOperation? log = null)
    {
        log?.Write("sync_mode", ("mode", options.Mode.ToString()), ("overwrite_authorized", options.OverwriteAuthorized));
        var recovery = vault.Recovery(log);
        using var held = recovery.Lock();
        var priorRecovery = vault.ExistingRecovery();
        if (priorRecovery is not null)
            recovery.Preserve(priorRecovery, "previous_recovery");
        var local = vault.Save(log, previous => recovery.Preserve(previous, "local_before_save"));

        options.FailurePoint?.Invoke("recovery_snapshot_creation");
        recovery.Preserve(local, "local_saved");
        var state = vault.Baseline(resource, options.StateDirectory, log);
        var checkpoints = new ReconciliationCheckpoint(vault, recovery, state, log);
        var negativeCache = new ProbeCapabilityCache(state, options, log);
        var journal = new PublicationJournal(state, recovery, vault, log);
        PublicationRecord? intent = null;
        ReconciliationEvidence? comparisonParent = null;
        string? verifiedCandidate = null;
        string? overwriteRemoteHash = null;
        var overwriteNeedsRenewal = false;
        var overwriteAuthorized = options.OverwriteAuthorized;
        var overwritePrompted = false;
        var unavailableThisRun = new HashSet<WriteProtection>();
        var probed = WriteProtection.None;
        var protectionFloor = WriteProtection.None;
        ReconciliationRecord? checkpoint = null;
        var alreadyReconciled = false;

        var dav = new Dav(client, resource, log);
        var step = "download";
        var mergedLocally = false;
        string? mergedRemoteHash = null;
        Snapshot? reviewedRemote = null;
        Snapshot? reviewedBaseline = null;
        try
        {
            var remote = await Read("download") ??
                throw new PilotFailure("remote_missing", "The remote vault was not found. Check the WebDAV file URL.", step);
            ct.ThrowIfCancellationRequested();
            overwriteRemoteHash = remote.Hash;
            if (recovery.RestoreReviewPending)
            {
                if (local.Hash != remote.Hash)
                    return Review("restored_vault_requires_matching_baseline");
            }
            var previousIntent = journal.Read();
            if (previousIntent is not null)
            {
                if (options.Opening) return Review("publication_journal_needs_review");
                var intended = remote.Hash == previousIntent.Intended;
                var expected = remote.Hash == previousIntent.Expected;
                log?.Write("publication_restart_assessed", ("matches_intended", intended), ("matches_expected", expected));
                if (intended && local.Hash == remote.Hash)
                {
                    vault.VerifyOnDisk(local);
                    if (!state.Commit(local, remote, WriteProtection.None, "recovered_current_exact", options.FailurePoint))
                        return new(SyncResult.PublishedStatePending);
                    journal.Mark(previousIntent, "baseline_committed");
                    recovery.ClearRestoreReview();
                    return new(SyncResult.AlreadyCurrent);
                }
                // An expected-hash match only describes the current bytes. A new user operation
                // must make a fresh comparison and authorize any non-atomic write itself.
                overwriteNeedsRenewal = !expected && !intended;
                journal.Mark(previousIntent, "aborted");
            }
            if (local.Hash == remote.Hash)
                return Current(remote);

            var verifiedBaseline = state.Read();
            reviewedBaseline = verifiedBaseline?.Encrypted;
            for (var attempt = 0; attempt <= AdditionalReconciliations; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                step = "merge";
                options.Progress?.Invoke("Reconciling changes");
                if (local.Hash == remote.Hash)
                    return Current(remote);
                if (mergedRemoteHash != remote.Hash)
                {
                    var previous = checkpoints.Read(local, remote, verifiedBaseline);
                    comparisonParent = previous;
                    verifiedCandidate = null;
                    checkpoint = previous is { LocalMatches: true, RemoteMatches: true } ? previous.Record : null;
                    alreadyReconciled = checkpoint is not null;
                    if (alreadyReconciled)
                        log?.Write("previous_merge_recognized", ("local_save_avoided", true),
                            ("remote_upload_avoided", options.Mode == SyncMode.LocalOnly));
                    var assessment = alreadyReconciled
                        ? new DatabaseAssessment(DatabaseAction.PublishLocal, "known_merge_output_and_remote_input")
                        : (previous is null ? null : vault.AssessReconciled(local, remote, previous, options.EntryAmbiguity, verifiedBaseline?.Encrypted)) ??
                            vault.Assess(local, remote, verifiedBaseline, log, options.EntryAmbiguity);
                    log?.Write("database_assessment", ("changes", assessment.Changes), ("action", assessment.Action.ToString()));
                    if (assessment.Changes == "unknown_or_unsupported_metadata")
                        return Review(assessment.Changes);
                    if (assessment.Action == DatabaseAction.Equivalent)
                    {
                        vault.VerifyOnDisk(local);
                        if (!state.Commit(local, remote, WriteProtection.None, "audited_logical_equality"))
                            return new(SyncResult.VerifiedStatePending);
                        log?.Write("saves_and_uploads_avoided", ("reason", "equivalent"));
                        return new(SyncResult.Equivalent);
                    }
                    if (assessment.Action == DatabaseAction.Review)
                    {
                        log?.Write("unresolved_conflict", ("changes", assessment.Changes));
                        return Review(assessment.Changes);
                    }
                    if (assessment.Action == DatabaseAction.AdoptRemote)
                    {
                        vault.VerifyCandidate(local, remote, remote, verifiedBaseline?.Encrypted, previous);
                        ct.ThrowIfCancellationRequested();
                        vault.Adopt(local, remote, log);
                        vault.VerifyOnDisk(remote);
                        if (!state.Commit(remote, remote, WriteProtection.None, "adopted_and_verified"))
                            return new(SyncResult.VerifiedStatePending);
                        log?.Write("remote_adopted", ("sha256", remote.Hash), ("upload_avoided", true));
                        return new(SyncResult.RemoteAdopted);
                    }
                    if (assessment.Action != DatabaseAction.PublishLocal)
                    {
                        var mergeInput = local;
                        local = vault.MergeAndSave(mergeInput, remote, log, candidate =>
                        {
                            ct.ThrowIfCancellationRequested();
                            options.FailurePoint?.Invoke("reconciliation_checkpoint_commit");
                            checkpoint = checkpoints.Prepare(mergeInput, remote, candidate, verifiedBaseline?.Record, compared: previous);
                        }, reuseIfEquivalent: attempt > 0, baseline: verifiedBaseline?.Encrypted, previous: previous,
                            failurePoint: options.FailurePoint);
                        verifiedCandidate = local.Hash;
                        if (mergeInput.Hash == local.Hash)
                            log?.Write("final_delta_local_save_avoided", ("attempt", attempt));
                        mergedLocally = true;
                        var equivalent = vault.Equivalent(local, remote, log);
                        checkpoints.Installed(checkpoint!, equivalent);
                        if (equivalent)
                        {
                            vault.VerifyOnDisk(local);
                            if (!state.Commit(local, remote, WriteProtection.None, "audited_equivalent_merge"))
                                return new(SyncResult.VerifiedStatePending);
                            log?.Write("upload_avoided", ("reason", "equivalent_merge"));
                            return new(SyncResult.Equivalent);
                        }
                    }
                    else
                    {
                        log?.Write("merge_save_avoided", ("reason", assessment.Changes));
                    }
                    mergedRemoteHash = remote.Hash;
                }
                if (options.Mode == SyncMode.LocalOnly)
                {
                    vault.VerifyOnDisk(local);
                    return new(mergedLocally ? SyncResult.MergedLocally :
                        alreadyReconciled ? SyncResult.PublicationPending : SyncResult.LocalChangesSaved);
                }

                step = "baseline_validator";
                var baseline = await Stabilize(remote, step);
                if (baseline is null || baseline.Hash != remote.Hash)
                {
                    if (baseline is null)
                        return Refused("remote_changed_during_stabilization", SyncResult.RemoteChanged);
                    CheckOverwriteScope(remote, baseline);
                    remote = baseline;
                    Remerge(attempt, "stabilization_changed_content", remote);
                    continue;
                }
                remote = baseline;
                log?.Write("remote_baseline", ("sha256", remote.Hash), ("etag_class", remote.TagClass));
                step = "capability";
                options.Progress?.Invoke("Checking server write protection");
                var protection = await Discover(remote);
                if (protection == WriteProtection.None && !overwriteAuthorized && !overwriteNeedsRenewal &&
                    !overwritePrompted && protectionFloor == WriteProtection.None &&
                    options.ConfirmUnprotectedOverwrite is { } confirm)
                {
                    options.Progress?.Invoke("Awaiting authorization");
                    overwritePrompted = true;
                    overwriteAuthorized = await confirm(ct);
                    ct.ThrowIfCancellationRequested();
                    log?.Write("overwrite_authorization_decision", ("authorized", overwriteAuthorized));
                    // The ordinary preflight still reads the server again. A substantive change
                    // invalidates this decision through CheckOverwriteScope before any vault PUT.
                    if (overwriteAuthorized)
                    {
                        overwriteRemoteHash = remote.Hash;
                        protection = await Discover(remote);
                    }
                }
                if (protection == WriteProtection.None)
                    return Refused(overwriteNeedsRenewal ? "overwrite_authorization_needs_renewal" : "conditional_protection_unavailable",
                        overwriteNeedsRenewal ? SyncResult.PublicationPending : SyncResult.PublicationUnavailable);

                step = "before_publish";
                var latest = await Read(step);
                if (latest is not null && latest.Hash == remote.Hash && protection == WriteProtection.Strong)
                    latest = await Stabilize(latest, step);
                var sameHash = latest?.Hash == remote.Hash;
                var sameTag = latest?.Tag?.Equals(remote.Tag) == true;
                log?.Write("pre_upload_verification", ("matched", sameHash), ("expected_sha256", remote.Hash),
                    ("actual_sha256", latest?.Hash), ("etag_matched", sameTag), ("protection", protection.ToString()));
                if (latest is null)
                    return Refused("remote_deleted_before_publish", SyncResult.RemoteChanged);
                if (!sameHash)
                {
                    CheckOverwriteScope(remote, latest);
                    remote = latest;
                    Remerge(attempt, "remote_changed_before_publish", remote);
                    continue;
                }

                if (protection == WriteProtection.Unconditional && (latest.TagClass is "strong" or "weak") &&
                    latest.TagClass != remote.TagClass)
                {
                    remote = latest;
                    Remerge(attempt, "validator_became_available_before_fallback", remote);
                    continue;
                }
                if (protection != WriteProtection.Unconditional && !Supports(protection, latest))
                {
                    protectionFloor = protection;
                    probed = WriteProtection.None;
                    remote = latest;
                    log?.Write("capability_invalidated", ("reason", "validator_kind_changed"), ("protection", protection.ToString()));
                    Remerge(attempt, "validator_kind_changed", remote);
                    continue;
                }
                vault.VerifyOnDisk(local);
                if (verifiedCandidate != local.Hash)
                {
                    if (checkpoint is not null)
                    {
                        var original = recovery.ReadSnapshot(checkpoint.LocalInput!) ??
                            throw new PilotFailure("semantic_integrity", "The local merge input needs review.", "missing_merge_input");
                        vault.VerifyCandidate(original, latest, local, verifiedBaseline?.Encrypted, comparisonParent, replayCheckpoint: true);
                    }
                    else
                    {
                        vault.VerifyCandidate(local, latest, local, verifiedBaseline?.Encrypted, comparisonParent);
                    }
                    verifiedCandidate = local.Hash;
                }
                step = "publication_intent";
                options.FailurePoint?.Invoke("publication_intent_commit");
                intent = journal.Prepare(latest, local, verifiedBaseline?.Record, checkpoint, protection);
                options.FailurePoint?.Invoke("before_put");
                step = "publish";
                options.Progress?.Invoke("Uploading changes");
                log?.Write("publish_attempt", ("protection", protection.ToString()), ("sha256", local.Hash), ("attempt", attempt));
                HttpStatusCode status;
                try
                {
                    status = protection == WriteProtection.Unconditional
                        ? await dav.ReplaceUnconditionally(local.Bytes, ct)
                        : await dav.Replace(local.Bytes, latest.Tag!, step, ct, allowWeak: protection == WriteProtection.Weak);
                }
                catch (PilotFailure failure) when (failure.Code is "webdav_authentication_failed" or "webdav_access_denied")
                {
                    journal.Mark(intent, "aborted");
                    throw;
                }
                catch (Exception error) when (IsSyncError(error))
                {
                    var failure = PilotOperation.Describe(error, ct);
                    log?.Failure("publish_response_uncertain", failure);
                    // Never repeat an ambiguous upload. Inspect once if the operation is still active.
                    if (!ct.IsCancellationRequested && await TryReadback("publish_reconcile") is { } recovered &&
                        recovered.Hash == local.Hash)
                        return await Confirm(recovered, latest, protection, responseLost: true);
                    return Unconfirmed(protection, failure.Code);
                }

                options.FailurePoint?.Invoke("put_response_received");
                if (status == HttpStatusCode.PreconditionFailed)
                {
                    journal.Mark(intent, "aborted");
                    log?.Write("capability_invalidated", ("reason", "conditional_put_rejected"),
                        ("protection", protection.ToString()));
                    var refreshed = await TryReadback("after_rejection");
                    if (refreshed is null || protection == WriteProtection.Unconditional)
                        return Refused("conditional_put_rejected", SyncResult.ConditionalWriteRejected);
                    protectionFloor = protection;
                    probed = WriteProtection.None;
                    if (refreshed.Hash == remote.Hash && Equals(refreshed.Tag, latest.Tag))
                        return Refused("conditional_put_rejected_unchanged", SyncResult.ConditionalWriteRejected);
                    CheckOverwriteScope(remote, refreshed);
                    remote = refreshed;
                    Remerge(attempt, "conditional_put_rejected", remote);
                    continue;
                }
                if (!Dav.ReplacementSucceeded(status))
                {
                    await TryReadback("publish_reconcile");
                    return Unconfirmed(protection, "unexpected_publish_create");
                }

                options.Progress?.Invoke("Verifying published database");
                var verified = await TryReadback("publish_readback");
                if (verified is null || verified.Hash != local.Hash)
                {
                    log?.Write("post_upload_verification", ("matched", false),
                        ("expected_sha256", local.Hash), ("actual_sha256", verified?.Hash));
                    return Unconfirmed(protection, "publish_readback_mismatch");
                }
                options.FailurePoint?.Invoke("readback_before_baseline");
                return await Confirm(verified, latest, protection, responseLost: false);
            }

            return Refused("remerge_attempts_exhausted", SyncResult.RemoteChanged);
        }
        catch (PilotFailure error) when (error.Code is "semantic_integrity" or "publication_journal_needs_review")
        {
            log?.Failure("integrity_review", error);
            return Review(error.Stage ?? error.Code);
        }
        catch (Exception error) when (IsSyncError(error))
        {
            var failure = PilotOperation.Describe(error, ct);
            checkpoints.Publication(checkpoint, "refused");
            log?.Failure("publish_refused", failure);
            var text = mergedLocally || alreadyReconciled
                ? "Local reconciliation is saved. Publishing did not proceed."
                : "Local vault is saved. Synchronization stopped.";
            throw new PilotFailure(failure.Code, $"{text} {failure.Message}", failure.Stage ?? step, inner: error);
        }

        async Task<Snapshot?> Read(string stage)
        {
            var snapshot = await dav.Get(stage, ct);
            if (snapshot is not null)
            {
                if (options.Opening && snapshot.Hash != local.Hash) vault.HasIdentity(snapshot, ct);
                ct.ThrowIfCancellationRequested();
                recovery.Preserve(snapshot, stage);
                reviewedRemote = snapshot;
            }
            return snapshot;
        }

        Task<Snapshot?> Stabilize(Snapshot snapshot, string stage) =>
            dav.Stabilize(snapshot, stage, options, ct, fresh => recovery.Preserve(fresh, stage));

        async Task<Snapshot?> TryReadback(string stage)
        {
            try { return await Read(stage); }
            catch (Exception error) when (IsSyncError(error))
            {
                log?.Failure("publish_readback_failed", PilotOperation.Describe(error, ct));
                return null;
            }
        }

        async Task<WriteProtection> Discover(Snapshot remote)
        {
            var candidate = remote.TagClass switch
            {
                "strong" => WriteProtection.Strong,
                "weak" when overwriteAuthorized && !overwriteNeedsRenewal => WriteProtection.Weak,
                _ => WriteProtection.None
            };
            if (protectionFloor == WriteProtection.Strong && candidate != WriteProtection.Strong)
                return WriteProtection.None;

            if (candidate != WriteProtection.None && !unavailableThisRun.Contains(candidate) && !negativeCache.HasNegative(candidate))
            {
                if (probed == candidate)
                {
                    log?.Write("capability_reused_for_operation", ("protection", candidate.ToString()));
                    return candidate;
                }
                try
                {
                    var probe = new Uri(resource, "spartasync-probe-" + Guid.NewGuid().ToString("N") + ".bin");
                    await Dav.VerifyConditions(client, probe, ct, log, weak: candidate == WriteProtection.Weak, options);
                    log?.Write("capability_discovered", ("protection", candidate.ToString()));
                    probed = candidate;
                    return candidate;
                }
                catch (PilotFailure failure) when (IsCapabilityFailure(failure))
                {
                    log?.Failure("capability_unavailable", failure);
                    unavailableThisRun.Add(candidate);
                    if (failure.ConclusiveCapabilityFailure)
                        negativeCache.RememberNegative(candidate);
                }
            }

            if (!overwriteAuthorized || overwriteNeedsRenewal || protectionFloor != WriteProtection.None)
                return WriteProtection.None;
            log?.Write("capability_discovered", ("protection", "Unconditional"), ("reason", "no_verified_conditional_mode"));
            return WriteProtection.Unconditional;
        }

        async Task<SyncOutcome> Confirm(Snapshot verified, Snapshot before, WriteProtection protection, bool responseLost)
        {
            journal.Mark(intent!, "remote_verified");
            log?.Write("post_upload_verification", ("matched", true), ("expected_sha256", local.Hash),
                ("actual_sha256", verified.Hash), ("response_lost", responseLost), ("protection", protection.ToString()));
            var localCurrent = true;
            try { vault.VerifyOnDisk(local); }
            catch (Exception error) when (IsSyncError(error) || error is UnauthorizedAccessException)
            {
                localCurrent = false;
                log?.Failure("baseline_not_updated_after_publish", PilotOperation.Describe(error, ct));
            }

            // Record the last verified pair before asking whether a different writer has since changed it.
            var baselineCommitted = localCurrent && ValidPublishedValidator(verified) && RecordVerified(verified);

            Snapshot? followUp;
            try
            {
                await options.Delay(FollowUpDelay, ct);
                followUp = await Read("publish_follow_up");
            }
            catch (Exception error) when (IsSyncError(error) || error is UnauthorizedAccessException)
            {
                log?.Failure("publish_follow_up_unavailable", PilotOperation.Describe(error, ct));
                return new(SyncResult.PublishedFollowUpUnavailable, protection);
            }

            log?.Write("publish_follow_up_verification", ("matched", followUp?.Hash == verified.Hash),
                ("expected_sha256", verified.Hash), ("actual_sha256", followUp?.Hash));
            if (followUp?.Hash != verified.Hash)
            {
                if (followUp is not null)
                {
                    try
                    {
                        var lastObserved = (new BaselineRecord { LocalHash = local.Hash, RemoteHash = verified.Hash }, verified);
                        var assessment = vault.Assess(local, followUp, lastObserved, log, options.EntryAmbiguity);
                        log?.Write("publish_follow_up_assessed", ("changes", assessment.Changes), ("action", assessment.Action.ToString()));
                    }
                    catch (Exception error) when (IsSyncError(error))
                    {
                        log?.Failure("publish_follow_up_assessment_unavailable", PilotOperation.Describe(error, ct));
                    }
                }
                return new(SyncResult.PublishedRemoteChanged, protection);
            }

            if (!localCurrent)
                return new(SyncResult.PublishedLocalChanged, protection);
            if (!baselineCommitted)
            {
                // The one delayed GET can also supply a fresh strong tag when the immediate tag was temporary.
                if (!ValidPublishedValidator(followUp))
                {
                    log?.Write("capability_invalidated", ("reason", "validator_missing_reused_or_unstable"),
                        ("protection", protection.ToString()));
                    return new(SyncResult.PublishedValidatorUnavailable, protection);
                }
                try { vault.VerifyOnDisk(local); }
                catch (Exception error) when (IsSyncError(error) || error is UnauthorizedAccessException)
                {
                    log?.Failure("baseline_not_updated_after_publish", PilotOperation.Describe(error, ct));
                    return new(SyncResult.PublishedLocalChanged, protection);
                }
                if (!RecordVerified(followUp))
                    return new(SyncResult.PublishedStatePending, protection);
            }
            return new(SyncResult.Published, protection);

            bool ValidPublishedValidator(Snapshot actual) =>
                protection == WriteProtection.Unconditional ||
                (actual.TagClass is "strong" or "weak" && actual.Tag is not null && actual.Tag.Tag != before.Tag?.Tag &&
                 (protection != WriteProtection.Strong || actual.TagClass == "strong"));

            bool RecordVerified(Snapshot actual)
            {
                if (!state.Commit(local, actual, protection, responseLost ? "lost_response_exact_readback" : "published_exact_readback",
                    options.FailurePoint))
                    return false;
                journal.Mark(intent!, "baseline_committed");
                checkpoints.Publication(checkpoint, "published");
                log?.Write("publish_verified", ("protection", protection.ToString()));
                return true;
            }
        }

        SyncOutcome Unconfirmed(WriteProtection protection, string reason)
        {
            if (intent is not null)
                journal.Mark(intent, "uncertain");
            checkpoints.Publication(checkpoint, "uncertain");
            log?.Write("publish_unconfirmed", ("reason", reason), ("protection", protection.ToString()));
            if (protection != WriteProtection.Unconditional)
                log?.Write("capability_invalidated", ("reason", reason), ("protection", protection.ToString()));
            return new(SyncResult.PublishUnconfirmed, protection);
        }

        SyncOutcome Current(Snapshot remote)
        {
            vault.VerifyOnDisk(local);
            if (!vault.CanVerify(local))
                return Review("unknown_or_unsupported_metadata");
            if (!state.Commit(local, remote, WriteProtection.None, "exact_binary_equality", options.FailurePoint))
                return new(SyncResult.VerifiedStatePending);
            recovery.ClearRestoreReview();
            log?.Write("already_current", ("sha256", local.Hash), ("saves_and_uploads_avoided", true));
            return new(SyncResult.AlreadyCurrent);
        }

        SyncOutcome Review(string cause)
        {
            var reason = cause switch
            {
                "common_ancestry_unavailable" or "missing_merge_input" => SyncReviewReason.Ancestry,
                "remote_rollback" => SyncReviewReason.Rollback,
                "unknown_or_unsupported_metadata" or "metadata_or_security_requires_review" => SyncReviewReason.Metadata,
                "competing_substantive_changes" or "delete_versus_move" or "candidate_lost_group_movement" => SyncReviewReason.CompetingChanges,
                "publication_journal_needs_review" => SyncReviewReason.Publication,
                "restored_vault_requires_matching_baseline" => SyncReviewReason.RestoredVault,
                _ => SyncReviewReason.Integrity
            };
            if (reviewedBaseline is not null)
                recovery.Preserve(reviewedBaseline, "verified_baseline");
            var simpleConflict = cause == "competing_substantive_changes" && comparisonParent is null && reviewedBaseline is not null;
            return new(SyncResult.ReviewRequired, Review: new(reason, cause, local.Hash, reviewedRemote?.Hash,
                reviewedBaseline?.Hash, simpleConflict));
        }

        SyncOutcome Refused(string reason, SyncResult result)
        {
            checkpoints.Publication(checkpoint, "refused");
            log?.Write("publish_refused", ("reason", reason));
            return new(result);
        }

        void CheckOverwriteScope(Snapshot before, Snapshot next)
        {
            if (!overwriteAuthorized || overwriteNeedsRenewal || overwriteRemoteHash == next.Hash)
                return;
            if (vault.Equivalent(before, next))
                overwriteRemoteHash = next.Hash;
            else
            {
                overwriteNeedsRenewal = true;
                log?.Write("overwrite_authorization_needs_renewal");
            }
        }

        void Remerge(int attempt, string reason, Snapshot latest) =>
            log?.Write("remerge_requested", ("completed_reconciliations", attempt), ("maximum_additional", AdditionalReconciliations),
                ("reason", reason), ("remote_sha256", latest.Hash));
    }

    private static bool IsCapabilityFailure(PilotFailure failure) =>
        failure.Code.StartsWith("etag_", StringComparison.Ordinal) ||
        failure.Code.StartsWith("probe_", StringComparison.Ordinal) ||
        failure.Code.StartsWith("weak_", StringComparison.Ordinal);

    private static bool Supports(WriteProtection protection, Snapshot snapshot) =>
        protection switch
        {
            WriteProtection.Strong => snapshot.TagClass == "strong",
            WriteProtection.Weak => snapshot.TagClass == "weak",
            _ => true
        };

    private static bool IsSyncError(Exception error) =>
        error is IOException or InvalidDataException or HttpRequestException or OperationCanceledException or
        ObjectDisposedException or Sparta.Kdbx.KdbxAuthenticationException or WebException;
}
