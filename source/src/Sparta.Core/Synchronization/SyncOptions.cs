namespace Sparta.Core;

/// <summary>Intelligent Sync (read, merge and publish) or Local Merge Only (no writes to the server).</summary>
public enum SyncMode { LocalOnly, Intelligent }
/// <summary>How publication is protected: verified conditional writes or optimistic publication.</summary>
public enum WriteProtection { None, Strong, Weak, Unconditional }
/// <summary>How a synchronization ended.</summary>
public enum SyncResult
{
    AlreadyCurrent, Equivalent, RemoteAdopted, ReviewRequired, MergedLocally, PublicationPending, LocalChangesSaved,
    PublicationUnavailable, RemoteChanged, ConditionalWriteRejected, Published, PublishedValidatorUnavailable,
    PublishedLocalChanged, PublishedFollowUpUnavailable, PublishedRemoteChanged, PublishedStatePending, VerifiedStatePending, PublishUnconfirmed
}

/// <summary>Settings for one synchronization run (mode, protection, limits, timeouts).</summary>
internal sealed record SyncOptions(SyncMode Mode, bool AllowServerOverwrite = false)
{
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;
    public TimeSpan EntryAmbiguity { get; init; } = TimeSpan.FromSeconds(30);
    internal Func<DateTimeOffset> Clock { get; init; } = () => DateTimeOffset.UtcNow;
    internal string? StateDirectory { get; init; }
    internal Action<string>? FailurePoint { get; init; }
    internal bool Opening { get; init; }
    internal bool PublishWhenMissing { get; init; }
    internal Action<string>? Progress { get; init; }
    internal string? AuthenticationIdentity { get; init; }
    internal ConflictResolutionTrace? ConflictResolution { get; init; }
    internal Func<CancellationToken, Task<bool>>? ConfirmUnprotectedOverwrite { get; init; }
    public bool OverwriteAuthorized => Mode == SyncMode.Intelligent && AllowServerOverwrite;
}

/// <summary>Whether the local copy matches, leads or trails the server.</summary>
public enum LocalSynchronizationState { Unconfigured, Unverified, MatchesLastVerification, ChangesPending, PublicationUncertain, ReviewRequired }

/// <summary>The result of a synchronization run as the app reports it.</summary>
public sealed record SyncOutcome(SyncResult Result, WriteProtection Protection = WriteProtection.None, SyncReview? Review = null)
{
    /// <summary>Entries the server changed in the local vault during this synchronization (installed candidates only).</summary>
    public int AddedEntries { get; init; }
    public int ModifiedEntries { get; init; }
    public int DeletedEntries { get; init; }
    public bool InstalledServerChanges => AddedEntries + ModifiedEntries + DeletedEntries > 0;
    /// <summary>The install was deferred because the open draft's entry changed on the server.</summary>
    public bool DeferredForDraft { get; init; }
    /// <summary>
    /// A restore that replaces the WebDAV version is waiting for the user. Only a manual sync publishes it; automatic
    /// checks stop here without contacting the server.
    /// </summary>
    public bool RestorePaused { get; init; }

    public bool IsVerifiedCurrent => Result is SyncResult.AlreadyCurrent or SyncResult.Equivalent or
        SyncResult.RemoteAdopted or SyncResult.Published;

    public string Description
    {
        get
        {
            var warning = Protection switch
            {
                WriteProtection.Weak => " Used a weak server validator without verified atomic protection.",
                WriteProtection.Unconditional => " Server overwrite used without verified atomic protection.",
                _ => ""
            };
            return Result switch
            {
                SyncResult.AlreadyCurrent or SyncResult.Equivalent => "Vault is up to date.",
                SyncResult.RemoteAdopted => "Remote changes adopted. Both copies are current.",
                SyncResult.VerifiedStatePending => "Contents verified. The local synchronization record could not be saved.",
                SyncResult.ReviewRequired => Review?.Reason switch
                {
                    SyncReviewReason.Ancestry => "No verified common ancestor. Open or export the versions separately before synchronizing.",
                    SyncReviewReason.Rollback => "The remote vault appears to contain an older revision. Review the encrypted copies.",
                    SyncReviewReason.Metadata => Review.Cause switch
                    {
                        "unsupported_kdbx_format" => "The peer uses an unsupported KDBX format.",
                        "unsupported_protected_stream" => "The peer uses an unsupported protected-field stream.",
                        "unsupported_kdbx_feature" or "candidate_format_would_lose_features" =>
                            "An input uses a format feature this candidate cannot write safely.",
                        "cryptographic_security_mismatch" => "The authenticated vaults have different protection settings.",
                        "unknown_public_custom_metadata" => "Public custom metadata differs and needs compatibility review.",
                        "unknown_database_custom_metadata" => "Private database custom metadata differs and needs review.",
                        "history_retention_requires_review" => "The retained revisions exceed the vault history limit. See Recovery.",
                        _ => "Vault metadata or protection settings require review."
                    },
                    SyncReviewReason.Publication => "An earlier publication needs fresh evidence or recovery review.",
                    SyncReviewReason.RestoredVault => Review.Cause switch
                    {
                        "restore_server_changed" => "The WebDAV version changed after you confirmed the restore, so it was not overwritten. " +
                            "Your restored copy is kept here and in Recovery. Restore it again to overwrite the newer server version, or synchronize to merge with it.",
                        "restore_local_changed" => "The restored copy changed before it was published, so the WebDAV version was not overwritten. " +
                            "Restore it again from Recovery to overwrite the server version, or synchronize to merge with it.",
                        _ => "A historical vault was restored locally. Use a verified matching remote copy before resuming synchronization."
                    },
                    SyncReviewReason.CompetingChanges => Review.Cause switch
                    {
                        "delete_versus_edit" => "A deletion and an entry change compete. See the retained encrypted revisions.",
                        "competing_group_movements" => "The vaults record incompatible group movements.",
                        "untrusted_revision_chronology" => "The recorded revision chronology could not be verified.",
                        _ => "Competing entry revisions require review. Encrypted inputs were retained."
                    },
                    _ => "Vault integrity needs review. Encrypted inputs were retained."
                },
                SyncResult.LocalChangesSaved or SyncResult.MergedLocally => "Changes saved locally. Server update pending.",
                SyncResult.PublicationPending => "Previously reconciled. Server update pending.",
                SyncResult.PublicationUnavailable => "Changes saved locally. Server update unavailable.",
                SyncResult.RemoteChanged => "Additional remote changes detected. Synchronization pending.",
                SyncResult.ConditionalWriteRejected => "Server rejected the protected upload. Changes saved locally.",
                SyncResult.Published => "Vault synchronized and server contents verified." + warning,
                SyncResult.PublishedLocalChanged => "Server update verified. The local file changed. Synchronization pending." + warning,
                SyncResult.PublishedValidatorUnavailable => "Server update verified. A fresh server validator was unavailable." + warning,
                SyncResult.PublishedFollowUpUnavailable => "Server update verified. The follow-up check was unavailable." + warning,
                SyncResult.PublishedStatePending => "Server contents verified. Local synchronization state still needs recovery." + warning,
                SyncResult.PublishedRemoteChanged => "Server update verified. Additional remote changes detected. Synchronization pending." + warning,
                _ => "Unable to verify server update. Recovery copies preserved."
            };
        }
    }
}

/// <summary>Progress stages the workspace may act on.</summary>
public static class SyncProgressStages
{
    /// <summary>The immediate read-back matched the published bytes; the follow-up read-back is still running.</summary>
    public const string PublicationConfirmed = TwoInputSync.PublicationConfirmedStage;
}

/// <summary>The workspace's answer before a reconciled candidate replaces the local vault.</summary>
public enum LocalInstallDecision
{
    /// <summary>Install now.</summary>
    Install,
    /// <summary>A user action is running: keep the candidate and ask again shortly.</summary>
    Wait,
    /// <summary>An open draft's entry is changed by the candidate: never overwrite it; defer the attempt.</summary>
    DeferForDraft
}
