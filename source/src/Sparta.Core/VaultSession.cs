using System.Security.Cryptography;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>An entry as the list shows it (no secrets). 1.1.6: <c>IconRecorded</c> is true only when the entry's custom
/// icon is one Sparta downloaded and recorded for the entry's current website (the SpartaVault.WebsiteIcon record names
/// this icon and this website); only such an icon is displayed.</summary>
public sealed record VaultEntry(Guid Id, Guid GroupId, string Title, string UserName, string Website, string Tags,
    DateTimeOffset? Created = null, DateTimeOffset? Modified = null, int StandardIcon = 0, string? CustomIcon = null,
    bool Archived = false, bool IconRecorded = false)
{
    public string Initial
    {
        get
        {
            var tokens = System.Globalization.StringInfo.GetTextElementEnumerator(Title);
            var result = new System.Text.StringBuilder(6);
            for (var taken = 0; taken < 3 && tokens.MoveNext();)
            {
                var token = tokens.GetTextElement();
                if (!char.IsLetterOrDigit(token, 0) && !char.IsSurrogatePair(token, 0)) continue;
                result.Append(token.ToUpperInvariant());
                taken++;
            }
            return result.Length > 0 ? result.ToString() : "◆";
        }
    }

    public int IconTint => (Id.ToByteArray()[0] % 5);
    public string Secondary => UserName.Length == 0 ? Website : UserName;
}
/// <summary>A group as the sidebar shows it.</summary>
public sealed record VaultGroup(Guid Id, Guid? ParentId, string Name, bool InRecycleBin = false, bool IsRecycleBin = false,
    bool IsArchive = false)
{
    public override string ToString() => Name;
}
/// <summary>An entry's full details for the detail pane and editor (protected values stay sealed until revealed).</summary>
public sealed record EntryDetails(VaultEntry Summary, string Notes, IReadOnlyList<string> CustomFields,
    IReadOnlyList<string> Attachments, int HistoryCount, bool HasTotp, bool HasPassword = false, bool InRecycleBin = false,
    EntryTemplate Template = EntryTemplate.Login, bool DeleteToRecycleBin = true)
{
    /// <summary>Every custom field, for the editor (which can change or remove TOTP fields too).</summary>
    public IReadOnlyList<EntryTemplateValue> Fields { get; init; } = [];
    /// <summary>The custom fields the entry view lists: all but TOTP secrets and their parameters (A2).</summary>
    public IReadOnlyList<string> ViewFieldNames { get; init; } = [];
    public IReadOnlyList<EntryTemplateValue> ViewFields => Fields.Where(value => ViewFieldNames.Contains(value.Name)).ToArray();
    public IReadOnlyList<OneTimePasswordField> OneTimePasswords { get; init; } = [];
}
/// <summary>The changes the entry editor asks to save.</summary>
public sealed record EntryEdit(Guid? Id, Guid GroupId, string Title, string UserName, string Website,
    string Notes, string? Password, string? Tags = null, EntryTemplate Template = EntryTemplate.Login,
    IReadOnlyDictionary<string, string>? TemplateValues = null, IReadOnlyList<EntryTemplateValue>? CustomFieldChanges = null);
/// <summary>One template field value.</summary>
public sealed record EntryTemplateValue(string Name, bool Protected, string? Text)
{
    public string? PreviousName { get; init; }
    public string TypeLabel => Name == "otp" ? "TOTP URL" : Protected ? "Protected text" : "Text";
}
/// <summary>1.1.6: an imported entry that may duplicate an existing one (same title, username and website host).</summary>
public sealed record ImportedDuplicate(Guid Imported, Guid Existing, string Title, bool WithinImport = false);
/// <summary>1.1.6: the outcome of importing into an open vault.</summary>
public sealed record VaultImportResult(int Imported, IReadOnlyList<ImportedDuplicate> Duplicates, string SnapshotHash, LocalSaveReceipt Save);
/// <summary>The open vault's name, path and capabilities.</summary>
public sealed record VaultSummary(string Name, string Path, Guid RootGroup, bool CanEdit);
/// <summary>Authenticated database properties shown in Vault Properties.</summary>
public sealed record VaultProperties(string Name, string Path, uint FormatVersion, KdbxSettings Settings,
    string ProtectedStream, int EntryCount, int GroupCount, bool ManagedEnvelope = false);
// PublishToEmptyLocation (D-095-08): the user chose to upload this vault to a WebDAV location that has no file yet.
public sealed record SyncRequest(string Endpoint, string UserName, string Password, SyncMode Mode,
    bool AuthorizeUnprotectedOverwrite = false, bool PublishToEmptyLocation = false);
/// <summary>A synchronization stage reported to the status bar.</summary>
public sealed record SyncProgress(string Operation, string Stage);
/// <summary>Proof of a verified local save (operation and generation hashes), passed on to automatic sync.</summary>
public sealed record LocalSaveReceipt(Guid Id, Guid? SyncId, string Generation, bool Changed)
{
    public string OperationId => Id.ToString("N");
    public string? SynchronizationId => SyncId?.ToString("N");
}
/// <summary>A one-time code and its remaining validity.</summary>
public sealed record TotpCode(string Code, DateTimeOffset ValidUntil, int Period = 30);
/// <summary>A one-time password source in an entry (A2): the field that holds it, a readable label and, from an otpauth
/// URI, the issuer and account it names. Never the secret. Unsupported sources are listed so the view can say so.</summary>
/// <summary>A2: one TOTP source of an entry. <c>Unprotected</c>: its secret is stored without KDBX in-memory protection.</summary>
public sealed record OneTimePasswordField(string Field, string Label, string Account, bool Supported, bool Unprotected = false);

/// <summary>The single error type the app sees from Core: a stable code plus a message safe to show.</summary>
public sealed class VaultOperationException(string code, string message) : Exception(message)
{
    public static bool IsNetworkUnavailable(string code) => code is "network_error" or "network_timeout" or
        "webdav_read_failed" or "webdav_unavailable";
    public string Code { get; } = code;
}

/// <summary>Serializes access to one unlocked vault and owns its credentials.</summary>
public sealed partial class VaultSession : IAsyncDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly bool protectLocalArtifacts;

    public VaultSession(bool protectLocalArtifacts = false) => this.protectLocalArtifacts = protectLocalArtifacts;
    private Vault? active;
    private SyncReview? latestReview;
    private bool localIntegrityBlocked;
    private bool disposed;

    public static string LogsDirectory => PilotLog.DefaultFolder;

    /// <param name="restrictions">Read-only or local-only, for this opening alone. None when not given.</param>
    public Task<VaultSummary> OpenAsync(string path, string password, string? keyFile = null,
        bool usePassword = true, CancellationToken cancellationToken = default, SessionRestrictions? restrictions = null) =>
        RunOpen(token => OpenOrCreate(path, null, password, keyFile, usePassword, token, restrictions: restrictions), cancellationToken);

    public Task<VaultSummary> CreateAsync(string path, string name, string password, string? keyFile = null,
        bool usePassword = true, CancellationToken cancellationToken = default, KdbxSettings? settings = null) =>
        Run(() =>
        {
            if (usePassword && password.Length == 0)
                throw new ArgumentException("Choose a nonempty master password.");
            var validated = (settings ?? KdbxSettings.Default).ValidateForCreation();
            if (string.Equals(Path.GetDirectoryName(Path.GetFullPath(path)), DefaultVaultDirectory, StringComparison.OrdinalIgnoreCase))
                PrivateDirectory.Ensure(DefaultVaultDirectory);
            return OpenOrCreate(path, name, password, keyFile, usePassword, cancellationToken, validated);
        }, cancellationToken);

    /// <summary>
    /// Creates a new vault holding imported content (for example a 1Password 1PUX export), through the same verified
    /// create path as an empty vault: the model is filled, saved, reopened and compared, then written as a new file.
    /// </summary>
    public Task<VaultSummary> CreateImportedAsync(string path, string name, string password, string? keyFile, bool usePassword,
        IReadOnlyList<Sparta.Import.ImportedVault> content, bool groupPerVault, CancellationToken cancellationToken = default,
        KdbxSettings? settings = null) =>
        Run(() =>
        {
            if (usePassword && password.Length == 0)
                throw new ArgumentException("Choose a nonempty master password.");
            var validated = (settings ?? KdbxSettings.Default).ValidateForCreation();
            if (string.Equals(Path.GetDirectoryName(Path.GetFullPath(path)), DefaultVaultDirectory, StringComparison.OrdinalIgnoreCase))
                PrivateDirectory.Ensure(DefaultVaultDirectory);
            return OpenOrCreate(path, name, password, keyFile, usePassword, cancellationToken, validated,
                model => ImportMapping.Populate(model, content, groupPerVault));
        }, cancellationToken);

    public Task<string> LocalEncryptedHashAsync(CancellationToken token = default) => Run(() =>
    {
        var vault = RequireVault();
        var snapshot = Vault.ReadFile(vault.Path, vault.ActiveEnvelope);
        if (snapshot.Hash != vault.SavedHash)
            throw new PilotFailure("local_changed", "The local encrypted file changed on disk.");
        return snapshot.Hash;
    }, token);

    public Task<VaultProperties> PropertiesAsync(CancellationToken cancellationToken = default) => Run(() =>
    {
        var vault = RequireVault();
        var document = vault.Document;
        var stream = document.ProtectedAlgorithm switch
        {
            2 => "Salsa20",
            3 => "ChaCha20",
            _ => "Unsupported"
        };
        return new VaultProperties(vault.Name, vault.Path, document.FormatVersion, document.Settings, stream,
            document.Entries().Count, document.RootGroup.DescendantsAndSelf("Group").Count(), vault.ActiveEnvelope is not null);
    }, cancellationToken);

    public Task SaveAsync(CancellationToken cancellationToken = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            if (vault.HasUnsavedChanges) RequireMutableVault(cancellationToken);
            var recovery = vault.Recovery();
            using var held = recovery.Lock();
            var previous = vault.SavedHash;
            var saved = vault.Save(beforeSave: vault.WrapsActiveFile ? null : before => recovery.Preserve(before, "local_before_save"), ct: cancellationToken);
            CarryRestoreOverwrite(vault, previous, saved.Hash, null);
            return true;
        }, cancellationToken);

    /// <summary>
    /// D-095-11: changes the master password. The current credentials must open the saved vault. The vault is re-encrypted
    /// through the ordinary verified save; the key file, if any, stays the same. For a WebDAV vault the change is pending
    /// until a synchronization publishes it: until then the previous key still authenticates the server copy.
    /// </summary>
    public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, string? keyFile,
        ManagedKeys? managedKeys = null, Guid? profile = null, CancellationToken cancellationToken = default) =>
        ChangeCredentialsAsync(currentPassword, keyFile, newPassword, null, managedKeys, profile, cancellationToken);

    /// <summary>
    /// D-095-11 and D-095-12: changes the master password, the key file, or both. <paramref name="newPassword"/> null keeps
    /// the current password; <paramref name="newKeyFile"/> null keeps the current key file. A vault keeps its key file:
    /// replacing it requires one now. With the protected key file copy (<paramref name="currentKeyFile"/> null), the copy
    /// supplies the current key file and, after a key file change, is enrolled again with the new one.
    /// </summary>
    public Task ChangeCredentialsAsync(string currentPassword, string? currentKeyFile, string? newPassword, string? newKeyFile,
        ManagedKeys? managedKeys = null, Guid? profile = null, CancellationToken cancellationToken = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            RequireMutableVault(cancellationToken);
            if (newPassword is null && newKeyFile is null) throw new PilotFailure("no_credential_change", "Choose what to change.");
            if (newPassword is { Length: 0 }) throw new PilotFailure("invalid_master_password", "Enter a new master password.");
            if (vault.KeyChangePending) throw new PilotFailure("master_key_change_pending",
                "The previous credential change has not reached WebDAV yet. Synchronize first.");
            var useManaged = currentKeyFile is null && managedKeys is not null && profile is not null;
            KdbxKey Verified(KdbxKey key) => vault.Unlocks(key, cancellationToken) ? key : throw new KdbxAuthenticationException();
            KdbxKey current;
            if (useManaged)
                current = managedKeys!.Authenticate(profile!.Value, currentPassword, true, Verified, cancellationToken);
            else
            {
                current = ReadCredentials(currentPassword, currentKeyFile, true, cancellationToken);
                if (!vault.Unlocks(current, cancellationToken))
                {
                    current.Dispose();
                    throw new PilotFailure("incorrect_database_credentials", "The current master password or key file is incorrect.");
                }
            }
            using var proven = current;
            var password = newPassword ?? currentPassword;
            byte[]? replacementFile = newKeyFile is null ? null : ReadKeyFile(newKeyFile, cancellationToken);
            try
            {
                if (replacementFile is not null && currentKeyFile is not null)
                {
                    var old = ReadKeyFile(currentKeyFile, cancellationToken);
                    try
                    {
                        if (System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(old, replacementFile))
                            throw new PilotFailure("same_key_file", "Choose a key file that differs from the current one.");
                    }
                    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(old); }
                }
                var replacement = replacementFile is not null
                    ? KdbxKey.Create(password.AsSpan(), true, replacementFile)
                    : useManaged
                        ? managedKeys!.Authenticate(profile!.Value, password, true, key => key, cancellationToken)
                        : ReadCredentials(password, currentKeyFile, true, cancellationToken);
                try
                {
                    var recovery = vault.Recovery();
                    using var held = recovery.Lock();
                    var previous = vault.SavedHash;
                    vault.ChangeKey(replacement, () =>
                    {
                        var saved = vault.Save(beforeSave: vault.WrapsActiveFile ? null : before => recovery.Preserve(before, "before_master_key_change"),
                            ct: cancellationToken);
                        CarryRestoreOverwrite(vault, previous, saved.Hash, null);
                        return saved;
                    }, recordPending: managedAccess is not null, keyFileChanged: replacementFile is not null);
                }
                catch
                {
                    replacement.Dispose();
                    throw;
                }
                // The protected copy now holds the new key file. The vault is already re-encrypted, so a failure here
                // removes the copy (the original key file still unlocks) instead of leaving one that no longer opens it.
                if (replacementFile is not null && managedKeys is not null && profile is Guid id && managedKeys.Status(id).Configured)
                {
                    try { managedKeys.Enroll(id, replacementFile, true); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException or PilotFailure or
                        System.Security.Cryptography.CryptographicException)
                    {
                        managedKeys.Remove(id);
                        throw new PilotFailure("managed_key_reenroll_failed",
                            "The key file changed, but Sparta could not update the protected copy and removed it. Unlock with the new key file.");
                    }
                }
            }
            finally { if (replacementFile is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(replacementFile); }
            return true;
        }, cancellationToken);

    /// <summary>D-095-11: a credential change is waiting to reach WebDAV.</summary>
    public Task<(bool Pending, bool HasPreviousKey)> MasterKeyChangeStateAsync(CancellationToken cancellationToken = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            return (vault.KeyChangePending, vault.HasPreviousKey);
        }, cancellationToken);

    /// <summary>D-095-12: the pending change replaced the key file, so finishing it needs the previous key file too.</summary>
    public Task<bool> PendingChangeReplacedKeyFileAsync(CancellationToken cancellationToken = default) =>
        Run(() => RequireVault().PendingKeyFileChange, cancellationToken);

    /// <summary>D-095-11: after a restart, the previous credentials let a pending change authenticate the server copy once more.</summary>
    public Task UsePreviousMasterPasswordAsync(string password, string? keyFile, ManagedKeys? managedKeys = null, Guid? profile = null,
        CancellationToken cancellationToken = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            RequireWritableSession();
            if (!vault.KeyChangePending) return false;
            vault.UsePreviousKey(keyFile is null && managedKeys is not null && profile is Guid id && !vault.PendingKeyFileChange
                ? managedKeys.Authenticate(id, password, true, key => key, cancellationToken)
                : ReadCredentials(password, keyFile, true, cancellationToken));
            return true;
        }, cancellationToken);

    public Task CommitChangesAsync(CancellationToken cancellationToken = default) =>
        CommitChangesAsync("database_update", cancellationToken);

    public Task<LocalSaveReceipt> CommitChangesAsync(string modification, CancellationToken cancellationToken = default) =>
        Run(() => Commit(modification, cancellationToken), cancellationToken);

    /// <summary>
    /// 1.1.6: imports 1Password content into the open vault as one verified operation. An encrypted recovery snapshot of
    /// the vault as saved is kept first (Recovery Center, "Before 1Password import"); every item is then added as a new
    /// entry (nothing existing changes) and the result is saved through the ordinary verified local commit. If anything
    /// fails, the additions are discarded and the vault stays as saved.
    /// </summary>
    public Task<VaultImportResult> ImportIntoAsync(IReadOnlyList<Sparta.Import.ImportedVault> content, bool groupPerVault,
        CancellationToken token = default) => ImportIntoAsync(content, groupPerVault, null, "onepassword_import", token);

    /// <summary>1.1.8: the same verified import (snapshot first, all or nothing) into <paramref name="destination"/>
    /// (null: the root group), used by the CSV import.</summary>
    public Task<VaultImportResult> ImportIntoAsync(IReadOnlyList<Sparta.Import.ImportedVault> content, bool groupPerVault,
        Guid? destination, string modification, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            var before = vault.SavedHash;
            var (placed, snapshot, save) = ImportAtomically(vault, modification, log =>
            {
                var added = vault.ImportInto(content, groupPerVault, count => ImportFailurePoint?.Invoke($"after_entry_{count}"), destination);
                log.Write("import_into_vault", ("entries", added.Count), ("duplicates", added.Count(item => item.DuplicateOf is not null)),
                    ("snapshot_sha256", before));
                return added;
            }, token);
            return new VaultImportResult(placed.Count, placed.Where(item => item.DuplicateOf is not null)
                .Select(item => new ImportedDuplicate(item.Id, item.DuplicateOf!.Value, item.Title, item.WithinImport)).ToArray(),
                snapshot, save);
        }, token);

    public const string ImportSnapshotRole = "before_import";

    /// <summary>Failure injection for the verification checks only ("after_entry_N", "after_copy", "before_save").</summary>
    internal Action<string>? ImportFailurePoint { get; set; }

    /// <summary>
    /// Saves the changes one user action made. The previous version is kept for recovery first; if the save fails, the
    /// changes in memory are discarded, so memory and file never disagree.
    /// </summary>
    private LocalSaveReceipt Commit(string modification, CancellationToken cancellationToken)
        {
            var vault = RequireVault();
            var id = Guid.NewGuid();
            var log = new PilotLog(PilotLog.DefaultFolder).Begin(id);
            var recovery = vault.Recovery(log);
            var before = vault.SavedHash;
            log.Write("local_commit_started", ("modification", modification), ("generation_before_sha256", before),
                ("profile_id", managedAccess?.Profile.Id.ToString("N")), ("pending", managedAccess?.Offline == true));
            var stage = "local_edit_access";
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            var terminal = "failed";
            LocalSaveReceipt? receipt = null;
            try
            {
                if (vault.HasUnsavedChanges) RequireMutableVault(cancellationToken);
                stage = "local_save_lock";
                using var held = recovery.Lock();
                stage = "local_save_commit";
                var committed = vault.Save(log, beforeSave: vault.WrapsActiveFile ? null : old => recovery.Preserve(old, "local_before_save"), ct: cancellationToken);
                var changed = committed.Hash != before;
                CarryRestoreOverwrite(vault, before, committed.Hash, log);
                // 1.1.8: a read-only or local-only session never asks for synchronization; local saves stay pending.
                Guid? syncId = managedAccess is { Suspended: false } && !Restrictions.Any ? Guid.NewGuid() : null;
                receipt = new(id, syncId, committed.Hash, changed);
                terminal = changed ? "committed" : "unchanged";
                return receipt;
            }
            catch (Exception error)
            {
                var failure = PilotOperation.Describe(error, cancellationToken);
                terminal = cancellationToken.IsCancellationRequested ? "cancelled" : "failed";
                log.Write("local_commit_failed", ("stage", failure.Stage ?? stage), ("reason", failure.Code));
                if (failure.Code is "local_changed" or "semantic_integrity" or "invalid_data" or "vault_envelope_invalid" or
                    "vault_generation_review" or "vault_envelope_key_unavailable") localIntegrityBlocked = true;
                vault.DiscardUncommittedChanges();
                throw;
            }
            finally
            {
                log.Write("local_commit_finished", ("result", terminal), ("duration_ms", elapsed.ElapsedMilliseconds),
                    ("generation_before_sha256", before), ("generation_after_sha256", vault.SavedHash),
                    ("save_operation", log.Id), ("sync_operation", receipt?.SynchronizationId),
                    ("next_action", receipt?.SyncId is null ? "none" : "request_synchronization"),
                    ("local_access", LocalMutationAvailable ? "editable" : "read_only"));
                if (receipt?.Changed == true && managedAccess?.Offline == true)
                    log.Write("offline_save_committed", ("generation_after_sha256", receipt.Generation),
                        ("save_operation", log.Id), ("sync_operation", receipt.SynchronizationId), ("pending", true));
            }
        }

    public Task LockAsync(CancellationToken cancellationToken = default)
    {
        CancelPlaintextExport();
        CancelOpening();
        return Run(() =>
        {
            SaveAndLock(cancellationToken);
            return true;
        }, cancellationToken);
    }

    public Task<IReadOnlyList<VaultGroup>> GroupsAsync(CancellationToken cancellationToken = default) =>
        Run<IReadOnlyList<VaultGroup>>(() => RequireVault().Document.RootGroup.DescendantsAndSelf("Group")
            .Select(group => new VaultGroup(KdbxDocument.Id(group),
                group.Parent?.Name == "Group" ? KdbxDocument.Id(group.Parent) : null,
                group.Element("Name")?.Value ?? "", RequireVault().InRecycleBin(group),
                (string?)RequireVault().Document.Metadata.Element("RecycleBinUUID") == KdbxDocument.Pack(KdbxDocument.Id(group)),
                Vault.IsArchiveGroup(group) && group != RequireVault().Document.RootGroup && !RequireVault().InRecycleBin(group)))
            .ToArray(), cancellationToken);

    // Without a group (All entries and the collections built from it) archived entries are left out, like recycled
    // ones; selecting the Archive group, or a group inside it, lists them. Every result says whether it is archived.
    // 1.1.6: <paramref name="archived"/> (Security > Archive, without a group) lists only the archived entries.
    public Task<IReadOnlyList<VaultEntry>> SearchAsync(string query = "", Guid? group = null,
        CancellationToken cancellationToken = default, bool archived = false) => Run<IReadOnlyList<VaultEntry>>(() =>
        {
            var vault = RequireVault();
            var recycled = vault.RecycledGroupIds();
            var archive = vault.ArchivedGroupIds();
            var recorded = RecordedIcons(vault);
            return vault.Document.Entries().Where(item =>
                (group is Guid id ? item.GroupId == id : !recycled.Contains(item.GroupId) && archive.Contains(item.GroupId) == archived) &&
                (string.IsNullOrWhiteSpace(query) ||
                    new[] { item.Title, item.UserName, item.Website, item.Tags }.Any(value => value.Contains(query, StringComparison.OrdinalIgnoreCase))))
                .Select(item => Summary(item) with { Archived = archive.Contains(item.GroupId), IconRecorded = recorded.Contains(item.Id) })
                .OrderBy(item => item.Title, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }, cancellationToken);

    // Returns how many entries received the icon; the caller commits the change like any other edit.
    public Task<int> SetWebsiteIconsAsync(IReadOnlyCollection<(Guid Entry, byte[] Png)> icons, CancellationToken token = default,
        bool replace = false) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            return icons.Count(icon => vault.SetWebsiteIcon(icon.Entry, icon.Png, replace));
        }, token);

    /// <summary>
    /// 1.1.2 P2: icons bound to the website host they were fetched for. An icon is saved only while the entry's website
    /// (by <paramref name="host"/>) is still that host, so a download that finishes after the entry's website changed, or
    /// after the entry was replaced, never lands on it. Returns how many entries received their icon.
    /// </summary>
    public Task<int> SetWebsiteIconsAsync(IReadOnlyCollection<(Guid Entry, byte[] Png, string Host)> icons, Func<string, string?> host,
        CancellationToken token = default, bool replace = false) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            return icons.Count(icon => vault.Document.FindEntry(icon.Entry) is { } entry &&
                string.Equals(host(KdbxDocument.Field(entry, "URL")), icon.Host, StringComparison.OrdinalIgnoreCase) &&
                vault.SetWebsiteIcon(icon.Entry, icon.Png, replace, icon.Host));
        }, token);

    /// <summary>
    /// 1.1.3: records the website of the icon an entry shows. In one serialized step it checks that the entry exists, that
    /// its website is still <c>Host</c> and that the image it shows now is exactly <c>Png</c>, the image downloaded for that
    /// website; otherwise nothing is recorded. Returns how many entries changed (an edit each; the caller commits).
    /// </summary>
    public Task<int> RecordWebsiteIconSourcesAsync(IReadOnlyCollection<(Guid Entry, byte[] Png, string Host)> entries,
        Func<string, string?> host, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            return entries.Count(item => vault.Document.FindEntry(item.Entry) is { } entry &&
                string.Equals(host(KdbxDocument.Field(entry, "URL")), item.Host, StringComparison.OrdinalIgnoreCase) &&
                vault.RecordWebsiteIconSource(item.Entry, item.Host, item.Png));
        }, token);

    /// <summary>
    /// 1.1.3: what the vault records about an entry's icon, without any download. <c>Source</c> is the website the icon
    /// came from (null: not recorded, or the icon changed since). <c>OtherWebsite</c> is true when another entry outside the
    /// recycle bin records the same image as the icon of a different website than this entry's (by <paramref name="host"/>).
    /// </summary>
    public Task<(string? Source, bool OtherWebsite)> WebsiteIconSourceAsync(Guid id, Func<string, string?> host, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            if (vault.Document.FindEntry(id) is not { } entry || (string?)entry.Element("CustomIconUUID") is not { Length: > 0 } uuid)
                return ((string?)null, false);
            var own = host(KdbxDocument.Field(entry, "URL"));
            var images = (vault.Document.Metadata.Element("CustomIcons")?.Elements("Icon") ?? [])
                .Where(icon => icon.Element("UUID")?.Value is { Length: > 0 })
                .GroupBy(icon => icon.Element("UUID")!.Value).ToDictionary(group => group.Key, group => (string?)group.First().Element("Data") ?? "");
            if (!images.TryGetValue(uuid, out var image)) return (Vault.IconSource(entry), false);
            var recycled = vault.RecycledGroupIds();
            var other = vault.Document.Entries().Any(item => item.Id != id && !recycled.Contains(item.GroupId) &&
                vault.Document.FindEntry(item.Id) is { } peer && Vault.IconSource(peer) is { } source &&
                !string.Equals(source, own, StringComparison.OrdinalIgnoreCase) &&
                item.CustomIcon is { } peerIcon && images.TryGetValue(peerIcon, out var peerImage) && peerImage == image);
            return (Vault.IconSource(entry), other);
        }, token);

    /// <summary>
    /// 1.1.3: removes the custom icon of each entry whose website is still the host given with it (null: any website) and
    /// that still shows <c>Icon</c>, the icon (CustomIconUUID) the caller saw, checked in one serialized step: an icon that
    /// belongs to another website is not kept when the entry's own website offers none, and a delayed result never removes
    /// a newer icon. Returns how many entries changed; the caller commits like any other edit.
    /// </summary>
    public Task<int> RemoveWebsiteIconsAsync(IReadOnlyCollection<(Guid Entry, string? Host, string Icon)> entries, Func<string, string?> host,
        CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            return entries.Count(item => vault.Document.FindEntry(item.Entry) is { } entry &&
                (item.Host is null || string.Equals(host(KdbxDocument.Field(entry, "URL")), item.Host, StringComparison.OrdinalIgnoreCase)) &&
                vault.RemoveWebsiteIcon(item.Entry, item.Icon));
        }, token);

    /// <summary>
    /// 1.1 A3: entries whose custom icon image is also the icon of an entry for another website (by the host
    /// <paramref name="host"/> returns), the pattern of an icon that no longer matches its entry: an entry duplicated and
    /// pointed elsewhere, a website changed while icons were off or by another app. Entries outside the recycle bin with
    /// a website host only; images are compared by content, so different icon records with the same picture count as one.
    /// </summary>
    public Task<IReadOnlyList<VaultEntry>> SharedWebsiteIconsAsync(Func<string, string?> host, CancellationToken token = default) =>
        Run<IReadOnlyList<VaultEntry>>(() =>
        {
            var vault = RequireVault();
            var recycled = vault.RecycledGroupIds();
            var images = (vault.Document.Metadata.Element("CustomIcons")?.Elements("Icon") ?? [])
                .Where(icon => icon.Element("UUID")?.Value is { Length: > 0 })
                .GroupBy(icon => icon.Element("UUID")!.Value).ToDictionary(group => group.Key, group => (string?)group.First().Element("Data") ?? "");
            return vault.Document.Entries()
                .Where(item => !recycled.Contains(item.GroupId) && item.CustomIcon is { } uuid && images.ContainsKey(uuid))
                .Select(item => (Item: item, Host: host(item.Website)?.ToLowerInvariant(), Image: images[item.CustomIcon!]))
                .Where(item => item.Host is not null)
                .GroupBy(item => item.Image, StringComparer.Ordinal)
                .Where(group => group.Select(item => item.Host).Distinct(StringComparer.Ordinal).Skip(1).Any())
                .SelectMany(group => group).Select(item => Summary(item.Item)).ToArray();
        }, token);

    public Task<byte[]?> ReadCustomIconAsync(string uuid, CancellationToken token = default) => Run(() =>
    {
        var encoded = (string?)RequireVault().Document.Metadata.Element("CustomIcons")?.Elements("Icon")
            .FirstOrDefault(icon => (string?)icon.Element("UUID") == uuid)?.Element("Data");
        if (encoded is null || encoded.Length > 88_000) return null;
        try { return Convert.FromBase64String(encoded); }
        catch (FormatException) { return null; }
    }, token);

    public Task<EntryDetails> DetailsAsync(Guid id, CancellationToken cancellationToken = default) =>
        Run(() =>
        {
            var entry = Find(id);
            var info = new VaultEntry(id, KdbxDocument.Id(entry.Parent!), KdbxDocument.Field(entry, "Title"),
                KdbxDocument.Field(entry, "UserName"), KdbxDocument.Field(entry, "URL"), entry.Element("Tags")?.Value ?? "",
                StandardIcon: int.TryParse((string?)entry.Element("IconID"), out var icon) ? icon : 0, CustomIcon: (string?)entry.Element("CustomIconUUID"),
                Archived: RequireVault().ArchivedGroupIds().Contains(KdbxDocument.Id(entry.Parent!)),
                IconRecorded: Reconciler.IconSourceValid(entry, Vault.IconSourceValue(entry)));
            var names = entry.Elements("String").Select(item => item.Element("Key")?.Value ?? "").Where(name =>
                name is not ("Title" or "UserName" or "Password" or "URL" or "Notes" or "otp")).ToArray();
            // A2: TOTP secrets and their parameters show as one-time passwords (code, never the secret), not as fields.
            var shown = names.Where(name => !OneTimePasswords.IsSourceField(entry, name)).ToArray();
            return new EntryDetails(info, KdbxDocument.Field(entry, "Notes"), names,
                entry.Elements("Binary").Select(item => item.Element("Key")?.Value ?? "").ToArray(),
                entry.Element("History")?.Elements("Entry").Count() ?? 0,
                // 1.1.2: any non-empty otp field (URI, KeeOTP or bare secret) keeps the Edit TOTP field action.
                KdbxDocument.Field(entry, "otp").Trim().Length > 0,
                KdbxDocument.Field(entry, "Password").Length > 0, RequireVault().InRecycleBin(entry),
                EntryTemplates.Detect(entry), RequireVault().WillRecycle(entry))
            {
                Fields = names.Select(name =>
                {
                    var hidden = KdbxDocument.IsProtected(EntryTemplates.ValueElement(entry, name)!);
                    // A2: a field holding a TOTP secret is sealed even when stored unprotected, so the secret never reaches
                    // UI models as text; the editor reads it on demand like a protected value.
                    var sealedValue = hidden || OneTimePasswords.IsSecretField(entry, name);
                    return new EntryTemplateValue(name, hidden, sealedValue ? null : KdbxDocument.Field(entry, name));
                }).ToArray(),
                ViewFieldNames = shown,
                OneTimePasswords = OneTimePasswords.Find(entry, DateTimeOffset.UtcNow)
            };
        }, cancellationToken);

    /// <summary>A2: protects the stored secret of one one-time password of one entry (explicit, per entry; see Vault).</summary>
    public Task<bool> ProtectOneTimePasswordAsync(Guid id, string field, CancellationToken token = default) =>
        Run(() => RequireMutableVault(token).ProtectOneTimePassword(id, field), token);

    /// <summary>1.1.2: whether a value entered as an entry's TOTP (an otpauth URI, KeeOTP parameters or a Base32 secret) gives
    /// codes. Checked before saving; nothing is kept.</summary>
    public static bool IsSupportedOneTimePassword(string value) => OneTimePasswords.IsSupportedOtpValue(value);

    /// <summary>1.1.8: why a value entered as a one-time password cannot be saved, or null when it can. The six to eight
    /// digits of a current code are named as such, also where they would pass as a (far too short) key. Never holds the value.</summary>
    public static string? OneTimePasswordProblem(string value)
    {
        var text = string.Concat(value.Where(character => !char.IsWhiteSpace(character)));
        if (text.Length == 0) return "Enter the setup key or the otpauth:// link of the one-time password.";
        if (text.Length is >= 6 and <= 8 && text.All(char.IsAsciiDigit))
            return "This looks like a temporary verification code. Enter the setup key or the otpauth:// link instead.";
        if (IsSupportedOneTimePassword(value)) return null;
        return text.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
            ? "Sparta cannot generate codes from this link. Copy the complete otpauth://totp/ link again, or enter the setup key."
            : "This is not a valid setup key. A setup key has only the letters A to Z and the digits 2 to 7; an otpauth:// link also works.";
    }

    /// <summary>A2: the current code of one of the entry's one-time passwords (the field from EntryDetails.OneTimePasswords).</summary>
    public Task<TotpCode> OneTimePasswordAsync(Guid id, string field, DateTimeOffset time, CancellationToken token = default) =>
        Run(() =>
        {
            try { return OneTimePasswords.Code(Find(id), field, time); }
            catch (Exception error) when (error is ArgumentException or FormatException or OverflowException)
            {
                throw new PilotFailure("invalid_totp", "This one-time password has an unsupported or malformed configuration.");
            }
        }, token);

    public Task<IReadOnlyList<EntryTemplateValue>> TemplateValuesAsync(Guid id, CancellationToken token = default) =>
        Run<IReadOnlyList<EntryTemplateValue>>(() =>
        {
            var entry = Find(id);
            return EntryTemplates.Fields.Select(field =>
            {
                var stored = EntryTemplates.ValueElement(entry, field.Name);
                var protect = field.Protected || stored is not null && KdbxDocument.IsProtected(stored);
                return new EntryTemplateValue(field.Name, protect, protect || stored is null ? null : KdbxDocument.Field(entry, field.Name));
            }).ToArray();
        }, token);

    public Task MoveEntryAsync(Guid id, Guid group, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).MoveEntry(id, group); return true; }, token);

    public Task<string> RevealPasswordAsync(Guid id, CancellationToken cancellationToken = default) =>
        Run(() => KdbxDocument.Field(Find(id), "Password"), cancellationToken);

    public Task<string> TotpAsync(Guid id, DateTimeOffset time, CancellationToken cancellationToken = default) =>
        Run(() => PasswordTools.FromOtpUri(KdbxDocument.Field(Find(id), "otp"), time), cancellationToken);

    public Task<TotpCode> TotpWithExpiryAsync(Guid id, DateTimeOffset time, CancellationToken token = default) =>
        Run(() =>
        {
            try { return PasswordTools.ReadOtpUri(KdbxDocument.Field(Find(id), "otp"), time); }
            catch (Exception error) when (error is ArgumentException or FormatException or OverflowException)
            {
                throw new PilotFailure("invalid_totp", "This entry has an unsupported or malformed TOTP configuration.");
            }
        }, token);

    public Task<Guid> UpdateEntryAsync(EntryEdit edit, CancellationToken cancellationToken = default) =>
        Run(() => RequireMutableVault(cancellationToken).SetEntry(edit), cancellationToken);

    public Task UpdateNotesAsync(Guid id, string expected, string text, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).SetNotes(id, expected, text); return true; }, token);

    public Task<Guid> CreateGroupAsync(Guid parent, string name, CancellationToken cancellationToken = default) =>
        Run(() => RequireMutableVault(cancellationToken).AddGroup(parent, name), cancellationToken);

    public Task<string> RevealCustomFieldAsync(Guid id, string name, CancellationToken cancellationToken = default) =>
        Run(() => KdbxDocument.Field(Find(id), name), cancellationToken);

    public Task UpdateCustomFieldAsync(Guid id, string name, string? value, bool protect, CancellationToken cancellationToken = default) =>
        Run(() => { RequireMutableVault(cancellationToken).SetCustomField(id, name, value, protect); return true; }, cancellationToken);

    public Task EditCustomFieldAsync(Guid id, EntryTemplateValue field, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).EditCustomField(id, field); return true; }, token);

    public Task<Guid> DuplicateEntryAsync(Guid id, CancellationToken cancellationToken = default) =>
        Run(() => RequireMutableVault(cancellationToken).Duplicate(id), cancellationToken);

    public Task ToggleFavoriteAsync(Guid id, CancellationToken cancellationToken = default) =>
        Run(() => { RequireMutableVault(cancellationToken).ToggleFavorite(id); return true; }, cancellationToken);

    public Task ImportAttachmentAsync(Guid id, string path, CancellationToken cancellationToken = default) =>
        Run(() => { RequireMutableVault(cancellationToken).AddAttachment(id, path); return true; }, cancellationToken);

    public Task ExportAttachmentAsync(Guid id, string name, string path, CancellationToken cancellationToken = default) =>
        Run(() => { RequireVault().ExportAttachment(id, name, path); return true; }, cancellationToken);

    public Task<IReadOnlyList<DateTimeOffset?>> RevisionsAsync(Guid id, CancellationToken cancellationToken = default) =>
        Run<IReadOnlyList<DateTimeOffset?>>(() => Find(id).Element("History")?.Elements("Entry")
            .Select(item => KdbxDocument.ReadTime(item.Element("Times")?.Element("LastModificationTime"))).ToArray() ?? [],
            cancellationToken);

    public Task RestoreRevisionAsync(Guid id, int index, CancellationToken cancellationToken = default) =>
        Run(() => { RequireMutableVault(cancellationToken).RestoreHistory(id, index); return true; }, cancellationToken);

    public Task DeleteEntryAsync(Guid id, CancellationToken cancellationToken = default, bool allowPermanent = false) =>
        Run(() => { RequireMutableVault(cancellationToken).DeleteEntry(id, allowPermanent); return true; }, cancellationToken);

    public Task RenameGroupAsync(Guid id, string name, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).RenameGroup(id, name); return true; }, token);

    public Task MoveGroupAsync(Guid id, Guid target, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).MoveGroup(id, target); return true; }, token);

    public Task DeleteGroupAsync(Guid id, bool permanent, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).DeleteGroup(id, permanent); return true; }, token);

    public Task RestoreFromRecycleAsync(Guid id, bool isGroup, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).RestoreFromRecycle(id, isGroup); return true; }, token);

    // 1.1.6: Archive and the Recycle Bin view (standard KDBX groups and fields only; see VaultCollections).
    public Task ArchiveEntryAsync(Guid id, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).ArchiveEntry(id); return true; }, token);

    public Task UnarchiveEntryAsync(Guid id, CancellationToken token = default, Guid? destination = null) =>
        Run(() => { RequireMutableVault(token).UnarchiveEntry(id, destination); return true; }, token);

    public Task<IReadOnlyList<RecycledItem>> RecycleBinAsync(CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireVault();
            var recorded = RecordedIcons(vault);
            var entries = vault.Document.Entries().ToDictionary(item => item.Id, item => Summary(item) with { IconRecorded = recorded.Contains(item.Id) });
            return vault.RecycledItems(id => entries[id]);
        }, token);

    /// <summary>Permanently deletes one item in the recycle bin, or (null) everything in it. Returns the entries removed.</summary>
    public Task<int> PurgeRecycledAsync(Guid? id, bool isGroup, CancellationToken token = default) =>
        Run(() => RequireMutableVault(token).PurgeRecycled(id, isGroup), token);

    public Task<bool> RecycleBinEnabledAsync(CancellationToken token = default) =>
        Run(() => RequireVault().RecycleBinEnabled, token);

    public Task SetRecycleBinEnabledAsync(bool enabled, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).SetRecycleBinEnabled(enabled); return true; }, token);

    /// <summary>1.1.6: every tag used outside the recycle bin, with how many entries carry it (tag search and editor).</summary>
    public Task<IReadOnlyList<(string Tag, int Count)>> TagsAsync(CancellationToken token = default) =>
        Run<IReadOnlyList<(string Tag, int Count)>>(() =>
        {
            var vault = RequireVault();
            var recycled = vault.RecycledGroupIds();
            return vault.Document.Entries().Where(item => !recycled.Contains(item.GroupId))
                .SelectMany(item => SplitTags(item.Tags).Distinct(StringComparer.OrdinalIgnoreCase))
                .GroupBy(tag => tag, StringComparer.OrdinalIgnoreCase)
                .Select(group => (group.First(), group.Count()))
                .OrderBy(item => item.Item1, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }, token);

    /// <summary>KDBX stores tags as one string; KeePass separates them with ';' and also accepts ','.</summary>
    public static IReadOnlyList<string> SplitTags(string? tags) => VaultTags.Split(tags);

    public Task<IReadOnlyList<AttachmentInfo>> AttachmentsAsync(Guid id, CancellationToken token = default) =>
        Run(() => RequireVault().Attachments(id), token);

    public Task<byte[]> PreviewAttachmentAsync(Guid id, string name, CancellationToken token = default) =>
        Run(() => RequireVault().PreviewAttachment(id, name), token);

    public Task RenameAttachmentAsync(Guid id, string name, string next, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).RenameAttachment(id, name, next); return true; }, token);

    public Task ReplaceAttachmentAsync(Guid id, string name, string source, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).AddAttachment(id, source, name); return true; }, token);

    public Task RemoveAttachmentAsync(Guid id, string name, CancellationToken token = default) =>
        Run(() => { RequireMutableVault(token).RemoveAttachment(id, name); return true; }, token);

    public Task<IReadOnlyList<RevisionValue>> CompareRevisionAsync(Guid id, int index, CancellationToken token = default) =>
        Run(() => RequireVault().CompareRevision(id, index), token);

    public Task<string> RevealRevisionValueAsync(Guid id, int index, string name, bool historical, CancellationToken token = default) =>
        Run(() => RequireVault().RevealRevisionValue(id, index, name, historical), token);

    public Task<IReadOnlyList<EntryRevision>> RevisionDetailsAsync(Guid id, CancellationToken token = default) =>
        Run(() => RequireVault().RevisionDetails(id), token);

    public Task<IReadOnlyList<PasswordHealth>> HealthAsync(CancellationToken cancellationToken = default) =>
        Run(() => RequireVault().Health(cancellationToken), cancellationToken);

    public Task SetHealthReviewedAsync(Guid id, bool reviewed, CancellationToken cancellationToken = default) =>
        Run(() => { RequireMutableVault(cancellationToken).SetHealthReviewed(id, reviewed); return true; }, cancellationToken);

    public Task<LocalSynchronizationState> InspectLocalSynchronizationAsync(string? endpoint,
        CancellationToken cancellationToken = default) => Run(() =>
    {
        var vault = RequireVault();
        if (string.IsNullOrWhiteSpace(endpoint)) return LocalSynchronizationState.Unconfigured;
        return TwoInputSync.Inspect(vault, VaultSync.ParseResource(endpoint), managedAccess?.Profile.WebDavUser);
    }, cancellationToken);

    public async ValueTask DisposeAsync()
    {
        CancelPlaintextExport();
        CancelOpening();
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (disposed) return;
            SaveAndLock(CancellationToken.None);
            disposed = true;
        }
        finally { gate.Release(); }
    }

    private static bool LegacyPublicationPending(VerifiedBaseline old)
    {
        var path = Path.Combine(old.DirectoryPath, "publication.json");
        if (!File.Exists(path))
            return false;
        try
        {
            var record = VerifiedBaseline.ReadRecord<PublicationRecord>(path);
            return record is null || record.Phase is not ("aborted" or "baseline_committed");
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { return true; }
    }

    private void SaveBeforeSwitch(CancellationToken cancellationToken)
    {
        if (active is { HasUnsavedChanges: true, ReadOnlyView: false } current)
        {
            if (managedAccess is not null)
                throw new PilotFailure("uncommitted_revision", "Finish the current edit or lock before switching vaults.");
            var recovery = current.Recovery();
            using var held = recovery.Lock();
            current.Save(beforeSave: current.WrapsActiveFile ? null : before => recovery.Preserve(before, "before_switch"), ct: cancellationToken);
        }
    }

    private VaultSummary OpenOrCreate(string path, string? createName, string password, string? keyFile, bool usePassword,
        CancellationToken cancellationToken, KdbxSettings? settings = null, Action<KdbxDocument>? seed = null, SessionRestrictions? restrictions = null)
    {
        SaveBeforeSwitch(cancellationToken);
        var key = ReadCredentials(password, keyFile, usePassword, cancellationToken);
        try
        {
            var opened = createName is null ? Vault.Open(path, key, cancellationToken) : Vault.Create(path, createName, key, cancellationToken, settings, seed);
            try
            {
                if (protectLocalArtifacts) ManagedVaults.Default.UseForLocalArtifacts(opened, cancellationToken);
                return AdoptOpened(opened, createName is null ? cancellationToken : CancellationToken.None, restrictions ?? SessionRestrictions.None);
            }
            catch { opened.Dispose(); throw; }
        }
        catch { key.Dispose(); throw; }
    }

    /// <summary>Tests only: called at the latest moment at which an opening can still be cancelled.</summary>
    internal Action<Vault>? BeforeAdopt { get; set; }

    // The only place where an opened vault becomes the active one. The caller still owns it when this throws.
    private VaultSummary AdoptOpened(Vault opened, CancellationToken token, SessionRestrictions restrictions, VaultProfile? profile = null,
        string? openOperation = null)
    {
        BeforeAdopt?.Invoke(opened);
        token.ThrowIfCancellationRequested();
        EndGroupCopies();
        active?.Dispose();
        active = opened;
        ApplyRestrictions(opened, restrictions);
        localIntegrityBlocked = false;
        retiredBackupView = false;
        managedAccess = profile?.Endpoint is null ? null : new(profile) { OpenOperation = openOperation };
        latestReview = null;
        return new(opened.Name, opened.Path, opened.Document.Identity, opened.CanEdit);
    }

    private static KdbxKey ReadCredentials(string password, string? keyFile, bool usePassword, CancellationToken cancellationToken)
    {
        var fileData = keyFile is null ? null : ReadKeyFile(keyFile, cancellationToken);
        try { return KdbxKey.Create(password.AsSpan(), usePassword, fileData); }
        finally { if (fileData is not null) CryptographicOperations.ZeroMemory(fileData); }
    }

    private static byte[] ReadKeyFile(string path, CancellationToken token)
    {
        using var stream = File.OpenRead(Path.GetFullPath(path));
        using var limited = new ClearingMemoryStream(KdbxLimits.KeyFileBytes,
            () => new InvalidDataException("The key file is larger than 1 MB."));
        KdbxFile.CopyBounded(stream, limited, token);
        if (limited.Length == 0) throw new PilotFailure("invalid_key_file", "The selected key file is empty.");
        return limited.ToArray();
    }

    private void SaveAndLock(CancellationToken token)
    {
        var vault = active;
        if (vault is null) return;
        try
        {
            // 1.1.8: a read-only session never saves, also not when locking.
            if (vault.HasUnsavedChanges && managedAccess is null && !localIntegrityBlocked && !vault.ReadOnlyView && !vault.SessionReadOnly)
            {
                var recovery = vault.Recovery();
                using var hold = recovery.Lock();
                vault.Save(beforeSave: vault.WrapsActiveFile ? null : before => recovery.Preserve(before, "before_lock"), ct: token);
            }
        }
        finally
        {
            EndGroupCopies();
            vault.Dispose();
            active = null;
            managedAccess = null;
            latestReview = null;
            ClearRestrictions();
        }
    }

    private XElement Find(Guid id) => RequireVault().Document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
    private Vault RequireVault() => active ?? throw new VaultOperationException("vault_locked", "Open or unlock a vault.");

    private async Task<T> Run<T>(Func<T> function, CancellationToken token)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return await Task.Run(function, token).ConfigureAwait(false);
        }
        catch (KdbxCompatibilityException error) { throw new VaultOperationException("kdbx_compatibility", error.Message); }
        catch (Exception error) when (error is not (OperationCanceledException or VaultOperationException))
        {
            var failure = PilotOperation.Describe(error, token);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
        finally { gate.Release(); }
    }

    // 1.1.6 (Product Owner decision): the entries whose icon is recorded for their own current website, in one pass.
    private static HashSet<Guid> RecordedIcons(Vault vault) => vault.Document.RootGroup.Descendants("Entry")
        .Where(entry => entry.Parent?.Name == "Group" && Reconciler.IconSourceValid(entry, Vault.IconSourceValue(entry)))
        .Select(KdbxDocument.Id).ToHashSet();

    private static VaultEntry Summary(KdbxEntryInfo e) => new(e.Id, e.GroupId, e.Title, e.UserName, e.Website, e.Tags, e.Created, e.Modified, e.StandardIcon, e.CustomIcon);
}
