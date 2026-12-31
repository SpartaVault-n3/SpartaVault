using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>1.1.9: a vault written by a group export. It is not opened.</summary>
public sealed record GroupExportResult(string Path, GroupCopySummary Copied);
/// <summary>1.1.9: the outcome of importing a vault into a group.</summary>
public sealed record VaultCopyImportResult(Guid Group, GroupCopySummary Copied, IReadOnlyList<ImportedDuplicate> Duplicates, LocalSaveReceipt Save);

// VaultSession, part (1.1.9): a group copied to a new encrypted vault, and an encrypted vault copied into a new group
// (GroupCopy). Both start with a summary; the copy is then made only if its fingerprint still matches, checked in the same
// serialized step. Nothing decrypted is written, and the vault that is read is never changed.
public sealed partial class VaultSession
{
    internal const string AuthenticationRequiredCode = "authentication_required";
    private static readonly long AuthenticationLifetime = (long)TimeSpan.FromMinutes(2).TotalMilliseconds;

    // Lead-DEV requirement 5: when the open vault's credentials (or Windows Hello key) were last confirmed. One export uses it up.
    private long? authenticatedAt;

    // The vault being imported, held only between its summary and the import, and closed by a lock.
    private ImportSource? importSource;

    private sealed record ImportSource(string Path, string Hash, KdbxDocument Model, KdbxKey Key) : IDisposable
    {
        public void Dispose() { Model.Dispose(); Key.Dispose(); }
    }

    // Verification only: called at each step of an export, and in place of the wall clock.
    internal Action<string>? GroupCopyPoint { get; set; }
    internal Func<long> GroupCopyClock { get; set; } = () => Environment.TickCount64;

    private bool Authenticated(bool confirmed)
    {
        authenticatedAt = confirmed ? GroupCopyClock() : null;
        return confirmed;
    }

    private void RequireFreshAuthentication()
    {
        var at = authenticatedAt;
        authenticatedAt = null;
        if (at is not { } confirmed || GroupCopyClock() - confirmed > AuthenticationLifetime)
            throw new PilotFailure(AuthenticationRequiredCode, "Confirm it is you before exporting from this vault.");
    }

    private void EndGroupCopies()
    {
        authenticatedAt = null;
        importSource?.Dispose();
        importSource = null;
    }

    /// <summary>What exporting <paramref name="group"/> to a new vault would copy and leave out. Changes nothing.</summary>
    public Task<GroupCopySummary> GroupExportSummaryAsync(Guid group, bool includeArchived, CancellationToken token = default) =>
        Run(() =>
        {
            using var target = KdbxDocument.Create("Summary");
            using var copy = RequireVault().PrepareGroupExport(group, target, includeArchived, token);
            return copy.Summary;
        }, token);

    /// <summary>
    /// Writes a copy of <paramref name="group"/> as a new, independently encrypted KDBX 4.1 vault. The open vault must have been
    /// authenticated just before (<see cref="VerifyCredentialsAsync"/> or Windows Hello) and stays open and unchanged. The
    /// new vault is encrypted, reopened and compared before it is written; an existing file is never replaced. Locking
    /// cancels it, and then no file is left.
    /// </summary>
    /// <param name="confirmed">The fingerprint of the summary the user confirmed.</param>
    public async Task<GroupExportResult> ExportGroupAsync(Guid group, bool includeArchived, string confirmed, string path, string name,
        string password, string? keyFile, bool usePassword = true, KdbxSettings? settings = null, CancellationToken token = default)
    {
        // Registered before waiting for the session, so a lock requested from now on stops this export.
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, Volatile.Read(ref exportLifetime).Token);
        var stop = linked.Token;
        return await Run(() =>
        {
            var vault = RequireVault();
            var destination = Path.GetFullPath(path);
            if (!destination.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
                throw new PilotFailure("invalid_export_name", "Use a file name that ends in .kdbx.");
            if (usePassword && password.Length == 0)
                throw new ArgumentException("Choose a nonempty master password.");
            var validated = (settings ?? KdbxSettings.Default).ValidateForCreation();
            if (Path.Exists(destination)) throw DestinationExists();
            // The scope first: when it changed, the user is asked again and authenticates for what is then shown.
            using (var probe = KdbxDocument.Create(name, validated))
            using (var check = vault.PrepareGroupExport(group, probe, includeArchived, stop))
                check.RequireConfirmed(confirmed);
            RequireFreshAuthentication();
            if (string.Equals(Path.GetDirectoryName(destination), DefaultVaultDirectory, StringComparison.OrdinalIgnoreCase))
                PrivateDirectory.Ensure(DefaultVaultDirectory);
            var log = new PilotLog(PilotLog.DefaultFolder).Begin();
            GroupCopySummary? written = null;
            var key = ReadCredentials(password, keyFile, usePassword, stop);
            try
            {
                GroupCopyPoint?.Invoke("before_create");
                using var created = Vault.Create(destination, name, key, stop, validated, model =>
                {
                    using var copy = vault.PrepareGroupExport(group, model, includeArchived, stop);
                    copy.RequireConfirmed(confirmed);
                    copy.AddTo(null);
                    written = copy.Summary;
                    GroupCopyPoint?.Invoke("after_copy");
                });
            }
            catch (IOException error) when (error is not PilotFailure && (error.HResult & 0xFFFF) is 80 or 183)
            {
                throw DestinationExists();
            }
            finally { key.Dispose(); }
            log.Write("group_export", ("entries", written!.Entries), ("groups", written.Groups), ("history_left_out", written.HistoryLeftOut),
                ("archived_included", includeArchived), ("references_updated", written.ReferencesUpdated));
            return new GroupExportResult(destination, written);
        }, stop).ConfigureAwait(false);

        static PilotFailure DestinationExists() =>
            new(ExportDestinationExistsCode, "A file with this name already exists. It was not changed. Choose another name.");
    }

    /// <summary>
    /// Opens the vault at <paramref name="path"/> to be copied into <paramref name="destination"/> and describes the import.
    /// The file is read once and never written. It stays open in memory until <see cref="CloseVaultToImportAsync"/>, an
    /// import or a lock; its credentials are not saved.
    /// </summary>
    public Task<GroupCopySummary> OpenVaultToImportAsync(string path, string password, string? keyFile, bool usePassword, Guid destination,
        bool includeArchived, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            importSource?.Dispose();
            importSource = null;
            var file = Path.GetFullPath(path);
            if (string.Equals(file, Path.GetFullPath(vault.Path), StringComparison.OrdinalIgnoreCase))
                throw new PilotFailure("import_open_vault", "This is the vault you have open. Choose another vault.");
            var key = ReadCredentials(password, keyFile, usePassword, token);
            try { importSource = ReadImportSource(file, key, token); }
            catch { key.Dispose(); throw; }
            try { return DescribeImport(vault, destination, includeArchived, token); }
            catch
            {
                // Refused (unknown content, an older format): not kept open.
                importSource.Dispose();
                importSource = null;
                throw;
            }
        }, token);

    /// <summary>The summary again, for other choices or after a change. A file that changed since is read again.</summary>
    public Task<GroupCopySummary> VaultImportSummaryAsync(Guid destination, bool includeArchived, CancellationToken token = default) =>
        Run(() =>
        {
            var vault = RequireMutableVault(token);
            RefreshImportSource(token);
            return DescribeImport(vault, destination, includeArchived, token);
        }, token);

    /// <summary>
    /// Adds a copy of the opened source as one new subgroup of <paramref name="destination"/>: recovery snapshot first, then
    /// the ordinary verified save, all or nothing. Nothing existing is changed.
    /// </summary>
    /// <param name="confirmed">The fingerprint of the summary the user confirmed.</param>
    public async Task<VaultCopyImportResult> ImportVaultAsync(Guid destination, bool includeArchived, string confirmed, CancellationToken token = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, Volatile.Read(ref exportLifetime).Token);
        var stop = linked.Token;
        return await Run(() =>
        {
            var vault = RequireMutableVault(stop);
            RefreshImportSource(stop);
            using var copy = vault.PrepareVaultImport(RequireImportSource().Model, destination, includeArchived, stop);
            var summary = Complete(copy, vault);
            copy.RequireConfirmed(confirmed);
            var (_, _, save) = ImportAtomically(vault, "vault_import", log =>
            {
                vault.ApplyVaultImport(copy, destination);
                ImportFailurePoint?.Invoke("after_copy");
                log.Write("vault_import", ("entries", summary.Entries), ("groups", summary.Groups), ("duplicates", copy.Duplicates.Count),
                    ("history_left_out", summary.HistoryLeftOut), ("archived_included", includeArchived), ("references_updated", summary.ReferencesUpdated));
                return true;
            }, stop);
            importSource?.Dispose();
            importSource = null;
            return new VaultCopyImportResult(KdbxDocument.Id(copy.Group), summary, copy.Duplicates, save);
        }, stop).ConfigureAwait(false);
    }

    /// <summary>Closes the vault opened for an import and clears its key.</summary>
    public Task CloseVaultToImportAsync() => Run(() =>
    {
        importSource?.Dispose();
        importSource = null;
        return true;
    }, CancellationToken.None);

    private ImportSource RequireImportSource() =>
        importSource ?? throw new PilotFailure("import_source_closed", "The vault to import was closed. Choose it again.");

    private static ImportSource ReadImportSource(string path, KdbxKey key, CancellationToken token)
    {
        var snapshot = Vault.ReadFile(path);
        return new(path, snapshot.Hash, KdbxFile.Open(snapshot.Bytes, key, token), key);
    }

    private void RefreshImportSource(CancellationToken token)
    {
        var held = RequireImportSource();
        if (Vault.ReadFile(held.Path).Hash == held.Hash) return;
        var current = ReadImportSource(held.Path, held.Key, token);
        held.Model.Dispose();
        importSource = current;
    }

    private GroupCopySummary DescribeImport(Vault vault, Guid destination, bool includeArchived, CancellationToken token)
    {
        using var copy = vault.PrepareVaultImport(RequireImportSource().Model, destination, includeArchived, token);
        return Complete(copy, vault);
    }

    private GroupCopySummary Complete(GroupCopy copy, Vault vault) =>
        copy.Summary with { SameVault = RequireImportSource().Model.Identity == vault.Document.Identity };

    /// <summary>
    /// One import into the open vault: an encrypted recovery snapshot first, then <paramref name="change"/> and the verified
    /// local save. If anything fails before that save is committed, the model is put back as it was saved.
    /// </summary>
    private (T Result, string Snapshot, LocalSaveReceipt Save) ImportAtomically<T>(Vault vault, string modification, Func<PilotOperation, T> change,
        CancellationToken token)
    {
        var log = new PilotLog(PilotLog.DefaultFolder).Begin(Guid.NewGuid());
        var recovery = vault.Recovery(log);
        var before = vault.SavedSnapshot();
        using (recovery.Lock()) recovery.Preserve(before, ImportSnapshotRole, relabel: true);
        // Lead Engineering review of 46569d0: any failure before the verified save is committed restores the complete
        // model as saved (a partial import never stays in memory or reaches a later save). Rereading the file is not
        // enough: it may be unreadable at that moment.
        var checkpoint = vault.Checkpoint();
        var keep = false;
        try
        {
            var result = change(log);
            ImportFailurePoint?.Invoke("before_save");
            return (result, before.Hash, Commit(modification, token));
        }
        catch
        {
            if (vault.SavedHash == before.Hash)
            {
                vault.RollBack(checkpoint, before.Hash);
                keep = true;
                log.Write("import_into_vault_rolled_back", ("snapshot_sha256", before.Hash));
            }
            throw;
        }
        finally { if (!keep) checkpoint.Dispose(); }
    }
}
