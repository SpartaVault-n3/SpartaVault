namespace Sparta.Core;

// VaultSession, part (1.1.8): group management for the group context menu. Each change is made in memory as a whole (the
// model as it was is restored if any step fails) and the caller then commits it with the ordinary verified local save,
// which discards the change if the save fails. Group and entry UUIDs, fields, protection, attachments, history and tags move
// unchanged with their group.
public sealed partial class VaultSession
{
    public Task<GroupDetails> GroupDetailsAsync(Guid id, CancellationToken token = default) =>
        Run(() =>
        {
            var details = RequireVault().GroupDetails(id);
            // A read-only session offers nothing that changes the vault.
            return Restrictions.ReadOnly || !LocalMutationAvailable
                ? details with { CanAddSubgroup = false, CanRename = false, CanMove = false, CanMoveContents = false, CanDelete = false, CanImportVault = false }
                : details;
        }, token);

    public Task<IReadOnlyList<Guid>> GroupDestinationsAsync(Guid id, bool contents, CancellationToken token = default) =>
        Run(() => RequireVault().GroupDestinations(id, contents), token);

    public Task<Guid> CreateSubgroupAsync(Guid parent, string name, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => vault.AddUserGroup(parent, name)), token);

    public Task RenameUserGroupAsync(Guid id, string name, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => { vault.RenameUserGroup(id, name); return true; }), token);

    public Task UpdateGroupPropertiesAsync(Guid id, string name, string notes, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => { vault.SetGroupProperties(id, name, notes); return true; }), token);

    public Task MoveUserGroupAsync(Guid id, Guid target, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => { vault.MoveUserGroup(id, target); return true; }), token);

    /// <summary>Moves what the group holds into <paramref name="target"/> and keeps the group. Returns the items moved.</summary>
    public Task<int> MoveGroupContentsAsync(Guid source, Guid target, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => vault.MoveGroupContents(source, target, count => GroupFailurePoint?.Invoke($"after_item_{count}"))), token);

    /// <summary>Failure injection for the verification checks only ("after_item_N").</summary>
    internal Action<string>? GroupFailurePoint { get; set; }

    /// <summary>With the recycle bin on, the group and everything in it move to the bin. With it off, only an empty group
    /// is deleted permanently (with <paramref name="permanent"/>); a group with contents is refused with an explanation.</summary>
    public Task DeleteUserGroupAsync(Guid id, bool permanent, CancellationToken token = default) =>
        Run(() => Atomic(token, vault => { vault.DeleteUserGroup(id, permanent); return true; }), token);

    // Group changes start from the saved model, so a failure part-way through puts that model back as it was.
    private T Atomic<T>(CancellationToken token, Func<Vault, T> change)
    {
        var vault = RequireMutableVault(token);
        var checkpoint = vault.ModelCheckpoint();
        var keep = false;
        try { return change(vault); }
        catch
        {
            vault.RestoreModel(checkpoint);
            keep = true;
            throw;
        }
        finally { if (!keep) checkpoint.Model.Dispose(); }
    }
}

// VaultSession, part (1.1.8): CSV import report and plaintext CSV export.
public sealed partial class VaultSession
{
    /// <summary>How many items carry a TOTP value Sparta cannot generate codes from (imported unchanged, reported).</summary>
    public static int UnsupportedOneTimePasswords(IEnumerable<Sparta.Import.ImportedItem> items) =>
        items.Count(item => item.Otp is { } otp && !OneTimePasswords.IsSupportedOtpValue(otp));

    /// <summary>What an export would write and leave out (counts only), without writing anything.</summary>
    public Task<CsvExportSummary> CsvExportSummaryAsync(CsvExportRequest request, CancellationToken token = default) =>
        Run(() => CsvExport.Build(RequireVault(), request).Summary, token);

    internal const string ExportDestinationExistsCode = "export_destination_exists";
    internal const string ExportDestinationUnprotectedCode = "export_destination_unprotected";

    // Replaced and cancelled as a whole by CancelPlaintextExport, so every running or queued export stops.
    private CancellationTokenSource exportLifetime = new();

    // Verification only: called with the offset before each block is written.
    internal Action<int>? ExportWritePoint { get; set; }

    // Verification only: stands in for Windows marking (true) or unmarking (false) the export file for deletion.
    internal Func<Microsoft.Win32.SafeHandles.SafeFileHandle, bool, bool>? ExportDeletionMark { get; set; }

    /// <summary>Stops every running or queued CSV export, group export and vault import at once; an incomplete file is removed
    /// and a partial import discarded. Locking calls this first.</summary>
    public void CancelPlaintextExport() => Interlocked.Exchange(ref exportLifetime, new()).Cancel();

    /// <summary>
    /// Writes the decrypted CSV straight to <paramref name="destination"/> (no temporary or intermediate file). The file
    /// must be new: an existing one, also one that appeared since the user chose the name, is refused and never touched.
    /// A location where Windows cannot guarantee removal of an incomplete file is refused before anything is written.
    /// An incomplete file is removed after a failure or cancellation. Nothing about the values is logged.
    /// </summary>
    public async Task<CsvExportSummary> ExportCsvAsync(CsvExportRequest request, string destination, CancellationToken token = default)
    {
        // Registered before waiting for the session, so a lock requested from now on stops this export.
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, Volatile.Read(ref exportLifetime).Token);
        var stop = linked.Token;
        return await Run(() =>
        {
            // This export used the confirmation; a group export asks again.
            authenticatedAt = null;
            var (text, summary) = CsvExport.Build(RequireVault(), request, stop);
            var bytes = new System.Text.UTF8Encoding(false).GetBytes(text);
            try
            {
                stop.ThrowIfCancellationRequested();
                using (var file = PlaintextExportFile.Create(destination, ExportDeletionMark))
                {
                    const int block = 64 * 1024;
                    for (var offset = 0; offset < bytes.Length; offset += block)
                    {
                        ExportWritePoint?.Invoke(offset);
                        stop.ThrowIfCancellationRequested();
                        file.Write(bytes.AsSpan(offset, Math.Min(block, bytes.Length - offset)));
                    }
                    file.Flush();
                    stop.ThrowIfCancellationRequested();
                    file.Keep();
                }
                var log = new PilotLog(PilotLog.DefaultFolder).Begin();
                log.Write("csv_export", ("profile", request.Profile.ToString()), ("scope", request.Scope.ToString()), ("entries", summary.Entries),
                    ("totp_included", request.IncludeTotp), ("archived_included", request.IncludeArchived));
                return summary;
            }
            finally { Array.Clear(bytes); }
        }, stop).ConfigureAwait(false);
    }
}
