using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: rescuing a WebDAV vault whose local copy cannot be opened (locked Recovery Center).
public sealed partial class MainWindow
{
    private static bool IsMissingLocalCopy(string path)
    {
        try { File.GetAttributes(path); return false; }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
    }

    /// <summary>1.1.8: the local copy cannot be opened, and the options chosen on Open Vault rule recovery out.</summary>
    private Task<ContentDialogResult> ExplainRestrictedRecovery(VaultProfile selected, SessionRestrictions restrictions)
    {
        var chosen = restrictions is { ReadOnly: true, LocalOnly: true } ? "Open read-only and Open local copy only"
            : restrictions.ReadOnly ? "Open read-only" : "Open local copy only";
        return Show("Recovery needs a normal open", SupportingText(
            $"The local copy of “{selected.Name}” could not be opened. Recovering it replaces the local copy and may download the vault from " +
            $"the WebDAV server, which “{chosen}” does not allow. Nothing was downloaded or changed.\n\nTo recover the vault, open it again " +
            "with both options turned off, then choose Recovery options."), null, null, "Close");
    }

    /// <summary>
    /// 1.2.0 WP1: runs a recovery. Until its copy is installed, a cancel leaves everything as it was and is reported as one. Afterwards the
    /// recovery is a fact: its result is returned and the user is told, also when a lock closes the vault at once.
    /// </summary>
    private async Task<(VaultSummary Opened, bool Late)> Recovering(Func<CancellationToken, Task<VaultSummary>> recover, CancellationToken token, string title)
    {
        var late = false;
        var opened = await Opening(async stop =>
        {
            var done = await recover(stop);
            late = stop.IsCancellationRequested;
            return done;
        }, token, keepResult: true);
        if (lockRequested) lockedNotice = (title, "It was already installed on this computer when the vault was locked. Unlock the vault to use it.");
        return (opened, late);
    }

    private void ReportLateCancel(string title) => model.Report(title,
        "It was already installed on this computer when you cancelled, so the vault was opened. The previous encrypted file, if there was one, is kept.",
        InfoBarSeverity.Warning);

    private async Task<bool> DownloadMissingLocalCopy(VaultProfile selected)
    {
        var user = selected.WebDavUser ?? "";
        var request = SavedSyncRequest(selected);
        if (request is null)
        {
            var password = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
            try
            {
                if (await Show("Download local vault copy", password, "Download") != ContentDialogResult.Primary || lockRequested)
                    return false;
                request = new(selected.Endpoint!, user, password.Password, SyncMode.Intelligent);
            }
            finally { password.Password = ""; }
        }

        var download = await Opening(stop => model.Session.DownloadRemoteAsync(request.Endpoint, user, request.Password, stop),
            shutdown.Token, "Downloading your vault…", discard: () => Task.CompletedTask);
        var keyStatus = ReadManagedKeyStatus(selected.Id);
        if (!keyStatus.Configured) keyStatus = keyStatus with { UsesPassword = selected.UsesMasterPassword };
        var needsKey = selected.UsesKeyFile || selected.KeyFilePath is not null || keyStatus.Configured || keyStatus.OriginalRequired;
        VaultSummary? opened = null;
        var late = false;
        var credentials = await VaultCredentials(selected.KeyFilePath, selected.Name, "Authenticate the downloaded WebDAV copy",
            managed: keyStatus, routineUnlock: true, requiresKey: needsKey,
            authenticate: async (password, original, usePassword, useManagedKey, _, token) =>
                (opened, late) = await Recovering(stop => model.Session.RecoverManagedProfileAsync(profileStore, selected, password, original,
                    usePassword, null, download, stop, requireMissing: true, managedKey: useManagedKey ? managedKeys : null), token,
                    "Local copy downloaded"));
        if (credentials is null || opened is null || lockRequested)
        {
            if (opened is not null && !lockRequested) await RequestLock();
            return false;
        }

        var saved = profileStore.List().Single(item => item.Id == selected.Id);
        await ShowOpenedVault(opened, saved, refreshOnOpen: false);
        if (lockRequested) return false;
        sessionSyncCredentials = request;
        model.SetStatus("Downloaded and authenticated the local vault copy");
        if (late) ReportLateCancel("Local copy downloaded");
        await UpdateProfileStatus(saved: true, verified: false, model.SyncStatus);
        QueueAutomaticSync();
        return true;
    }

    // With chosen set (from Settings > Recovery copies), the source picker is skipped: chosen.Copy null means the current
    // WebDAV copy, otherwise that retained encrypted copy.
    private async Task<bool> RecoverManagedProfileScreen(VaultProfile selected, (RecoveryItem? Copy, bool Picked) chosen = default)
    {
        if (selected.Endpoint is not { } endpointAddress) return false;
        RemoteVaultDownload? download = null;
        RecoveryItem? historical = chosen.Copy;
        if (!chosen.Picked)
        {
            var versions = await model.Session.ManagedRecoveryVersionsAsync(selected, shutdown.Token);
            var source = new ComboBox { Header = "Encrypted recovery source",
                ItemsSource = versions.Select(item => item.Label).Prepend("Download current WebDAV copy").ToArray() };
            var panel = ScreenSection("Managed vault recovery", SupportingText(
                "Authenticate the chosen copy before making it active. Pending local edits may be absent from this copy. The previous encrypted file and synchronization evidence are retained."), source);
            if (await ShowScreen("Recover local vault", selected.Name, panel, "Continue",
                    () => source.SelectedIndex < 0 ? "Select a recovery source." : null, source) != ContentDialogResult.Primary || lockRequested)
                return false;
            if (source.SelectedIndex > 0) historical = versions[source.SelectedIndex - 1];
        }
        if (historical is null)
        {
            var password = profileStore.ReadWebDavPassword(selected);
            if (password is null)
            {
                var input = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
                try
                {
                    if (await Show("Authorize WebDAV download", input, "Download") != ContentDialogResult.Primary || lockRequested)
                        return false;
                    password = input.Password;
                }
                finally { input.Password = ""; }
            }
            download = await Opening(stop => model.Session.DownloadRemoteAsync(endpointAddress, selected.WebDavUser ?? "", password, stop),
                shutdown.Token, "Downloading your vault…", discard: () => Task.CompletedTask);
        }

        VaultSummary? opened = null;
        var late = false;
        var keyStatus = ReadManagedKeyStatus(selected.Id);
        var needsKey = selected.UsesKeyFile || selected.KeyFilePath is not null || keyStatus.Configured || keyStatus.OriginalRequired;
        var result = await VaultCredentials(vaultName: selected.Name, provider: "Authenticate the selected encrypted recovery copy",
            managed: new(false, needsKey, keyStatus.Configured ? keyStatus.UsesPassword : selected.UsesMasterPassword),
            authenticate: async (password, original, usePassword, _, _, token) =>
                (opened, late) = await Recovering(stop => model.Session.RecoverManagedProfileAsync(profileStore, selected, password, original,
                    usePassword, historical, download, stop), token, "Recovery completed"),
            routineUnlock: true, requiresKey: needsKey);
        if (result is null || opened is null || lockRequested)
        {
            if (opened is not null && !lockRequested) await RequestLock();
            return false;
        }
        await ShowOpenedVault(opened, selected, refreshOnOpen: false);
        model.SetStatus("Recovery review required before synchronization");
        if (late) ReportLateCancel("Recovery completed");
        return true;
    }

    // Recovery Center with no vault unlocked: the retained encrypted copies of every remembered WebDAV vault, and the
    // current WebDAV copy. The chosen one is authenticated and becomes the active local copy (RecoverManagedProfileScreen),
    // for when the local copy cannot be opened.
    private async Task LockedRecoveryCenter()
    {
        var vaults = profileStore.List().Where(item => item is { ManagedVaultDirectory: not null, Endpoint: not null })
            .OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
        if (vaults.Length == 0)
        {
            await ShowScreen("Recovery Center", "", ScreenSection("Nothing to recover while locked",
                SupportingText("Unlock a vault to see its snapshots. With no vault unlocked, Recovery Center can rescue remembered " +
                    "WebDAV vaults, and none are remembered on this computer.")), backLabel: "Close");
            return;
        }
        var list = new ListView { SelectionMode = ListViewSelectionMode.Single, MaxHeight = 420 };
        AutomationProperties.SetName(list, "Recovery copies");
        foreach (var vault in vaults)
        {
            IReadOnlyList<RecoveryItem> copies;
            try { copies = await model.Session.ManagedRecoveryVersionsAsync(vault, shutdown.Token); }
            catch (Exception error) when (error is VaultOperationException or IOException or UnauthorizedAccessException) { copies = []; }
            void Add(RecoveryItem? copy, string detail)
            {
                var text = new StackPanel { Spacing = 2, Children =
                {
                    new TextBlock { Text = vault.Name, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap },
                    SupportingText(detail)
                } };
                var row = new ListViewItem { Content = text, Tag = (vault, copy), Padding = new Thickness(8, 6, 8, 6) };
                AutomationProperties.SetName(row, $"{vault.Name}, {detail}");
                list.Items.Add(row);
            }
            Add(null, "Download the current WebDAV copy");
            foreach (var copy in copies.OrderByDescending(item => item.LastWriteTime).Take(VaultRetention))
                Add(copy, $"{copy.LastWriteTime.ToLocalTime():g} · {new RecoveryRow(copy).Title} · {copy.EncryptedBytes:N0} bytes");
        }
        list.SelectedIndex = 0;
        var recover = IconAction("Unlock selected copy", "\uE785", primary: true);
        (VaultProfile Vault, RecoveryItem? Copy)? pick = null;
        string? Choose()
        {
            if ((list.SelectedItem as ListViewItem)?.Tag is not ValueTuple<VaultProfile, RecoveryItem?> chosen) return "Select a copy.";
            pick = chosen;
            return null;
        }
        if (await ShowScreen("Recovery Center", "Rescue a remembered WebDAV vault when its local copy cannot be opened.",
                ScreenSection("Encrypted copies on this computer", SupportingText(
                    "The five newest copies of each remembered WebDAV vault, and its current WebDAV copy. Unlock a vault to compare " +
                    "and restore its snapshots instead."), list,
                    SupportingText("The chosen copy is authenticated before it becomes the active local vault. Edits that were never " +
                        "synchronized may be missing from it. The previous encrypted file and synchronization evidence are kept.")),
                "Unlock selected copy", Choose, list, primaryButton: recover, backLabel: "Close") != ContentDialogResult.Primary ||
            pick is not { } selected || lockRequested)
            return;
        await RecoverManagedProfileScreen(selected.Vault, (selected.Copy, true));
    }

    private const int VaultRetention = 5;
}
