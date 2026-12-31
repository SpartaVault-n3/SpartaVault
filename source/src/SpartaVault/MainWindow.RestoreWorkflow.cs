using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: restoring a snapshot, including overwriting the WebDAV copy after typed confirmation.
public sealed partial class MainWindow
{
    internal const string OverwriteConfirmationWord = "OVERWRITE";

    private async Task ConfirmAndRestore(RecoveryItem selected)
    {
        var point = new RecoveryRow(selected);
        if (profile is { Endpoint: not null } managed)
        {
            await ConfirmAndRestoreOverWebDav(selected, point, managed);
            return;
        }
        var summary = ScreenSection(point.Title,
            SupportingText($"{model.VaultName} · {selected.LastWriteTime.ToLocalTime():f}"),
            SupportingText("Sparta will preserve the current local copy in Recovery and open the selected version."),
            SupportingText("You can continue working after the restored version opens."));
        if (await Show("Restore this vault version?", summary, "Restore local version") != ContentDialogResult.Primary ||
            lockRequested) return;

        StopAutomaticSync();
        var save = await model.Session.RestoreSnapshotAsync(selected, selected.Hash, shutdown.Token);
        await FinishRestore(save, "Restored local version");
    }

    // Decision D-095-02: restoring a WebDAV vault replaces the server version. The user types a word to confirm, and
    // Sparta first saves a fresh, authenticated copy of the current server version in Recovery.
    private async Task ConfirmAndRestoreOverWebDav(RecoveryItem selected, RecoveryRow point, VaultProfile managed)
    {
        var typed = new TextBox
        {
            Header = $"Type {OverwriteConfirmationWord} to confirm",
            PlaceholderText = OverwriteConfirmationWord,
            MaxLength = 32,
            IsSpellCheckEnabled = false
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(typed, $"Type {OverwriteConfirmationWord} to confirm");
        var summary = ScreenSection(point.Title,
            SupportingText($"{model.VaultName} · {selected.LastWriteTime.ToLocalTime():f}"),
            SupportingText("This replaces the WebDAV version with the selected version, for every device that uses this vault."),
            SupportingText("Before restoring, Sparta downloads the current WebDAV version and keeps it in Recovery as " +
                "\u201cWebDAV copy before restore\u201d, so you can go back to it. Your current local copy is kept in Recovery too."),
            SupportingText("Sync then pauses so you can check the restored version. The WebDAV version is replaced only when you " +
                "select Synchronize. If the server changes before that, Sparta does not overwrite it."),
            SupportingText("A WebDAV connection is needed to save the current WebDAV version first."),
            typed);
        var dialog = new ContentDialog
        {
            XamlRoot = Shell.XamlRoot,
            Title = "Overwrite the WebDAV version?",
            RequestedTheme = Shell.ActualTheme,
            Content = summary,
            CloseButtonText = "Cancel",
            PrimaryButtonText = "Restore and overwrite WebDAV",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false
        };
        DecorateDialogButtons(dialog);
        typed.TextChanged += (_, _) => dialog.IsPrimaryButtonEnabled = ConfirmationTyped(typed.Text);
        if (lockRequested || closing) return;
        activeDialog = dialog;
        ContentDialogResult answer;
        try { answer = await dialog.ShowAsync(); }
        finally { activeDialog = null; }
        if (answer != ContentDialogResult.Primary || !ConfirmationTyped(typed.Text) || lockRequested) return;

        if (await WebDavRequestFor(managed) is not { } request) return;

        StopAutomaticSync();
        RestoreServerCopy copy;
        try
        {
            model.SetStatus("Saving the current WebDAV version in Recovery");
            copy = await model.Session.PrepareRestoreOverwriteAsync(request, openingTransport, shutdown.Token);
        }
        catch (VaultOperationException error)
        {
            model.SetStatus("Restore not started");
            await Show("Restore not started", ScreenSection("Nothing was changed",
                SupportingText("Sparta could not save the current WebDAV version, so it did not restore or overwrite anything."),
                SupportingText(error.Message)));
            QueueAutomaticSync();
            return;
        }
        await model.Session.RestoreSnapshotAsync(selected, selected.Hash, copy, shutdown.Token);
        await FinishRestore(null, RestorePausedStatus);
        ShowRestorePause();
    }

    /// <summary>The saved WebDAV sign-in for <paramref name="managed"/>, or one entered now; null when cancelled.</summary>
    private async Task<SyncRequest?> WebDavRequestFor(VaultProfile managed)
    {
        if (SavedSyncRequest(managed) is { } saved) return saved;
        var password = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
        try
        {
            if (await Show("Sign in to WebDAV", password, "Continue") != ContentDialogResult.Primary || lockRequested) return null;
            return new(managed.Endpoint!, managed.WebDavUser ?? "", password.Password, SyncMode.Intelligent);
        }
        finally { password.Password = ""; }
    }

    internal const string ReplaceLocalLabel = "Replace local with WebDAV";

    // 1.1: the opposite of "Restore over WebDAV". The current WebDAV version becomes the local copy on this device. The
    // server is not changed; the current local copy (with any changes not yet synchronized) and the downloaded WebDAV copy
    // are both kept in Recovery first, so the replacement can be undone from Recovery Center.
    private async Task ConfirmAndReplaceLocalFromWebDav(VaultProfile managed)
    {
        var summary = ScreenSection(model.VaultName ?? "This vault",
            SupportingText("This replaces the local copy on this device with the current WebDAV version. The WebDAV version is not changed."),
            SupportingText("Before replacing, Sparta keeps your current local copy in Recovery as \u201cBefore restore\u201d, including changes " +
                "that were not synchronized yet, so you can go back to it. The downloaded WebDAV version is kept in Recovery too."),
            SupportingText("Sparta downloads the WebDAV version and checks that it opens with this vault\u2019s credentials and is this vault. " +
                "If not, nothing is changed."),
            SupportingText("A WebDAV connection is needed."));
        var dialog = new ContentDialog
        {
            XamlRoot = Shell.XamlRoot,
            Title = "Replace the local copy with the WebDAV version?",
            RequestedTheme = Shell.ActualTheme,
            Content = summary,
            CloseButtonText = "Cancel",
            PrimaryButtonText = "Replace local copy",
            DefaultButton = ContentDialogButton.Close
        };
        DecorateDialogButtons(dialog);
        if (lockRequested || closing) return;
        activeDialog = dialog;
        ContentDialogResult answer;
        try { answer = await dialog.ShowAsync(); }
        finally { activeDialog = null; }
        if (answer != ContentDialogResult.Primary || lockRequested) return;
        if (await WebDavRequestFor(managed) is not { } request) return;

        StopAutomaticSync();
        LocalSaveReceipt save;
        try
        {
            model.SetStatus("Downloading the WebDAV version");
            save = await model.Session.ReplaceLocalWithServerAsync(request, openingTransport, shutdown.Token);
        }
        catch (VaultOperationException error)
        {
            model.SetStatus("Local copy not replaced");
            await Show("Local copy not replaced", ScreenSection("Nothing was changed",
                SupportingText("Sparta could not download and verify the WebDAV version, so the local copy was not replaced."),
                SupportingText(error.Message)));
            QueueAutomaticSync();
            return;
        }
        await FinishRestore(save, "Local copy replaced with the WebDAV version");
        model.Report("Local copy replaced", "The previous local copy is kept in Recovery Center as \u201cBefore restore\u201d.",
            InfoBarSeverity.Success);
    }

    internal static bool ConfirmationTyped(string text) =>
        string.Equals(text.Trim(), OverwriteConfirmationWord, StringComparison.OrdinalIgnoreCase);

    // With no receipt (a restore that replaces the WebDAV version) no sync is queued: it waits for Synchronize.
    private async Task FinishRestore(LocalSaveReceipt? save, string status)
    {
        await ClearOwnedClipboard();
        model.SetDetails(null);
        model.ClearSynchronizationReview();
        model.SetRemoteWritable(await model.Session.CanModifyAsync(shutdown.Token));
        model.SetStatus(status);
        if (save is not null) QueueAutomaticSync(trigger: "restore", save: save);
        else QueueAutomaticSync();
        await RefreshWorkspace();
    }
}
