using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: Diagnostics and logging settings and log export.
public sealed partial class MainWindow
{
    private static void RecordWorkspaceFailure(string operation, Exception error)
    {
        if (Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal)) return;
        var reason = error switch
        {
            UnauthorizedAccessException => "denied",
            FileNotFoundException => "missing_file",
            IOException => "io",
            ArgumentException => "invalid_input",
            System.Security.Cryptography.CryptographicException => "credential_storage",
            _ => "unexpected"
        };
        VaultDiagnostics.RecordWorkspaceFailure(operation, reason);
    }

    private StackPanel RuntimeLoggingControls()
    {
        var level = new ComboBox { Header = "Logging level", ItemsSource = Enum.GetNames<DiagnosticLevel>(),
            SelectedIndex = (int)VaultDiagnostics.EffectiveLevel };
        var effective = SupportingText(RuntimeLoggingStatus());
        static string RuntimeLoggingStatus() => $"Effective level · {VaultDiagnostics.EffectiveLevel}" +
            (VaultDiagnostics.HasWriteFailure ? ". The diagnostic log is unavailable." : "");
        level.SelectionChanged += (_, _) =>
        {
            if (level.SelectedIndex < 0 || (DiagnosticLevel)level.SelectedIndex == VaultDiagnostics.EffectiveLevel) return;
            try
            {
                var updated = preferences with { Logging = (DiagnosticLevel)level.SelectedIndex };
                profileStore.SavePreferences(updated);
                preferences = updated;
                VaultDiagnostics.Configure(updated.Logging, updated.LogRetentionDays);
                if (!Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal))
                    VaultDiagnostics.RecordConfigurationChange();
                effective.Text = RuntimeLoggingStatus();
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                level.SelectedIndex = (int)VaultDiagnostics.EffectiveLevel;
                effective.Text = $"Effective level · {VaultDiagnostics.EffectiveLevel}. Windows could not save the selected level.";
            }
        };
        var panel = Panel();
        panel.Children.Add(level);
        panel.Children.Add(effective);
        return panel;
    }

    private static string DiagnosticStorageSummary()
    {
        var usage = VaultDiagnostics.Storage();
        var oldest = usage.Oldest is { } date ? date.ToLocalTime().ToString("g") : "No saved logs";
        return $"{usage.Bytes / 1_000_000d:N2} MB of 250 MB used · Oldest available: {oldest}" +
            (usage.LimitedByStorage ? "\nThe storage limit shortened the available history." : "");
    }

    /// <summary>
    /// Diagnostics cards shared by Application Settings and the Diagnostics screen. Copy, export and clear run in place and
    /// report progress and the result in the status bar below the cards; the screen stays open.
    /// </summary>
    private StackPanel DiagnosticsTools(NumberBox? retention)
    {
        var storage = SupportingText(DiagnosticStorageSummary());
        var status = new InfoBar { IsClosable = true, IsOpen = false };
        var openLogs = IconAction("Open logs folder", "\uE838");
        var clearLogs = IconAction("Clear logs", "\uE74D");
        var copySession = IconAction("Copy current session", "\uE8C8");
        var copyAll = IconAction("Copy all retained logs", "\uE8C8");
        var exportSession = IconAction("Export current session", "\uEDE1");
        var exportAll = IconAction("Export all retained logs", "\uEDE1");
        var actions = new[] { clearLogs, copySession, copyAll, exportSession, exportAll };

        async Task Run(string working, Func<Task<(string Title, string Message, string? Folder)?>> work)
        {
            foreach (var action in actions) action.IsEnabled = false;
            status.ActionButton = null;
            status.Severity = InfoBarSeverity.Informational;
            status.Title = working;
            status.Message = "";
            status.Content = new ProgressBar { IsIndeterminate = true, Margin = new Microsoft.UI.Xaml.Thickness(0, 0, 0, 8) };
            status.IsOpen = true;
            status.UpdateLayout();
            status.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false });
            try
            {
                if (await work() is not { } done || lockRequested || closing) { status.IsOpen = false; return; }
                status.Content = null;
                status.Severity = InfoBarSeverity.Success;
                status.Title = done.Title;
                status.Message = done.Message;
                if (done.Folder is { } folder)
                {
                    var open = IconAction("Open folder", "\uE838");
                    open.Click += (_, _) => OpenDirectory(folder);
                    status.ActionButton = open;
                }
                status.UpdateLayout();
                status.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false });
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                status.Content = null;
                status.Severity = InfoBarSeverity.Error;
                status.Title = "That did not finish";
                status.Message = error is InvalidOperationException ? "The clipboard is unavailable. Try again." :
                    "Sparta could not read or write the diagnostic records. Check the folder and try again.";
            }
            catch (OperationCanceledException) { status.IsOpen = false; }
            finally
            {
                foreach (var action in actions) action.IsEnabled = true;
                storage.Text = DiagnosticStorageSummary();
            }
        }
        string Size(int characters) => characters < 1024 ? $"{characters:N0} characters" : $"{characters / 1024d:N0} KB";
        Task Copy(bool session) => Run(session ? "Copying current session diagnostics…" : "Copying all retained diagnostics…", async () =>
        {
            var text = await DiagnosticText(session);
            if (lockRequested || closing) return null;
            CopySecret(text);
            return ("Copied to the clipboard", $"{(session ? "Current session" : "All retained")} diagnostics, {Size(text.Length)}. " +
                $"Sparta clears its clipboard content after {preferences.ClipboardSeconds} seconds.", null);
        });
        Task Export(bool session) => Run(session ? "Exporting current session diagnostics…" : "Exporting all retained diagnostics…", async () =>
        {
            if (await ExportDiagnostics(session) is not { } path) return null;
            return ("Diagnostics exported", $"{Path.GetFileName(path)} ({new FileInfo(path).Length / 1024d:N0} KB) in {Path.GetDirectoryName(path)}",
                Path.GetDirectoryName(path));
        });
        openLogs.Click += (_, _) =>
        {
            Directory.CreateDirectory(VaultSession.LogsDirectory);
            OpenDirectory(VaultSession.LogsDirectory);
        };
        clearLogs.Click += async (_, _) => await Run("Clearing logs…", async () =>
        {
            if (await Show("Clear diagnostic logs", "Remove saved diagnostic records from this computer?", "Clear logs") != ContentDialogResult.Primary)
                return null;
            await Task.Run(VaultDiagnostics.Clear, shutdown.Token);
            return ("Logs cleared", "Saved diagnostic records were removed from this computer.", null);
        });
        copySession.Click += async (_, _) => await Copy(true);
        copyAll.Click += async (_, _) => await Copy(false);
        exportSession.Click += async (_, _) => await Export(true);
        exportAll.Click += async (_, _) => await Export(false);

        var logging = ScreenSection("Logging", RuntimeLoggingControls());
        if (retention is not null) ((StackPanel)logging.Child).Children.Add(retention);
        ((StackPanel)logging.Child).Children.Add(
            SupportingText("Verbose logging includes sanitized stages, request results and encrypted-hash evidence."));
        var panel = Panel();
        panel.Children.Add(logging);
        panel.Children.Add(ScreenSection("Saved logs", storage, ActionRow(openLogs, clearLogs)));
        panel.Children.Add(ScreenSection("Share with support",
            SupportingText("Copies and exports contain sanitized operation records with build details. Send them only to people you trust with your usage history."),
            ActionRow(copySession, copyAll), ActionRow(exportSession, exportAll)));
        panel.Children.Add(status);
        return panel;
    }

    private async Task LoggingSettings()
    {
        var levels = Enum.GetNames<DiagnosticLevel>();
        var level = new ComboBox { Header = "Logging level", ItemsSource = levels, SelectedIndex = (int)preferences.Logging };
        var retention = new NumberBox { Header = "Retention (days)", Minimum = 1, Maximum = 90, Value = preferences.LogRetentionDays };
        var clear = IconAction("Clear diagnostic logs", "\uE74D");
        clear.Click += (_, _) => CompleteScreen(ContentDialogResult.Secondary);
        var result = await ShowScreen("Diagnostics and logging", "", ScreenSection("Logging", level, retention, SupportingText(DiagnosticStorageSummary()), clear),
            "Apply", () => WholeInRange(retention.Value, 1, 90) ? null : "Enter a whole number from 1 to 90.", level);
        if (lockRequested) return;
        if (result == ContentDialogResult.Secondary)
        {
            if (await Show("Clear diagnostic logs", "Remove saved diagnostic records from this computer?", "Clear logs") == ContentDialogResult.Primary)
                VaultDiagnostics.Clear();
            return;
        }
        if (result != ContentDialogResult.Primary) return;
        var updated = preferences with { Logging = (DiagnosticLevel)level.SelectedIndex, LogRetentionDays = (int)retention.Value };
        profileStore.SavePreferences(updated);
        preferences = updated;
        VaultDiagnostics.Configure(updated.Logging, updated.LogRetentionDays);
    }

}
