using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.8): Export > Apple-compatible CSV and Extended CSV. A CSV file is not encrypted, so the export
// needs the unlocked vault, an explicit acknowledgement, a new file name the user picks (an existing file is never
// replaced, also not one that appears while the user is being reauthenticated) and reauthentication (Windows Hello or the vault's credentials) right before writing. Core builds
// the text in memory and writes it straight to that file; nothing temporary is written and no value is logged. The file
// is never opened by Sparta. KDBX stays the full backup format.
public sealed partial class MainWindow
{
    private async void ExportKdbxFromMenu(object sender, RoutedEventArgs args) => await Execute(ExportKdbxMenu);
    private async void ExportAppleCsvFromMenu(object sender, RoutedEventArgs args) => await Execute(() => ExportCsv(CsvProfile.Apple));
    private async void ExportExtendedCsvFromMenu(object sender, RoutedEventArgs args) => await Execute(() => ExportCsv(CsvProfile.Extended));

    // Packaged check only: the destinations the next CSV export is given and its reauthentication (taken once).
    private (Func<string?> Path, Func<bool> Reauthenticate)? checkCsvExport;
    // The save dialog of a running export; locking closes it.
    private CancellationTokenSource? exportDialog;

    private async Task ExportKdbxMenu()
    {
        if (!model.IsUnlocked) { await Show("Export", "Unlock a vault to export it.", null, null, "Close"); return; }
        await ExportCurrentKdbx();
    }

    /// <summary>
    /// Exports entries to an unencrypted file: options, a summary of what is written and left out, the master password
    /// again, and a new file name. Locking the vault stops it at any point.
    /// </summary>
    private async Task ExportCsv(CsvProfile kind)
    {
        if (!model.IsUnlocked || lockRequested)
        {
            await Show("Export", "Unlock a vault to export it.", null, null, "Close");
            return;
        }
        var title = kind == CsvProfile.Apple ? "Export Apple-compatible CSV" : "Export Extended CSV";
        var groups = model.Groups.Where(group => !group.IsRecycleBin && !group.InRecycleBin)
            .Select(group => new ComboBoxItem { Content = group.ParentId is null ? model.VaultName + " (top level)" : GroupPathLabel(group.Id), Tag = group.Id })
            .ToArray();
        var listed = model.Entries.Select(entry => entry.Id).ToArray();
        var whole = new RadioButton { Content = "Whole vault", GroupName = "csv-scope", IsChecked = true };
        var group = new RadioButton { Content = "Selected group", GroupName = "csv-scope" };
        var withSubgroups = new RadioButton { Content = "Selected group and its subgroups", GroupName = "csv-scope" };
        var shown = new RadioButton { Content = $"Entries in the current list ({Count(listed.Length, "entry", "entries")})", GroupName = "csv-scope",
            IsEnabled = listed.Length > 0 };
        var groupPicker = new ComboBox { Header = "Group", ItemsSource = groups, MinWidth = 320,
            SelectedItem = groups.FirstOrDefault(item => (Guid)item.Tag == model.Group) ?? groups.FirstOrDefault() };
        AutomationProperties.SetName(groupPicker, "Group to export");
        var archived = new CheckBox { Content = "Include archived entries" };
        var totp = new CheckBox { Content = "Include one-time password (TOTP) secrets" };
        var acknowledge = new CheckBox { Content = "I understand that the CSV file is not encrypted and that anyone with the file can read every password in it." };
        var summary = new StackPanel { Spacing = 4 };
        AutomationProperties.SetName(summary, "What the export contains");
        AutomationProperties.SetLiveSetting(summary, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);

        CsvExportRequest Request()
        {
            var scope = group.IsChecked == true ? CsvScope.Group : withSubgroups.IsChecked == true ? CsvScope.GroupAndSubgroups :
                shown.IsChecked == true ? CsvScope.Entries : CsvScope.Vault;
            return new CsvExportRequest(kind, scope, (groupPicker.SelectedItem as ComboBoxItem)?.Tag as Guid?, scope == CsvScope.Entries ? listed : null,
                archived.IsChecked == true, totp.IsChecked == true);
        }

        CsvExportSummary? current = null;
        var generation = 0;
        async Task Describe()
        {
            groupPicker.Visibility = group.IsChecked == true || withSubgroups.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            var run = ++generation;
            CsvExportSummary result;
            try { result = await model.Session.CsvExportSummaryAsync(Request(), shutdown.Token); }
            catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException) { return; }
            if (run != generation) return;
            current = result;
            summary.Children.Clear();
            summary.Children.Add(new TextBlock { Text = $"{Count(result.Entries, "entry", "entries")} will be exported.",
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
            var left = new List<string>();
            if (result.ArchivedLeftOut > 0) left.Add($"{Count(result.ArchivedLeftOut, "archived entry", "archived entries")} (not selected)");
            if (result.TotpLeftOut > 0) left.Add($"one-time password secrets of {Count(result.TotpLeftOut, "entry", "entries")} (not selected)");
            if (result.TotpUnsupported > 0) left.Add($"{Count(result.TotpUnsupported, "one-time password", "one-time passwords")} in a form other apps cannot read");
            if (result.EntriesWithAttachments > 0) left.Add($"attachments of {Count(result.EntriesWithAttachments, "entry", "entries")}");
            if (result.EntriesWithCustomFields > 0) left.Add($"custom fields of {Count(result.EntriesWithCustomFields, "entry", "entries")}");
            if (result.EntriesWithPasskeys > 0) left.Add($"passkeys of {Count(result.EntriesWithPasskeys, "entry", "entries")}");
            if (result.EntriesWithHistory > 0) left.Add($"history of {Count(result.EntriesWithHistory, "entry", "entries")}");
            if (result.EntriesWithMoreTotp > 0) left.Add($"additional one-time passwords of {Count(result.EntriesWithMoreTotp, "entry", "entries")} (one per entry fits)");
            if (result.EntriesWithExpiry > 0) left.Add($"expiry dates of {Count(result.EntriesWithExpiry, "entry", "entries")}");
            if (kind == CsvProfile.Apple && result.EntriesWithGroups > 0) left.Add($"groups of {Count(result.EntriesWithGroups, "entry", "entries")}");
            if (kind == CsvProfile.Apple && result.EntriesWithTags > 0) left.Add($"tags of {Count(result.EntriesWithTags, "entry", "entries")}");
            summary.Children.Add(SupportingText("Not included: the recycle bin, icons, entry templates and vault settings" +
                (left.Count == 0 ? "." : ", and " + string.Join("; ", left) + ".")));
            if (result.FormulaLikeValues > 0)
                summary.Children.Add(SupportingText($"{Count(result.FormulaLikeValues, "value begins", "values begin")} with =, +, -, @ or a tab. Values are written " +
                    "exactly as stored, so a spreadsheet app could treat them as formulas: do not open this file in Excel or another spreadsheet app."));
        }
        foreach (var choice in new[] { whole, group, withSubgroups, shown }) choice.Checked += async (_, _) => await Describe();
        groupPicker.SelectionChanged += async (_, _) => await Describe();
        archived.Checked += async (_, _) => await Describe();
        archived.Unchecked += async (_, _) => await Describe();
        totp.Checked += async (_, _) => await Describe();
        totp.Unchecked += async (_, _) => await Describe();
        await Describe();

        var columns = kind == CsvProfile.Apple
            ? "Columns: Title, URL, Username, Password, Notes, OTPAuth: the format Apple Passwords imports."
            : "Columns: Title, URL, Username, Password, Notes, OTPAuth, Group, Tags, Archived. Sparta recognizes this file when you import it. " +
              "Group is the group path with “/” between levels; Tags are separated by semicolons.";
        var panel = Panel();
        panel.Children.Add(new InfoBar
        {
            IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Error, Title = "A CSV file is not encrypted",
            Message = "Every password, note and selected one-time password secret is written as plain text. Anyone or any app that can read " +
                "the file, a backup of it or a cloud copy can read them. For a backup, use Export > Encrypted KDBX instead."
        });
        panel.Children.Add(ScreenSection("Entries", whole, group, withSubgroups, shown, groupPicker));
        panel.Children.Add(ScreenSection("Options", archived, totp, SupportingText(columns)));
        panel.Children.Add(ScreenSection("Summary", summary));
        panel.Children.Add(ScreenSection("Confirm", acknowledge,
            SupportingText("Next, choose where to save the file. Sparta then asks you to confirm it is you (Windows Hello or the vault's credentials).")));
        string? Validate() =>
            acknowledge.IsChecked != true ? "Confirm that you understand the file is not encrypted." :
            current is null ? "The summary is not ready yet." :
            current.Entries == 0 ? "No entry matches these choices." :
            (group.IsChecked == true || withSubgroups.IsChecked == true) && groupPicker.SelectedItem is null ? "Choose a group." : null;
        if (await ShowScreen(title, model.VaultName, panel, "Choose destination", Validate, whole) != ContentDialogResult.Primary || lockRequested) return;
        var request = Request();

        var check = checkCsvExport;
        checkCsvExport = null;
        var suggested = $"{FileStem(model.VaultName)} {(kind == CsvProfile.Apple ? "Apple CSV" : "Extended CSV")} {DateTime.Now:yyyy-MM-dd}";
        string destination;
        CsvExportSummary written;
        while (true)
        {
            if (await ExportDestination(title, suggested, check?.Path) is not { } chosen || lockRequested) return;
            destination = chosen;
            // Reauthenticated for every attempt, right before writing.
            if (!(check?.Reauthenticate() ?? await ReauthenticateForExport()) || lockRequested) return;
            model.SetStatus("Exporting…");
            try
            {
                written = await model.Session.ExportCsvAsync(request, destination, shutdown.Token);
                break;
            }
            catch (VaultOperationException error) when (error.Code == "export_destination_exists" && !lockRequested)
            {
                // Core refused it: the file appeared after the name was chosen. It was not touched.
                model.SetStatus("Nothing exported");
                if (!await AskOtherExportName(destination)) return;
            }
            catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
            {
                if (!lockRequested) model.Report("Export cancelled", "The incomplete file was removed.", InfoBarSeverity.Warning);
                return;
            }
        }
        if (lockRequested) return;
        model.SetStatus("Exported CSV");
        model.Report("CSV exported", $"{Count(written.Entries, "entry", "entries")} written to {Path.GetFileName(destination)}.", InfoBarSeverity.Success);
        var report = Panel();
        report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "Delete the file when you are done",
            Message = $"{Path.GetFileName(destination)} contains {Count(written.Entries, "entry", "entries")} in plain text. Delete it as soon as you " +
                "have imported it elsewhere, and empty the Recycle Bin. Deleting a file does not reliably erase it from the disk, backups or cloud copies." });
        report.Children.Add(SupportingText(destination));
        if (written.TotpWritten > 0) report.Children.Add(SupportingText($"Includes the one-time password secrets of {Count(written.TotpWritten, "entry", "entries")}."));
        await Show(title, report, close: "Close");

        static string FileStem(string name)
        {
            var safe = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim().TrimEnd('.');
            return safe.Length == 0 ? "Sparta" : safe;
        }
    }

    private Task<ContentDialogResult> OtherExportName(string destination) => Show("Choose another file name",
        $"{Path.GetFileName(destination)} already exists and was not changed. Sparta never replaces a file with a CSV export.",
        "Choose another name", close: "Cancel");

    private async Task<bool> AskOtherExportName(string destination) =>
        await OtherExportName(destination) == ContentDialogResult.Primary && !lockRequested;

    // A new file name on this computer (or a confirmed shared location); null when the user cancels or the vault locks.
    private async Task<string?> ExportDestination(string title, string suggested, Func<string?>? given)
    {
        while (!lockRequested)
        {
            string? destination;
            if (given is not null) destination = given();
            else
            {
                using var closing = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
                exportDialog = closing;
                try
                {
                    destination = await NewFileDialog.PickAsync(WinRT.Interop.WindowNative.GetWindowHandle(this), title, suggested, "CSV file", ".csv", closing.Token);
                }
                finally { exportDialog = null; }
            }
            if (destination is null || lockRequested) return null;
            if (Path.Exists(destination))
            {
                if (!await AskOtherExportName(destination)) return null;
                continue;
            }
            var location = KeyFileSeparation.Locate(destination);
            if (location.Online && await Show("Save the CSV file to a shared or synchronized location?",
                    $"{Path.GetDirectoryName(destination)} is stored with {location.Provider}. A plain-text copy of your passwords would be uploaded " +
                    "there and kept in its version history. Choose a folder on this computer instead, if you can.", "Save there anyway",
                    close: "Cancel") != ContentDialogResult.Primary) return null;
            return destination;
        }
        return null;
    }

    /// <summary>
    /// Confirms it is the vault's owner right before an export: Windows Hello when it is on for this vault, else
    /// (or when Windows Hello is cancelled or unavailable) the vault's master password and key file. Nothing is opened or
    /// changed; the credentials are checked against the open vault and cleared.
    /// </summary>
    private async Task<bool> ReauthenticateForExport(string reason = "Confirm it is you to export a CSV file")
    {
        var stored = profile;
        if (stored is not null && hello.Status(stored.Id).Enrolled)
        {
            try
            {
                switch (await hello.VerifyAsync(model.Session, stored, shutdown.Token))
                {
                    case true: return true;
                    case false: model.Report("Windows Hello did not confirm this vault", "Confirm with the vault's master password and key file.", InfoBarSeverity.Warning); break;
                }
            }
            catch (VaultOperationException error) { model.Report("Windows Hello not available", error.Message, InfoBarSeverity.Warning); }
            if (lockRequested) return false;
        }
        ManagedKeyStatus? keyStatus = null;
        var needsKey = false;
        if (stored is not null)
        {
            keyStatus = ReadManagedKeyStatus(stored.Id);
            if (!keyStatus.Configured) keyStatus = keyStatus with { UsesPassword = stored.UsesMasterPassword };
            needsKey = stored.UsesKeyFile || stored.KeyFilePath is not null || keyStatus.Configured || keyStatus.OriginalRequired;
        }
        var result = await VaultCredentials(stored?.KeyFilePath, model.VaultName, reason,
            managed: keyStatus, routineUnlock: true, requiresKey: needsKey,
            authenticate: async (password, original, usePassword, useManaged, _, token) =>
            {
                if (!await model.Session.VerifyCredentialsAsync(password, original, usePassword, useManaged ? managedKeys : null, stored?.Id, token))
                    throw new VaultOperationException("incorrect_database_credentials", "These credentials do not open this vault.");
            });
        return result is not null && !lockRequested;
    }
}
