using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;
using Sparta.Kdbx;

namespace SpartaVault;

// MainWindow, part (1.1.9): the group menu's Export to new vault and Import vault here. Both copy: the group stays in the
// open vault, and the imported file is never changed. Each shows a summary first; Core makes the copy only while that
// summary still holds, and otherwise a new one is shown and has to be confirmed again.
public sealed partial class MainWindow
{
    // Packaged check only: the folder, key file and reauthentication the next group export uses, and the vault the next
    // import reads instead of the file picker (each taken once).
    private (string Folder, string KeyFile, Func<Task<bool>> Reauthenticate)? checkGroupExport;
    private string? checkVaultSource;

    private const string ScopeChanged = "The content changed. The summary now shows what would be copied: check it, then confirm again.";

    /// <summary>The summary of a copy: what is added, what is left out and why. Rewritten in place when it changes.</summary>
    private static void ShowCopySummary(StackPanel panel, GroupCopySummary summary, bool import)
    {
        panel.Children.Clear();
        panel.Children.Add(new TextBlock
        {
            Text = $"{Count(summary.Entries, "entry", "entries")} and {Count(summary.Groups, "subgroup", "subgroups")} will be copied.",
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap
        });
        var with = new List<string>();
        if (summary.Attachments > 0) with.Add(Count(summary.Attachments, "attachment", "attachments"));
        if (summary.HistoryVersions > 0) with.Add(Count(summary.HistoryVersions, "older version of entries", "older versions of entries"));
        if (summary.ReferencesUpdated > 0) with.Add($"{Count(summary.ReferencesUpdated, "reference", "references")} between copied entries, updated to the copies");
        if (with.Count > 0) panel.Children.Add(SupportingText("Including " + string.Join(", ", with) + "."));
        var vault = import ? "The open vault" : "The new vault";
        var size = summary.HistorySizeLimit is { } bytes ? $" and {bytes / 1048576d:0.#} MB" : "";
        panel.Children.Add(SupportingText($"{vault} keeps at most {Count(summary.HistoryLimit, "older version", "older versions")}{size} for each entry. " +
            (summary.HistoryLeftOut == 0 ? "No older version is left out."
                : $"{Count(summary.HistoryLeftOut, "older version is", "older versions are")} left out; the newest are kept.")));
        var left = new List<string>();
        if (summary.Archived > 0 && !summary.ArchivedIncluded) left.Add(Count(summary.Archived, "archived entry", "archived entries") + " (not selected)");
        if (summary.RecycledLeftOut > 0) left.Add($"{Count(summary.RecycledLeftOut, "entry", "entries")} in the recycle bin");
        if (summary.TemplatesLeftOut > 0) left.Add(Count(summary.TemplatesLeftOut, "entry template", "entry templates"));
        if (left.Count > 0) panel.Children.Add(SupportingText("Not copied: " + string.Join(", ", left) + "."));
        // Lead-DEV, December 22, 2026: told before the copy, because the current entries do not show it.
        if (summary.HistoryVersions > 0 || summary.Attachments > 0)
            panel.Children.Add(Warning("Older sensitive information",
                (summary.HistoryVersions > 0 ? "Older versions can hold earlier passwords, notes and other values you have since changed or removed. " : "") +
                (summary.Attachments > 0 ? "Attachments can hold private documents. " : "") +
                $"Anyone who can open {(import ? "this vault" : "the new vault")} can read them."));
        if (summary.EntriesWithOtherReferences > 0)
            panel.Children.Add(Warning("Some references point outside the copy",
                $"{Count(summary.EntriesWithOtherReferences, "entry uses", "entries use")} a value of another entry ({{REF:…}}) that is not in the copy or could match " +
                "several entries. The reference is kept as written and may not work in the copy. The other entry is not copied."));
        if (summary.EntriesWithPasskeys > 0)
            panel.Children.Add(Warning("Passkeys",
                $"The passkey data of {Count(summary.EntriesWithPasskeys, "entry", "entries")} is copied, but Sparta has not verified that a copied passkey can sign in. " +
                "Keep the original."));
        if (import && summary.PossibleDuplicates > 0)
            panel.Children.Add(Warning("Possible duplicates",
                $"{Count(summary.PossibleDuplicates, "entry has", "entries have")} the same title, username and website as an entry of the open vault. " +
                "They are added too, and you can review them afterwards."));
        if (import && summary.SameVault)
            panel.Children.Add(Warning("This is a copy of the open vault", "Its entries are added a second time, in their own group."));

        static InfoBar Warning(string title, string message) =>
            new() { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = title, Message = message };
    }

    private static StackPanel CopySummaryPanel(string name)
    {
        var panel = new StackPanel { Spacing = 6 };
        AutomationProperties.SetName(panel, name);
        AutomationProperties.SetLiveSetting(panel, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        return panel;
    }

    // After the screen has closed: the new summary in a dialog, confirmed again (Lead-DEV requirement 4).
    private async Task<bool> ConfirmChangedCopy(GroupCopySummary summary, bool import)
    {
        var panel = Panel();
        panel.Children.Add(SupportingText("Nothing was copied. The content changed after you confirmed it."));
        var body = CopySummaryPanel("New summary");
        ShowCopySummary(body, summary, import);
        panel.Children.Add(body);
        return await Show("The content changed", panel, import ? "Import" : "Export", close: "Cancel") == ContentDialogResult.Primary && !lockRequested;
    }

    private async Task ExportGroupToVault(GroupDetails group)
    {
        if (!model.IsUnlocked || lockRequested) return;
        var check = checkGroupExport;
        checkGroupExport = null;
        var current = await model.Session.GroupExportSummaryAsync(group.Id, false, shutdown.Token);
        var summary = CopySummaryPanel("What will be copied");
        ShowCopySummary(summary, current, import: false);
        var archived = new CheckBox { Content = $"Include {Count(current.Archived, "archived entry", "archived entries")}",
            Visibility = current.Archived > 0 ? Visibility.Visible : Visibility.Collapsed };
        async Task Describe()
        {
            try { current = await model.Session.GroupExportSummaryAsync(group.Id, archived.IsChecked == true, shutdown.Token); }
            catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException) { return; }
            ShowCopySummary(summary, current, import: false);
        }
        archived.Checked += async (_, _) => await Describe();
        archived.Unchecked += async (_, _) => await Describe();

        var name = new TextBox { Header = "Vault name", Text = SafeVaultName(group.Name), MaxLength = 80 };
        var folder = check?.Folder ?? VaultWorkingFolder;
        var location = new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap };
        var browse = ScreenAction("Choose vault folder");
        browse.Click += async (_, _) =>
        {
            if (await PickDestinationFolder(folder) is { } chosen && !lockRequested) { folder = chosen; location.Text = chosen; }
        };
        var pass = new PasswordBox { Header = "Master password for the new vault" };
        var confirm = new PasswordBox { Header = "Confirm master password" };
        var keyPath = check?.KeyFile;
        var keyLabel = new TextBlock { Text = keyPath is null ? "No key file selected" : Path.GetFileName(keyPath) };
        var selectKey = ScreenAction("Choose key file");
        selectKey.Click += async (_, _) =>
        {
            if (await PickFile("*") is { } selected && !lockRequested) { keyPath = selected; keyLabel.Text = Path.GetFileName(selected); }
        };
        var generateKey = ScreenAction("Generate key file");
        generateKey.Click += async (_, _) =>
        {
            var (generated, failure) = await SaveNewKeyFile(name.Text.Trim());
            if (lockRequested) return;
            if (failure is not null) keyLabel.Text = failure;
            else if (generated is not null) { keyPath = generated; keyLabel.Text = Path.GetFileName(generated); }
        };
        var cipher = new ComboBox { Header = "Encryption", ItemsSource = new[] { "AES-256", "ChaCha20" }, SelectedIndex = 0 };
        var derivation = new ComboBox { Header = "Key derivation", ItemsSource = new[] { "Argon2id", "Argon2d" }, SelectedIndex = 0 };
        var remember = new CheckBox { Content = "Remember the new vault on this device", IsChecked = true };
        var rememberKey = new CheckBox { Content = "Remember the key file location with it" };
        remember.Unchecked += (_, _) => { rememberKey.IsChecked = false; rememberKey.IsEnabled = false; };
        remember.Checked += (_, _) => rememberKey.IsEnabled = true;

        var panel = Panel();
        panel.Children.Add(new InfoBar
        {
            IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Informational, Title = "This makes a copy",
            Message = $"The entries also stay in “{model.VaultName}” until you remove them there. The new vault is a separate encrypted file: later changes in one " +
                "do not reach the other."
        });
        panel.Children.Add(ScreenSection("What will be copied", archived, summary));
        panel.Children.Add(ScreenSection("New vault", name, location, browse, remember));
        panel.Children.Add(ScreenSection("Authentication",
            SupportingText("The new vault has its own master password and key file. Do not reuse those of the open vault: anyone who can open the new vault can read every copied entry."),
            pass, confirm, MasterPasswordStrength(pass, confirm), WithActions(keyLabel, selectKey, generateKey),
            KeySeparationBar(() => folder, () => keyPath, null, location, keyLabel).Bar, rememberKey));
        panel.Children.Add(ScreenSection("Encryption", ActionRow(cipher, derivation),
            SupportingText("Next, Sparta asks you to confirm it is you (Windows Hello or the open vault's credentials).")));

        string Destination() => Path.Combine(folder, name.Text.Trim() + ".kdbx");
        string? Validate() =>
            current.Entries == 0 ? "There is no entry to copy with these choices." :
            !SafeFileName(name.Text.Trim()) ? "Enter a vault name Windows can use as a filename." :
            Path.Exists(Destination()) ? $"{Path.GetFileName(Destination())} already exists in this folder and is never replaced. Choose another name or folder." :
            pass.Password.Length == 0 || pass.Password != confirm.Password ? "Enter matching master passwords." :
            pass.Password.Length > MasterPasswordLimit ? $"Use a master password of at most {MasterPasswordLimit:N0} characters." :
            keyPath is null ? "Generate or choose a key file to protect the new vault." : null;
        // Requirement 4: a synchronization can change the group while this screen is open.
        async Task<string?> StillCurrent(CancellationToken token)
        {
            var now = await model.Session.GroupExportSummaryAsync(group.Id, archived.IsChecked == true, token);
            if (now.Fingerprint == current.Fingerprint) return null;
            current = now;
            ShowCopySummary(summary, now, import: false);
            return ScopeChanged;
        }

        string password;
        try
        {
            if (await ShowScreen("Export to new vault", group.Name, panel, "Export", Validate, name, validateAsync: StillCurrent) != ContentDialogResult.Primary ||
                lockRequested) return;
            password = pass.Password;
        }
        finally { pass.Password = confirm.Password = ""; }

        var (title, destination, includeArchived) = (name.Text.Trim(), Destination(), archived.IsChecked == true);
        var settings = KdbxSettings.Default with
        {
            Cipher = cipher.SelectedIndex == 1 ? KdbxCipher.ChaCha20 : KdbxCipher.Aes256,
            Derivation = derivation.SelectedIndex == 1 ? KdbxDerivation.Argon2d : KdbxDerivation.Argon2id
        };
        GroupExportResult result;
        var authenticate = true;
        while (true)
        {
            if (authenticate && (!(check is { } given ? await given.Reauthenticate() : await ReauthenticateForExport("Confirm it is you to export this group")) || lockRequested)) return;
            authenticate = false;
            model.SetStatus("Exporting…");
            try
            {
                result = await model.Session.ExportGroupAsync(group.Id, includeArchived, current.Fingerprint, destination, title, password, keyPath, true,
                    settings, shutdown.Token);
                break;
            }
            catch (VaultOperationException error) when (error.Code == "copy_scope_changed" && !lockRequested)
            {
                model.SetStatus("Nothing exported");
                current = await model.Session.GroupExportSummaryAsync(group.Id, includeArchived, shutdown.Token);
                if (!await ConfirmChangedCopy(current, import: false)) return;
            }
            // The confirmation is older than two minutes, for example because the new summary was read first.
            catch (VaultOperationException error) when (error.Code == "authentication_required" && !lockRequested)
            {
                model.SetStatus("Nothing exported");
                authenticate = true;
            }
            catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
            {
                if (!lockRequested) model.Report("Export cancelled", "No file was written.", InfoBarSeverity.Warning);
                return;
            }
            catch
            {
                model.SetStatus("Nothing exported");
                throw;
            }
        }
        password = "";
        if (lockRequested) return;
        var remembered = true;
        if (remember.IsChecked == true)
        {
            try
            {
                profileStore.Save(new(Guid.NewGuid(), title, result.Path, null, null,
                    KeyFilePath: rememberKey.IsChecked == true ? keyPath : null, UsesMasterPassword: true, UsesKeyFile: true));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { remembered = false; }
        }
        model.SetStatus("Exported group");
        var copied = Count(result.Copied.Entries, "entry", "entries");
        model.Report("Group exported", $"{copied} copied to {Path.GetFileName(result.Path)}.", InfoBarSeverity.Success);
        var report = Panel();
        report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success, Title = "Export complete",
            Message = $"{copied} copied to a new encrypted vault. The file was encrypted, reopened and compared before it was saved." });
        report.Children.Add(SupportingText(result.Path));
        report.Children.Add(SupportingText($"The entries are still in “{model.VaultName}”. To move them, open the new vault, check it, and then delete the group here."));
        report.Children.Add(SupportingText("Keep the new vault's master password and key file: without them it cannot be opened."));
        if (!remembered) report.Children.Add(SupportingText("The vault could not be added to the list of vaults. Open it from its file."));
        await Show("Export to new vault", report, close: "Close");

        static string SafeVaultName(string name)
        {
            var safe = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim().TrimEnd('.');
            if (safe.Length > 80) safe = safe[..80].TrimEnd();
            return SafeFileName(safe) ? safe : "New vault";
        }
    }

    private async Task ImportVaultHere(GroupDetails group)
    {
        if (lockRequested || !model.CanEditVault) return;
        var picked = checkVaultSource;
        checkVaultSource = null;
        if ((picked ?? await PickFileOfTypes(".kdbx")) is not { } source || lockRequested) return;
        try
        {
            GroupCopySummary? opened = null;
            var credentials = await VaultCredentials(null, Path.GetFileName(source), "Vault to import. The password and key file are used once and not saved.",
                authenticate: async (password, key, usePassword, _, _, token) =>
                    opened = await Opening(stop => model.Session.OpenVaultToImportAsync(source, password, key, usePassword, group.Id, false, stop), token, "Opening the vault to import…",
                        // Closed below, like every import that does not go on; the open vault stays open.
                        discard: () => Task.CompletedTask));
            if (credentials is null || opened is not { } current || lockRequested) return;

            var summary = CopySummaryPanel("What will be imported");
            ShowCopySummary(summary, current, import: true);
            var archived = new CheckBox { Content = $"Include {Count(current.Archived, "archived entry", "archived entries")}",
                Visibility = current.Archived > 0 ? Visibility.Visible : Visibility.Collapsed };
            async Task Describe()
            {
                try { current = await model.Session.VaultImportSummaryAsync(group.Id, archived.IsChecked == true, shutdown.Token); }
                catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException) { return; }
                ShowCopySummary(summary, current, import: true);
            }
            archived.Checked += async (_, _) => await Describe();
            archived.Unchecked += async (_, _) => await Describe();
            var panel = Panel();
            panel.Children.Add(new InfoBar
            {
                IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Informational, Title = "This makes a copy",
                Message = $"The entries also stay in {Path.GetFileName(source)}, which is not changed. Later changes in one do not reach the other."
            });
            panel.Children.Add(ScreenSection("What will be imported", archived, summary));
            panel.Children.Add(ScreenSection("Destination", new TextBlock { Text = $"New group “{current.GroupName}” in {GroupPathLabel(group.Id)}", TextWrapping = TextWrapping.Wrap },
                SupportingText("Existing entries are not changed. The open vault is copied to Recovery Center (“Before import”) first, and the import is saved as a whole or not at all.")));
            string? Validate() => !model.CanEditVault ? "The open vault cannot be changed now." : current.Entries == 0 ? "There is no entry to copy with these choices." : null;
            async Task<string?> StillCurrent(CancellationToken token)
            {
                var now = await model.Session.VaultImportSummaryAsync(group.Id, archived.IsChecked == true, token);
                if (now.Fingerprint == current.Fingerprint) return null;
                current = now;
                ShowCopySummary(summary, now, import: true);
                return ScopeChanged;
            }
            if (await ShowScreen("Import vault here", Path.GetFileName(source), panel, "Import", Validate, archived.Visibility == Visibility.Visible ? archived : null,
                    validateAsync: StillCurrent) != ContentDialogResult.Primary || lockRequested) return;

            var includeArchived = archived.IsChecked == true;
            VaultCopyImportResult result;
            while (true)
            {
                model.SetStatus("Importing…");
                try
                {
                    result = await model.Session.ImportVaultAsync(group.Id, includeArchived, current.Fingerprint, shutdown.Token);
                    break;
                }
                catch (VaultOperationException error) when (error.Code == "copy_scope_changed" && !lockRequested)
                {
                    model.SetStatus("Nothing imported");
                    current = await model.Session.VaultImportSummaryAsync(group.Id, includeArchived, shutdown.Token);
                    if (!await ConfirmChangedCopy(current, import: true)) return;
                }
                catch (OperationCanceledException) when (lockRequested) { return; }
                catch
                {
                    await ReportImportFailure();
                    throw;
                }
            }
            await FinishImport(result.Save, result.Duplicates);
            await ReportVaultImport(result, source);
        }
        finally { await model.Session.CloseVaultToImportAsync(); }
    }

    private async Task ReportVaultImport(VaultCopyImportResult result, string source)
    {
        var entries = Count(result.Copied.Entries, "entry", "entries");
        model.Report("Vault imported", $"{entries} added in “{result.Copied.GroupName}”.", InfoBarSeverity.Success);
        var review = IconAction("Review duplicates", "\uE8FD", primary: true);
        review.Visibility = result.Duplicates.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        var reviewRequested = false;
        review.Click += (_, _) => { reviewRequested = true; activeDialog?.Hide(); };
        var report = Panel();
        report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success, Title = "Import complete",
            Message = $"{entries} added in the new group “{result.Copied.GroupName}”. The vault was saved and verified in one step; existing entries were not changed." });
        if (result.Duplicates.Count > 0)
            report.Children.Add(SupportingText($"{Count(result.Duplicates.Count, "entry has", "entries have")} the same title, username and website as an entry that was " +
                "already here. Their titles were not changed. Review them now: the list is not kept after you close it."));
        report.Children.Add(SupportingText("The vault as it was before the import is in Recovery Center as “Before import”."));
        report.Children.Add(SupportingText($"The entries are still in {Path.GetFileName(source)} too. Its password and key file were not saved."));
        report.Children.Add(review);
        await Show("Import vault here", report, close: "Close");
        if (reviewRequested && !lockRequested) await ReviewImportDuplicates();
    }
}
