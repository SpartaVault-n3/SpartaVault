using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation;
using Sparta.Core;
using Sparta.Import;
using Sparta.Kdbx;

namespace SpartaVault;

// Import from 1Password (1PUX). The export is parsed in memory within Sparta.Import's limits; each new vault is then
// created through Core's verified create path (Argon2 defaults, master password and key file, like Create Vault).
public sealed partial class MainWindow
{
    private async void ImportFromMenu(object sender, RoutedEventArgs args) => await Execute(ImportOnePassword);

    // Packaged check only: the synthetic 1PUX the next import uses instead of the file picker (taken once).
    private string? checkImportSource;

    private async Task ImportOnePassword()
    {
        var picked = checkImportSource;
        checkImportSource = null;
        if ((picked ?? await PickFile(".1pux")) is not { } source || lockRequested) return;
        IReadOnlyList<ImportedVault> vaults;
        try { vaults = await Task.Run(() => OnePux.Read(source, shutdown.Token), shutdown.Token); }
        catch (ImportFormatException error)
        {
            await Show("Cannot import this file", SupportingText(error.Message));
            return;
        }
        try { await ImportOnePasswordScreen(source, vaults); }
        finally { foreach (var vault in vaults) vault.Clear(); }
    }

    private async Task ImportOnePasswordScreen(string source, IReadOnlyList<ImportedVault> vaults)
    {
        var folder = VaultWorkingFolder;
        var choices = new List<(CheckBox Box, ImportedVault Vault)>();
        var list = Panel();
        foreach (var vault in vaults)
        {
            var detail = (vault.Items.Count == 1 ? "1 item" : $"{vault.Items.Count:N0} items") + (vault.Attachments > 0 ? $" · {vault.Attachments:N0} attachments" : "") +
                (vault.ArchivedItems > 0 ? $" · {vault.ArchivedItems:N0} archived" : "") + (vault.Account.Length > 0 ? $" · {vault.Account}" : "");
            var box = new CheckBox { IsChecked = true, Content = new StackPanel { Spacing = 1, Children =
            {
                new TextBlock { Text = vault.Name, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
                SupportingText(detail)
            } } };
            AutomationProperties.SetName(box, $"{vault.Name}, {detail}");
            choices.Add((box, vault));
            list.Children.Add(box);
        }
        // 1.1.6: with a vault open for editing, the items can be added to it instead of creating new vaults.
        // 1.1.7 (Lead Engineering, Product Owner test): this screen runs inside Execute, which marks the app busy, so
        // CanSaveVault (which requires idle) was always false and the option never appeared. The condition is the vault's
        // editability; Validate and ImportIntoOpenVault still require CanEditVault, and ImportIntoAsync refuses unsaved changes.
        var canAdd = model.IsUnlocked && model.CanEditVault && !model.IsEditingEntry && !lockRequested;
        var intoOpen = new RadioButton { Content = $"Add to the open vault “{model.VaultName}”", GroupName = "import-shape", IsChecked = canAdd,
            Visibility = canAdd ? Visibility.Visible : Visibility.Collapsed };
        var perVault = new RadioButton { Content = "One Sparta vault per 1Password vault", GroupName = "import-shape", IsChecked = !canAdd && vaults.Count > 1 };
        var combined = new RadioButton { Content = "One Sparta vault with a group per 1Password vault", GroupName = "import-shape", IsChecked = !canAdd && vaults.Count == 1 };
        var combinedName = new TextBox { Header = "Vault name", Text = vaults.Count == 1 ? vaults[0].Name : "1Password import", MaxLength = 80 };
        var intoGroups = new CheckBox { Content = "Put the items in a new group per 1Password vault", IsChecked = true };
        var intoNote = SupportingText("Existing entries are never changed. Every item is added as a new entry tagged “imported”. An item " +
            "with the same title, username and website as an existing entry is added with “(Imported Duplicate)” after its title, for you " +
            "to review. Sparta keeps an encrypted copy of the vault first, listed in Recovery Center as “Before import”.");
        FrameworkElement? destinationSection = null, authenticationSection = null;
        void Shape()
        {
            var adding = intoOpen.IsChecked == true;
            combinedName.Visibility = combined.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            intoGroups.Visibility = intoNote.Visibility = adding ? Visibility.Visible : Visibility.Collapsed;
            if (destinationSection is not null) destinationSection.Visibility = adding ? Visibility.Collapsed : Visibility.Visible;
            if (authenticationSection is not null) authenticationSection.Visibility = adding ? Visibility.Collapsed : Visibility.Visible;
        }
        intoOpen.Checked += (_, _) => Shape();
        perVault.Checked += (_, _) => Shape();
        combined.Checked += (_, _) => Shape();

        var location = new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap };
        var browse = ScreenAction("Choose vault folder");
        browse.Click += async (_, _) =>
        {
            if (await PickDestinationFolder(folder) is { } chosen && !lockRequested) { folder = chosen; location.Text = chosen; }
        };
        var pass = new PasswordBox { Header = "Master password for the new vaults" };
        var confirm = new PasswordBox { Header = "Confirm master password" };
        string? keyPath = null;
        var keyLabel = new TextBlock { Text = "No key file selected" };
        var selectKey = ScreenAction("Choose key file");
        selectKey.Click += async (_, _) =>
        {
            if (await PickFile("*") is { } selected && !lockRequested) { keyPath = selected; keyLabel.Text = Path.GetFileName(selected); }
        };
        var generateKey = ScreenAction("Generate key file");
        generateKey.Click += async (_, _) =>
        {
            var (generated, failure) = await SaveNewKeyFile(combined.IsChecked == true ? combinedName.Text.Trim() : vaults[0].Name);
            if (lockRequested) return;
            if (failure is not null) keyLabel.Text = failure;
            else if (generated is not null) { keyPath = generated; keyLabel.Text = Path.GetFileName(generated); }
        };
        var remember = new CheckBox { Content = "Remember the new vaults on this device", IsChecked = true };
        var rememberKey = new CheckBox { Content = "Remember the key file location with them" };

        var panel = Panel();
        panel.Children.Add(new InfoBar
        {
            IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "This export is not encrypted",
            Message = $"Anyone with {Path.GetFileName(source)} can read every item in it. After the import, delete the file and empty the Recycle Bin."
        });
        panel.Children.Add(ScreenSection("1Password vaults", list, intoOpen, intoGroups, intoNote, perVault, combined, combinedName));
        panel.Children.Add(destinationSection = ScreenSection("Destination", location, browse, remember, rememberKey));
        panel.Children.Add(authenticationSection = ScreenSection("Authentication", pass, confirm, MasterPasswordStrength(pass, confirm), WithActions(keyLabel, selectKey, generateKey),
            KeySeparationBar(() => folder, () => keyPath, null, location, keyLabel).Bar,
            SupportingText("Each new vault uses this master password and key file, AES-256 and Argon2id. Keep the key file apart from the vaults.")));
        Shape();

        string? Validate()
        {
            if (!choices.Any(choice => choice.Box.IsChecked == true)) return "Select at least one 1Password vault.";
            if (intoOpen.IsChecked == true) return model.CanEditVault ? null : "The open vault cannot be changed now.";
            if (combined.IsChecked == true && !SafeFileName(combinedName.Text.Trim())) return "Enter a vault name Windows can use as a filename.";
            if (pass.Password.Length == 0 || pass.Password != confirm.Password) return "Enter matching master passwords.";
            if (pass.Password.Length > MasterPasswordLimit) return $"Use a master password of at most {MasterPasswordLimit:N0} characters.";
            if (keyPath is null) return "Generate or choose a key file to protect the new vaults.";
            return null;
        }

        string password;
        try
        {
            if (await ShowScreen("Import from 1Password", Path.GetFileName(source), panel, "Import", Validate, pass) != ContentDialogResult.Primary ||
                lockRequested) return;
            password = pass.Password;
        }
        finally { pass.Password = confirm.Password = ""; }

        var selectedVaults = choices.Where(choice => choice.Box.IsChecked == true).Select(choice => choice.Vault).ToArray();
        if (intoOpen.IsChecked == true)
        {
            await ImportIntoOpenVault(source, selectedVaults, intoGroups.IsChecked == true);
            return;
        }
        var plans = combined.IsChecked == true
            ? new[] { (Name: combinedName.Text.Trim(), Content: (IReadOnlyList<ImportedVault>)selectedVaults, Groups: true) }
            : selectedVaults.Select(vault => (Name: FileSafe(vault.Name), Content: (IReadOnlyList<ImportedVault>)[vault], Groups: false)).ToArray();
        var created = new List<(string Name, string Path, int Items)>();
        foreach (var plan in plans)
        {
            if (lockRequested) return;
            var path = Path.Combine(folder, plan.Name + ".kdbx");
            for (var n = 2; File.Exists(path); n++) path = Path.Combine(folder, $"{plan.Name} ({n}).kdbx");
            var summary = await model.Session.CreateImportedAsync(path, Path.GetFileNameWithoutExtension(path), password, keyPath, true,
                plan.Content, plan.Groups, shutdown.Token);
            created.Add((Path.GetFileNameWithoutExtension(path), summary.Path, plan.Content.Sum(vault => vault.Items.Count)));
            model.Attach(summary);
            ChangeProfileAssociation(null);
            if (remember.IsChecked == true)
                ChangeProfileAssociation(profileStore.Save(new(Guid.NewGuid(), Path.GetFileNameWithoutExtension(path), summary.Path, null, null,
                    KeyFilePath: rememberKey.IsChecked == true ? keyPath : null, UsesMasterPassword: true, UsesKeyFile: true)));
        }
        password = "";
        await ClearOwnedClipboard();
        SearchBox.Text = "";
        CollectionList.SelectedIndex = 0;
        RememberVaultFolder(folder);
        await RefreshWorkspace();
        model.Report("1Password import complete", $"{created.Count} encrypted vault(s) created.", InfoBarSeverity.Success);

        var report = Panel();
        report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success, Title = "Import complete",
            Message = "Each vault was written, reopened and verified." });
        foreach (var (name, path, items) in created)
            report.Children.Add(new StackPanel { Spacing = 1, Children =
            {
                new TextBlock { Text = name, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
                SupportingText($"{items:N0} items · {path}")
            } });
        report.Children.Add(SupportingText($"Now delete {Path.GetFileName(source)}: it is not encrypted."));
        await Show("1Password import", report, close: "Close");

        static string FileSafe(string name)
        {
            var safe = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim().TrimEnd('.');
            return SafeFileName(safe) ? safe : "1Password vault";
        }
    }
}
