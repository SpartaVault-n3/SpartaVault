using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: changing the master password or key file, and creating new key files.
public sealed partial class MainWindow
{
    /// <summary>
    /// D-095-11 and D-095-12: changes the master password or the key file of the open vault. A WebDAV vault synchronizes
    /// first, is re-encrypted locally and is then published through the ordinary verified synchronization; until that
    /// upload the previous credentials still authenticate the server copy.
    /// </summary>
    private async Task ChangeMasterPassword(VaultProfile stored, bool keyFile = false)
    {
        if (!model.IsUnlocked || profile?.Id != stored.Id || lockRequested) return;
        var webDav = endpoint is { Length: > 0 };
        var what = keyFile ? "key file" : "master password";
        var (pending, hasPrevious) = await model.Session.MasterKeyChangeStateAsync(shutdown.Token);
        if (pending && hasPrevious)
        {
            model.Report("Credential change not on WebDAV yet",
                "Synchronize this vault to upload the change. Until then other devices still use the previous credentials.", InfoBarSeverity.Warning);
            return;
        }
        var finishing = pending;
        var previousKeyFileNeeded = finishing && await model.Session.PendingChangeReplacedKeyFileAsync(shutdown.Token);
        var useManagedKey = stored.UsesKeyFile && ReadManagedKeyStatus(stored.Id).Configured && !previousKeyFileNeeded;
        string? keyPath = stored.UsesKeyFile && !useManagedKey ? stored.KeyFilePath : null;

        var current = new PasswordBox
        {
            Header = finishing ? "Previous master password" : "Current master password", MaxLength = MasterPasswordLimit
        };
        var replacement = new PasswordBox { Header = "New master password", MaxLength = MasterPasswordLimit };
        var confirm = new PasswordBox { Header = "Confirm new master password", MaxLength = MasterPasswordLimit };
        var panel = Panel();

        // The current (or, when finishing, the previous) key file, unless the protected copy supplies it.
        if (stored.UsesKeyFile && !useManagedKey)
        {
            var keyName = new TextBlock { Text = keyPath is null ? "No key file selected" : Path.GetFileName(keyPath) };
            var chooseKey = IconAction("Choose key file", "");
            chooseKey.Click += async (_, _) =>
            {
                if (await PickFile("*") is not { } chosen || lockRequested) return;
                keyPath = chosen;
                keyName.Text = Path.GetFileName(chosen);
            };
            panel.Children.Add(ScreenSection(finishing ? "Previous key file" : "Current key file",
                SupportingText(finishing ? "Select the key file this vault used before the change." : "Select this vault's current key file."),
                keyName, ActionRow(chooseKey)));
        }

        // D-095-12: the new key file, generated (with an editable name) or chosen.
        var generate = new RadioButton { Content = "Generate a new key file", GroupName = "newkey", IsChecked = true };
        var existing = new RadioButton { Content = "Use another existing key file", GroupName = "newkey" };
        var folder = preferences.KeyFileFolder is { } configured && Directory.Exists(configured)
            ? configured : Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        var folderText = new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap };
        var newName = new TextBox { Header = "Key file name", Text = SuggestedKeyFileName(stored.Name), MaxLength = 120 };
        var chooseFolder = IconAction("Choose folder", "");
        chooseFolder.Click += async (_, _) =>
        {
            if (await PickDestinationFolder(folder) is { } chosen && !lockRequested) { folder = chosen; folderText.Text = chosen; }
        };
        string? chosenKey = null;
        var chosenName = new TextBlock { Text = "No key file selected" };
        var chooseNew = IconAction("Choose key file", "");
        chooseNew.Click += async (_, _) =>
        {
            if (await PickFile("*") is not { } chosen || lockRequested) return;
            chosenKey = chosen;
            chosenName.Text = Path.GetFileName(chosen);
        };
        var generatePanel = new StackPanel { Spacing = 8, Children = { Subheading("Save in"), folderText, ActionRow(chooseFolder), newName } };
        var existingPanel = new StackPanel { Spacing = 8, Visibility = Visibility.Collapsed, Children = { chosenName, ActionRow(chooseNew) } };
        void UpdateChoice()
        {
            generatePanel.Visibility = generate.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            existingPanel.Visibility = generate.IsChecked == true ? Visibility.Collapsed : Visibility.Visible;
        }
        generate.Checked += (_, _) => UpdateChoice();
        existing.Checked += (_, _) => UpdateChoice();

        if (finishing)
        {
            panel.Children.Insert(0, ScreenSection("Finish the credential change",
                SupportingText("This vault already uses its new credentials, but the WebDAV copy still uses the previous ones. " +
                    "Enter the previous master password" + (previousKeyFileNeeded ? " and key file" : "") +
                    " once so Sparta can check the server copy and upload the change."), current));
        }
        else if (keyFile)
        {
            panel.Children.Insert(0, ScreenSection("Current master password", current,
                SupportingText("The master password stays the same.")));
            panel.Children.Add(ScreenSection("New key file", generate, existing, generatePanel, existingPanel,
                SupportingText("A generated key file holds 32 random bytes. Any KeePass app accepts it.")));
            panel.Children.Add(new InfoBar
            {
                IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "Keep the new key file safe",
                Message = "After the change only the new key file opens this vault; the current one stops working. Copy the new key file " +
                    "to a safe place away from the vault (another cloud provider, a USB drive or a NAS) before you rely on it. " +
                    (webDav ? "Other devices need the new key file once the upload completes. " : "") +
                    "Recovery copies made earlier keep the key file they were saved with."
            });
        }
        else
        {
            panel.Children.Insert(0, ScreenSection("Master password", current, replacement, confirm, MasterPasswordStrength(replacement, confirm),
                SupportingText($"Use up to {MasterPasswordLimit:N0} characters. The key file, if any, stays the same.")));
            panel.Children.Add(new InfoBar
            {
                IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Informational, Title = "What happens",
                Message = webDav
                    ? "Sparta synchronizes first, re-encrypts this vault with the new password, then uploads it and checks the upload twice. " +
                      "Other devices need the new password from then on. Recovery copies made earlier keep the password they were saved with."
                    : "Sparta re-encrypts this vault with the new password. Recovery copies made earlier keep the password they were saved with."
            });
        }

        string? Validate()
        {
            if (current.Password.Length == 0) return finishing ? "Enter the previous master password." : "Enter the current master password.";
            if (stored.UsesKeyFile && !useManagedKey && keyPath is null)
                return finishing ? "Choose the previous key file." : "Choose this vault's current key file.";
            if (finishing) return null;
            if (keyFile)
            {
                if (generate.IsChecked == true)
                {
                    var name = newName.Text.Trim();
                    if (!SafeFileName(name)) return "Enter a key file name Windows can use.";
                    if (File.Exists(Path.Combine(folder, name))) return "A file with that name already exists in the folder. Choose another name.";
                    if (!Directory.Exists(folder)) return "Choose an existing folder for the new key file.";
                }
                else if (chosenKey is null) return "Choose the new key file.";
                else if (keyPath is not null && Path.GetFullPath(chosenKey).Equals(Path.GetFullPath(keyPath), StringComparison.OrdinalIgnoreCase))
                    return "Choose a key file that differs from the current one.";
                return null;
            }
            if (replacement.Password.Length == 0 || replacement.Password != confirm.Password) return "Enter matching new master passwords.";
            if (replacement.Password.Length > MasterPasswordLimit)
                return $"Use a master password of at most {MasterPasswordLimit:N0} characters.";
            if (replacement.Password == current.Password) return "Choose a new master password that differs from the current one.";
            return null;
        }

        string oldPassword, newPassword;
        try
        {
            var title = finishing ? "Finish credential change" : keyFile ? "Change key file" : "Change master password";
            if (await ShowScreen(title, stored.Name, panel, finishing ? "Continue" : keyFile ? "Change key file" : "Change password",
                Validate, current, backLabel: "Cancel", popup: true) != ContentDialogResult.Primary || lockRequested) return;
            oldPassword = current.Password;
            newPassword = replacement.Password;
        }
        finally { current.Password = replacement.Password = confirm.Password = ""; }

        // The synchronization runs outside Execute: it applies its result only once no user action is running.
        SyncRequest? request = null;
        if (webDav)
        {
            await Execute(async () => request = await GetSyncRequest(SyncMode.Intelligent));
            if (request is null || lockRequested) return;
        }
        if (finishing)
        {
            var accepted = false;
            await Execute(async () =>
            {
                await model.Session.UsePreviousMasterPasswordAsync(oldPassword, keyPath, useManagedKey ? managedKeys : null, stored.Id,
                    shutdown.Token);
                accepted = true;
            });
            if (!accepted || request is null) return;
            await PublishCredentialChange(request, "credentials");
            return;
        }
        if (request is not null)
        {
            await RunRequestedSynchronization(request with { Mode = SyncMode.Intelligent }, "manual");
            if (lockRequested) return;
            if (!SynchronizedNow())
            {
                model.Report(keyFile ? "Key file not changed" : "Master password not changed",
                    $"Sparta changes the {what} only after this vault is in sync with WebDAV. Resolve the synchronization status, then try again.",
                    InfoBarSeverity.Warning);
                return;
            }
        }

        string? newKey = null, generatedKey = null;
        if (keyFile)
        {
            if (generate.IsChecked == true)
            {
                generatedKey = newKey = Path.Combine(folder, newName.Text.Trim());
                var bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
                try
                {
                    using var file = new FileStream(generatedKey, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    file.Write(bytes);
                    file.Flush(flushToDisk: true);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    model.Report("Key file not changed", "Sparta could not create the new key file in that folder.", InfoBarSeverity.Error);
                    return;
                }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
            }
            else newKey = chosenKey;
        }
        var changed = false;
        await Execute(async () =>
        {
            await model.Session.ChangeCredentialsAsync(oldPassword, keyPath, keyFile ? null : newPassword, newKey,
                useManagedKey ? managedKeys : null, stored.Id, shutdown.Token);
            changed = true;
        });
        if (!changed)
        {
            // A generated key file the vault never used is removed, so it cannot be mistaken for the vault's key file.
            if (generatedKey is not null)
                try { File.Delete(generatedKey); } catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            return;
        }
        // 1.1 D1: the wrapped key belonged to the old credentials.
        await RevokeHelloAfterCredentialChange(stored.Id);
        if (keyFile && profileStore.List().SingleOrDefault(item => item.Id == stored.Id) is { } latest)
            ApplyProfileEdit(profileStore.Save(latest with { KeyFilePath = latest.KeyFilePath is null ? null : newKey }), false);
        if (lockRequested) return;
        if (request is null)
        {
            model.Report(keyFile ? "Key file changed" : "Master password changed",
                keyFile ? $"This vault now unlocks with {Path.GetFileName(newKey)}. Keep a copy of it in a safe place."
                    : "This vault now unlocks with the new master password.", InfoBarSeverity.Success);
            return;
        }
        await PublishCredentialChange(request, what);
    }

    /// <summary>
    /// Generates a 32-byte key file where the user chooses in a Save As dialog that suggests "{vault} key {date}.key", so the
    /// name can be edited before anything is written. Never replaces a file that has content (it could be another vault's
    /// key): the result is then an error message instead of a path.
    /// </summary>
    private async Task<(string? Path, string? Error)> SaveNewKeyFile(string vaultName)
    {
        var picker = new Microsoft.Windows.Storage.Pickers.FileSavePicker(AppWindow.Id)
        {
            SuggestedFileName = Path.GetFileNameWithoutExtension(SuggestedKeyFileName(vaultName)),
            DefaultFileExtension = ".key"
        };
        picker.FileTypeChoices.Add("Key file", [".key"]);
        if (preferences.KeyFileFolder is { } folder && Directory.Exists(folder)) picker.SuggestedFolder = folder;
        if ((await picker.PickSaveFileAsync())?.Path is not { } path || lockRequested) return (null, null);
        var bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        try
        {
            // The dialog may already have created an empty file; anything with content is left alone.
            using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
            if (file.Length != 0)
                return (null, $"{Path.GetFileName(path)} already exists. Choose another name: a key file is never replaced.");
            file.Write(bytes);
            file.Flush(flushToDisk: true);
            return (path, null);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { return (null, "Could not create the key file there. Choose another folder."); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }

    private static string SuggestedKeyFileName(string vaultName)
    {
        var safe = new string(vaultName.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '-' : c).ToArray()).Trim();
        return $"{(safe.Length == 0 ? "Sparta" : safe)} key {DateTime.Now:yyyy-MM-dd}.key";
    }

    private bool SynchronizedNow() => model.SyncStatus is "All changes synchronized." or "Synchronized using optimistic publication.";

    private async Task PublishCredentialChange(SyncRequest request, string what)
    {
        await RunRequestedSynchronization(request with { Mode = SyncMode.Intelligent }, "manual");
        if (lockRequested) return;
        var (pending, _) = await model.Session.MasterKeyChangeStateAsync(shutdown.Token);
        var title = what == "key file" ? "Key file changed" : what == "master password" ? "Master password changed" : "Credentials changed";
        if (!pending && SynchronizedNow())
            model.Report(title, $"This vault and its WebDAV copy now use the new {what}. Use it on your other devices.", InfoBarSeverity.Success);
        else
            model.Report(title + " on this computer",
                $"The WebDAV copy still uses the previous {what}. Sparta uploads the change at the next synchronization; " +
                "until then other devices keep using the previous one.", InfoBarSeverity.Warning);
    }
}
