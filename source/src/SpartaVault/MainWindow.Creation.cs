using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;
using Sparta.Kdbx;

namespace SpartaVault;

// MainWindow, part: the Create Vault wizard, Vault Properties and KDBX export.
public sealed partial class MainWindow
{
    private async void Create(object sender, RoutedEventArgs args) => await Execute(() => CreateVaultScreen());

    private Task CreateVaultScreen() => CreateVaultScreen(null);

    // Create Vault: a four-step wizard (Vault, Storage, Authentication, Encryption), so nothing needs scrolling. Next checks
    // the current step; later steps open once the earlier ones are complete. Storage is this computer, a cloud-synced
    // folder, or a WebDAV server (D-095-08: created locally, then uploaded to the empty location; D-095-09: the WebDAV
    // address is a folder plus the vault's own file name).
    private async Task CreateVaultScreen(string? initialKey)
    {
        var defaults = KdbxSettings.Default;
        var folder = VaultWorkingFolder;
        string? keyPath = initialKey;

        // Vault
        var name = new TextBox { Header = "Vault name", MaxLength = 80 };
        var remember = new CheckBox { Content = "Remember this vault on this device", IsChecked = true };
        var vaultTab = ScreenSection("Vault", name, remember,
            SupportingText("A KDBX 4.1 database that KeePass and KeePassXC can open."));

        // Storage
        var onDevice = new RadioButton { Content = "This computer", GroupName = "create-storage", IsChecked = true };
        var onCloud = new RadioButton { Content = "A cloud-synced folder (OneDrive, Google Drive, Dropbox, iCloud Drive)", GroupName = "create-storage" };
        var onWebDav = new RadioButton { Content = "A WebDAV server", GroupName = "create-storage" };
        var location = new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap };
        var provider = SupportingText("");
        var browse = IconAction("Choose folder", "");
        var keepOffline = new CheckBox { Content = "Always keep this vault on this device" };
        var keepOfflineNote = SupportingText("The sync app already keeps a local copy while you use the file, so a second copy would be redundant. " +
            "Turn this on so the vault stays available offline even when the sync app frees up space.");
        var folderPanel = Panel();
        foreach (var element in new FrameworkElement[] { Subheading("Folder"), location, provider, ActionRow(browse), keepOffline, keepOfflineNote })
            folderPanel.Children.Add(element);
        string ServerFileName() => (SafeFileName(name.Text.Trim()) ? name.Text.Trim() : "vault") + ".kdbx";
        var url = WebDavAddressFields(null, ServerFileName, followExpected: true);
        name.TextChanged += (_, _) => url.FollowExpectedName();
        var user = new TextBox { Header = "WebDAV username", MaxLength = 255 };
        var davPassword = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
        var davPanel = Panel();
        foreach (var element in new FrameworkElement[] { url.View, user, davPassword,
            SupportingText("Sparta checks that no file exists at this address, uploads the new vault there and verifies it twice. " +
                "It keeps an encrypted copy on this computer for offline use and stores the WebDAV password for this Windows user."),
            StoredPasswordWarning() })
            davPanel.Children.Add(element);
        void UpdateStorage()
        {
            var webDav = onWebDav.IsChecked == true;
            folderPanel.Visibility = webDav ? Visibility.Collapsed : Visibility.Visible;
            davPanel.Visibility = webDav ? Visibility.Visible : Visibility.Collapsed;
            keepOffline.Visibility = keepOfflineNote.Visibility = onCloud.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            remember.IsEnabled = !webDav;
            if (webDav) remember.IsChecked = true;
            var where = KeyFileSeparation.Locate(Path.Combine(folder, "vault.kdbx"));
            provider.Text = onCloud.IsChecked == true
                ? where.Online ? $"Synchronized by {where.Provider}." : "This folder is not inside a OneDrive, Google Drive, Dropbox or iCloud Drive folder. Choose one."
                : where.Online ? $"This folder is synchronized by {where.Provider}." : "";
            provider.Visibility = provider.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        }
        foreach (var choice in new[] { onDevice, onCloud, onWebDav }) choice.Checked += (_, _) => UpdateStorage();
        browse.Click += async (_, _) =>
        {
            if (await PickDestinationFolder(folder) is { } chosen && !lockRequested)
            {
                location.Text = folder = chosen;
                UpdateStorage();
            }
        };
        var storageTab = ScreenSection("Storage", onDevice, onCloud, onWebDav, folderPanel, davPanel);

        // Authentication
        var pass = new PasswordBox { Header = "Master password" };
        var confirm = new PasswordBox { Header = "Confirm master password" };
        var keyLabel = new TextBlock { Text = initialKey is null ? "No key file selected" : Path.GetFileName(initialKey) };
        var selectKey = IconAction("Choose key file", "");
        selectKey.Click += async (_, _) =>
        {
            var selected = await PickFile("*");
            if (!lockRequested && selected is not null)
            {
                keyPath = selected;
                keyLabel.Text = Path.GetFileName(selected);
            }
        };
        var generateKey = IconAction("Generate key file", "");
        generateKey.Click += async (_, _) =>
        {
            var (generated, failure) = await SaveNewKeyFile(name.Text.Trim());
            if (lockRequested) return;
            if (failure is not null) keyLabel.Text = failure;
            else if (generated is not null) { keyPath = generated; keyLabel.Text = Path.GetFileName(generated); }
        };
        var rememberKey = new CheckBox { Content = "Remember the key file location with this vault" };
        var protectKey = new CheckBox { Content = "Keep a protected key file copy on this computer" };
        rememberKey.Checked += (_, _) => protectKey.IsChecked = false;
        protectKey.Checked += (_, _) => rememberKey.IsChecked = false;
        void UpdateRemember()
        {
            rememberKey.IsEnabled = protectKey.IsEnabled = remember.IsChecked == true;
            if (remember.IsChecked != true) rememberKey.IsChecked = protectKey.IsChecked = false;
        }
        remember.Checked += (_, _) => UpdateRemember();
        remember.Unchecked += (_, _) => UpdateRemember();
        var separation = KeySeparationBar(() => folder, () => keyPath,
            () => onWebDav.IsChecked == true ? url.Read()?.AbsoluteUri : null, location, keyLabel);
        url.Folder.TextChanged += (_, _) => separation.Refresh();
        foreach (var choice in new[] { onDevice, onCloud, onWebDav }) choice.Checked += (_, _) => separation.Refresh();
        var authenticationTab = ScreenSection("Authentication", pass, confirm, MasterPasswordStrength(pass, confirm),
            Subheading("Key file"), keyLabel, ActionRow(selectKey, generateKey), separation.Bar,
            rememberKey, SupportingText("Remembers the location. Keep the original key file available."),
            protectKey, SupportingText("A protected copy on the same computer reduces physical separation. Keep an independent original."));

        // Encryption
        var cipher = new ComboBox { Header = "Encryption", ItemsSource = new[] { "AES-256", "ChaCha20" } };
        var kdf = new ComboBox { Header = "Key derivation", ItemsSource = new[] { "Argon2id", "Argon2d" } };
        var memory = new NumberBox { Header = "Memory (KiB)", Minimum = 8, Maximum = KdbxSettings.MaximumArgonMemoryKiB };
        var rounds = new NumberBox { Header = "Iterations", Minimum = 1, Maximum = KdbxSettings.MaximumArgonIterations };
        var lanes = new NumberBox { Header = "Parallelism", Minimum = 1, Maximum = KdbxSettings.MaximumArgonParallelism };
        var feedback = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var reset = IconAction("Restore defaults", "");
        var benchmark = IconAction("Benchmark", "");
        var cancelBenchmark = IconAction("Cancel benchmark", "");
        cancelBenchmark.IsEnabled = false;
        using var dialogLifetime = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        CancellationTokenSource? sample = null;
        cancelBenchmark.Click += (_, _) => sample?.Cancel();

        void RestoreDefaults()
        {
            cipher.SelectedIndex = defaults.Cipher == KdbxCipher.Aes256 ? 0 : 1;
            kdf.SelectedIndex = defaults.Derivation == KdbxDerivation.Argon2id ? 0 : 1;
            memory.Value = defaults.MemoryBytes / 1024;
            rounds.Value = defaults.Rounds;
            lanes.Value = defaults.Parallelism;
            feedback.Text = "";
        }

        KdbxSettings ReadSettings()
        {
            static ulong WholeNumber(NumberBox input, ulong max)
            {
                if (!double.IsFinite(input.Value) || input.Value < 1 || input.Value > max || input.Value != Math.Truncate(input.Value))
                    throw new ArgumentException("Enter whole numbers within the supported ranges.");
                return (ulong)input.Value;
            }

            return (defaults with
            {
                Cipher = cipher.SelectedIndex == 0 ? KdbxCipher.Aes256 : KdbxCipher.ChaCha20,
                Derivation = kdf.SelectedIndex == 0 ? KdbxDerivation.Argon2id : KdbxDerivation.Argon2d,
                MemoryBytes = WholeNumber(memory, KdbxSettings.MaximumArgonMemoryKiB) * 1024,
                Rounds = WholeNumber(rounds, KdbxSettings.MaximumArgonIterations),
                Parallelism = (uint)WholeNumber(lanes, KdbxSettings.MaximumArgonParallelism)
            }).ValidateForCreation();
        }

        reset.Click += (_, _) => RestoreDefaults();
        benchmark.Click += async (_, _) =>
        {
            if (sample is not null) return;
            using var current = CancellationTokenSource.CreateLinkedTokenSource(dialogLifetime.Token);
            sample = current;
            benchmark.IsEnabled = false;
            cancelBenchmark.IsEnabled = true;
            try
            {
                var settings = ReadSettings();
                feedback.Text = "Measuring one derivation with synthetic input…";
                var duration = await settings.BenchmarkAsync(current.Token);
                if (!dialogLifetime.IsCancellationRequested)
                    feedback.Text = $"Measured {duration.TotalMilliseconds:N0} ms on this computer.";
            }
            catch (OperationCanceledException)
            {
                if (!dialogLifetime.IsCancellationRequested) feedback.Text = "Benchmark ended.";
            }
            catch (Exception error) when (error is ArgumentException or KdbxCompatibilityException)
            {
                if (!dialogLifetime.IsCancellationRequested) feedback.Text = error.Message;
            }
            finally
            {
                sample = null;
                if (!dialogLifetime.IsCancellationRequested)
                {
                    benchmark.IsEnabled = true;
                    cancelBenchmark.IsEnabled = false;
                }
            }
        };

        RestoreDefaults();
        var advanced = Panel();
        foreach (var element in new FrameworkElement[] { memory, rounds, lanes, ActionRow(reset, benchmark, cancelBenchmark), feedback })
            advanced.Children.Add(element);
        var parameters = new Expander { Header = "Advanced key derivation", Content = advanced,
            HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var encryptionTab = ScreenSection("Encryption", cipher, kdf, parameters,
            SupportingText("Higher key derivation settings increase unlock time. Performance and compatibility can differ on mobile devices."));

        var stepFeedback = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false, IsOpen = false };
        var wizard = SettingsCategories(true, ("Vault", vaultTab), ("Storage", storageTab),
            ("Authentication", authenticationTab), ("Encryption", encryptionTab));
        var steps = wizard.Children.OfType<ListView>().First();
        var tabs = new StackPanel { Spacing = 10, Children = { CreateVaultBanner(), wizard, stepFeedback } };
        var reached = 0;
        var previous = IconAction("Previous", "\uE72B");
        var next = IconAction("Next", "\uE72A", primary: true);
        var create = IconAction("Create vault", "\uE8FB", primary: true);
        void Show(int step) => steps.SelectedIndex = step;
        void UpdateSteps()
        {
            var step = Math.Max(0, steps.SelectedIndex);
            url.FollowExpectedName();
            for (var index = 0; index < steps.Items.Count; index++)
                ((ListViewItem)steps.Items[index]).IsEnabled = index <= reached;
            previous.IsEnabled = step > 0;
            next.Visibility = step < steps.Items.Count - 1 ? Visibility.Visible : Visibility.Collapsed;
            create.Visibility = step == steps.Items.Count - 1 ? Visibility.Visible : Visibility.Collapsed;
            stepFeedback.IsOpen = false;
        }
        steps.SelectionChanged += (_, _) => UpdateSteps();
        UpdateStorage();
        UpdateRemember();

        KdbxSettings? selectedSettings = null;
        Uri? remote = null;
        string? ValidateStep(int step)
        {
            switch (step)
            {
                case 0:
                    return SafeFileName(name.Text.Trim()) ? null : "Enter a name Windows can use as a filename.";
                case 1:
                    if (onCloud.IsChecked == true && !KeyFileSeparation.Locate(Path.Combine(folder, "vault.kdbx")).Online)
                        return "Choose a folder inside OneDrive, Google Drive, Dropbox or iCloud Drive, or choose This computer.";
                    remote = null;
                    if (onWebDav.IsChecked != true) return null;
                    url.FollowExpectedName();
                    if (url.Validate() is { } invalid) return invalid;
                    if (user.Text.Trim().Length == 0 || davPassword.Password.Length == 0) return "Enter the WebDAV username and password.";
                    remote = url.Read();
                    return null;
                case 2:
                    if (pass.Password.Length == 0 || pass.Password != confirm.Password) return "Enter matching master passwords.";
                    if (pass.Password.Length > MasterPasswordLimit)
                        return $"Use a master password of at most {MasterPasswordLimit:N0} characters.";
                    if (keyPath is null) return "Generate or choose a key file to protect this new vault.";
                    return null;
                default:
                    try { selectedSettings = ReadSettings(); return null; }
                    catch (Exception error) when (error is ArgumentException or KdbxCompatibilityException)
                    {
                        parameters.IsExpanded = true;
                        return error.Message;
                    }
            }
        }
        string? Validate()
        {
            for (var step = 0; step < steps.Items.Count; step++)
                if (ValidateStep(step) is { } error)
                {
                    reached = Math.Max(reached, step);
                    Show(step);
                    return $"{((ListViewItem)steps.Items[step]).Content}: {error}";
                }
            return null;
        }

        // WebDAV: the location must be empty. Sparta never replaces a file that is already there.
        async Task<string?> CheckRemote(CancellationToken token)
        {
            if (remote is null) return null;
            try
            {
                await model.Session.DownloadRemoteAsync(remote.AbsoluteUri, user.Text.Trim(), davPassword.Password, token, openingTransport);
                Show(1);
                return $"Storage: {Uri.UnescapeDataString(remote.Segments[^1])} already exists in this folder. Choose another vault name " +
                    "or folder, or use Add Existing Vault to open it.";
            }
            catch (VaultOperationException error) when (error.Code == "remote_missing") { return null; }
            catch (VaultOperationException error) { Show(1); return "Storage: " + error.Message; }
        }

        previous.Click += (_, _) => Show(Math.Max(0, steps.SelectedIndex - 1));
        next.Click += async (_, _) =>
        {
            var step = Math.Max(0, steps.SelectedIndex);
            var error = ValidateStep(step);
            if (error is null && step == 1 && remote is not null)
            {
                next.IsEnabled = previous.IsEnabled = steps.IsEnabled = false;
                stepFeedback.Severity = InfoBarSeverity.Informational;
                stepFeedback.Message = "Checking the WebDAV folder…";
                stepFeedback.IsOpen = true;
                try { error = (await CheckRemote(dialogLifetime.Token))?.Replace("Storage: ", ""); }
                catch (OperationCanceledException) { return; }
                finally { next.IsEnabled = previous.IsEnabled = steps.IsEnabled = true; }
            }
            if (dialogLifetime.IsCancellationRequested || lockRequested) return;
            if (error is not null)
            {
                Show(step);
                stepFeedback.Severity = InfoBarSeverity.Error;
                stepFeedback.Message = error;
                stepFeedback.IsOpen = true;
                return;
            }
            reached = Math.Max(reached, step + 1);
            Show(step + 1);
        };
        UpdateSteps();

        string password;
        string webDavSecret;
        try
        {
            if (await ShowScreen("Create Vault", "Create an encrypted KDBX 4.1 database in four steps.", tabs,
                "Create vault", Validate, name, backLabel: "Cancel", primaryButton: create, validateAsync: CheckRemote, maxWidth: 850,
                stepActions: [previous, next]) != ContentDialogResult.Primary ||
                lockRequested || selectedSettings is null) return;
            password = pass.Password;
            webDavSecret = davPassword.Password;
        }
        finally
        {
            dialogLifetime.Cancel();
            pass.Password = confirm.Password = davPassword.Password = "";
        }

        var title = name.Text.Trim();
        var target = remote is null ? folder : VaultSession.DefaultVaultDirectory;
        if (remote is not null) Directory.CreateDirectory(target);
        var path = Path.Combine(target, title + ".kdbx");
        for (var n = 2; remote is not null && File.Exists(path); n++) path = Path.Combine(target, $"{title} ({n}).kdbx");
        var created = await model.Session.CreateAsync(path, title, password, keyPath, true, shutdown.Token, selectedSettings);
        if (onCloud.IsChecked == true && keepOffline.IsChecked == true) KeepOnThisDevice(created.Path);
        model.Attach(created);
        await ClearOwnedClipboard();
        ChangeProfileAssociation(null);
        SearchBox.Text = "";
        CollectionList.SelectedIndex = 0;
        if (remote is null) RememberVaultFolder(folder);
        await RefreshWorkspace();
        model.Report("Vault created", remote is null ? "The encrypted database was saved." : "Uploading it to WebDAV…", InfoBarSeverity.Success);
        if (remember.IsChecked != true || lockRequested) return;
        var saved = profileStore.Save(new(Guid.NewGuid(), title, created.Path, remote?.AbsoluteUri, remote is null ? null : user.Text.Trim(),
            KeyFilePath: rememberKey.IsChecked == true ? keyPath : null, UsesMasterPassword: true, UsesKeyFile: keyPath is not null),
            remote is null ? null : webDavSecret);
        webDavSecret = "";
        ChangeProfileAssociation(saved);
        if (protectKey.IsChecked == true && keyPath is not null)
            await TryEnrollManagedKey(saved, keyPath, password, true, shutdown.Token);
        if (remote is null || lockRequested) return;

        // Set up the protected local copy for WebDAV, then publish into the empty location (D-095-08).
        firstConnectionAdvised.Add((saved.Id, "remote_missing"));
        saved = profileStore.List().Single(item => item.Id == saved.Id);
        var opened = await Opening(stop => model.Session.OpenProfileAsync(profileStore, saved, managedKeys, password,
            protectKey.IsChecked == true ? null : keyPath, true, protectKey.IsChecked == true, stop), shutdown.Token);
        saved = profileStore.List().Single(item => item.Id == saved.Id);
        await ShowOpenedVault(opened, saved, refreshOnOpen: false);
        if (lockRequested || await GetSyncRequest(SyncMode.Intelligent) is not { } request) return;
        // The upload is a manual synchronization, which must not run inside this action (it would wait for it to end).
        var host = remote.IdnHost;
        RunWhenIdle(() => UploadToEmptyLocation(request, "Vault created on WebDAV",
            $"Uploaded to {host} and verified. It synchronizes automatically."), execute: false);
    }

    /// <summary>Asks the sync app to keep the file on this device (FILE_ATTRIBUTE_PINNED); ignored where unsupported.</summary>
    private static void KeepOnThisDevice(string path)
    {
        const FileAttributes Pinned = (FileAttributes)0x00080000, Unpinned = (FileAttributes)0x00100000;
        try { File.SetAttributes(path, (File.GetAttributes(path) | Pinned) & ~Unpinned); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException) { }
    }

    private async void OpenRecoveryCenter(object sender, RoutedEventArgs args) => await Execute(RecoveryCenter);

    // Recovery Center: the open vault's snapshots, or, with no vault unlocked, the retained copies of remembered WebDAV
    // vaults for rescuing one whose local copy cannot be opened (formerly Application Settings > Recovery copies).
    private Task RecoveryCenter() => model.IsUnlocked ? RecoveryWorkspace() : LockedRecoveryCenter();

    /// <summary>The open vault's properties (also the last tab of its Vault Settings).</summary>
    private async Task ShowVaultProperties()
    {
        if (profile is not { } stored || !model.IsUnlocked) return;
        await ShowScreen("Vault Properties", stored.Name, await VaultPropertiesView(stored), backLabel: "Close", popup: true);
    }

    private async Task ExportCurrentKdbx()
    {
        if (!model.IsUnlocked || lockRequested) return;
        if (await Show("Export the encrypted database",
            "Sparta will save a standard KDBX file at the location you choose. Keep the original vault credentials to open it.",
            "Choose folder") != ContentDialogResult.Primary || await PickDestinationFolder() is not { } location || lockRequested) return;
        var filename = Path.Combine(location, $"Sparta-export-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.kdbx");
        await model.Session.ExportCurrentAsync(filename, shutdown.Token);
        model.Report("KDBX exported", "A separate encrypted copy was saved.", InfoBarSeverity.Success);
        if (lockRequested) return;
        // Export writes the authenticated KDBX bytes of the saved vault (outside Sparta's local protection layer) to a
        // new file and verifies the write. It opens with the same master password and key file in any KeePass client.
        var file = new FileInfo(filename);
        string hash;
        await using (var stream = file.OpenRead())
            hash = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(stream, shutdown.Token));
        var details = Panel();
        void Row(string label, string text)
        {
            details.Children.Add(new TextBlock { Text = label, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
            details.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true });
        }
        details.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success,
            Title = "Export complete", Message = "The encrypted copy was written and verified." });
        Row("File", file.Name);
        Row("Folder", file.DirectoryName ?? location);
        Row("Size", $"{file.Length / 1048576.0:N2} MB ({file.Length:N0} bytes)");
        Row("Encrypted SHA-256", hash);
        Row("How to open it", "Use this vault's master password and key file in Sparta Vault, KeePass, KeePassXC or StrongBox. " +
            "The copy is not synchronized: later changes stay in this vault only.");
        if (await Show("KDBX exported", details, "Open folder", close: "Close") == ContentDialogResult.Primary)
            OpenDirectory(file.DirectoryName ?? location);
    }
}
