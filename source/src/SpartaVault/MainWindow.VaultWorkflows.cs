using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: Open Vault, Add Existing Vault, vault settings, Recovery Center and conflict review.
public sealed partial class MainWindow
{
    private async void Open(object sender, RoutedEventArgs args) => await Execute(OpenVaultScreen);

    /// <summary>1.1.8: with no vault open, the locked home screen is the vault list, so Open Vault opens its selected vault. Over an
    /// open vault the same list is shown as a screen; the open vault stays open until another one is unlocked.</summary>
    private async Task OpenVaultScreen()
    {
        if (!model.IsUnlocked)
        {
            RefreshHome();
            if (home!.Selected is null) FocusHome();
            else await OpenSelectedHomeVault();
            return;
        }
        VaultChooser? shown = null;
        while (!lockRequested && !closing)
        {
            Func<Task>? next = null;
            void Navigate(Func<Task> action)
            {
                next = action;
                CompleteScreen(ContentDialogResult.Secondary);
            }
            // The selection stays while this screen comes back (after vault settings or a cancelled unlock).
            var before = shown;
            shown = BuildVaultChooser(SavedVaults(), before?.Selected?.Id ?? profile?.Id ?? LastOpenedVault(), Navigate,
                () => CompleteScreen(ContentDialogResult.Primary));
            var result = await ShowScreen(OpenVaultTitle, "Choose a remembered vault or add an existing one.",
                new Border { Style = SpartaStyle("SpartaCard"), Child = shown.Panel },
                initialFocus: shown.List.Items.Count > 0 ? shown.List : shown.Add);
            if (lockRequested) return;
            if (result == ContentDialogResult.Primary && shown.Selected is { } selected)
            {
                if (await UnlockWithOptions(selected)) return;
                continue;
            }
            if (next is null) return;
            var active = model.Active;
            await next();
            if (!ReferenceEquals(active, model.Active)) return;
        }
    }

    private string RememberedVaultStatus(VaultProfile stored)
    {
        if (stored.Endpoint is null) return "Local device";
        if (stored.Id == profile?.Id && model.Review is not null) return "WebDAV · Needs review";
        var status = stored.Id == profile?.Id ? model.SyncStatus : stored.LastStatus;
        if (status?.Contains("Offline", StringComparison.OrdinalIgnoreCase) == true) return "WebDAV · Offline";
        if (status?.Contains("review", StringComparison.OrdinalIgnoreCase) == true ||
            status?.Contains("unable to verify", StringComparison.OrdinalIgnoreCase) == true) return "WebDAV · Needs review";
        if (status?.Contains("pending", StringComparison.OrdinalIgnoreCase) == true ||
            status?.Contains("saved locally", StringComparison.OrdinalIgnoreCase) == true) return "WebDAV · Changes pending";
        return stored.LastVerified is null ? "WebDAV · Verification needed" : "WebDAV · Previously verified";
    }

    private async Task AddExistingVault()
    {
        var panel = Panel();
        var providers = new RadioButtons { Header = "Storage provider" };
        providers.Items.Add("Local device");
        providers.Items.Add("WebDAV");
        providers.SelectedIndex = 0;
        panel.Children.Add(ScreenSection("Choose where the vault is stored", providers));
        if (await ShowScreen("Add Existing Vault", "", panel, "Continue", initialFocus: providers) != ContentDialogResult.Primary) return;
        if (providers.SelectedIndex == 0) await OpenLocal();
        else await OpenRemote();
    }

    internal const string ReadOnlyOptionText = "Prevent modifications to the vault and uploads to WebDAV during this session.";
    internal const string LocalCopyOptionText = "Open the encrypted local copy without connecting to the WebDAV server.";
    internal const string LocalCopyUnavailableText = "Only for vaults on a WebDAV server. This vault is always opened from this computer.";

    private async Task OpenVaultInformation(VaultProfile saved)
    {
        if (profile?.Id == saved.Id && model.Active is not null)
        {
            await ShowVaultProperties();
            return;
        }
        var panel = ScreenSection(saved.Name, SupportingText(RememberedVaultStatus(saved)), SupportingText(saved.VaultPath));
        if (await ShowScreen("Vault information", "Unlock this vault to inspect its authenticated database properties.", panel,
            "Unlock vault") == ContentDialogResult.Primary && await UnlockWithOptions(saved))
            await ShowVaultProperties();
    }

    private async Task ConfirmRemoveVault(VaultProfile saved)
    {
        if (await Show("Remove remembered vault",
            $"Remove “{saved.Name}” and its saved credentials from this device? The database and encrypted recovery files remain available.",
            "Remove from list") == ContentDialogResult.Primary && !lockRequested)
            await RemoveSavedProfile(saved);
    }

    // D-095-09: open from WebDAV like opening a local file. Enter the folder, list its vaults, pick one. A server that does
    // not list folders still works: type the file name.
    private async Task OpenRemote()
    {
        var address = WebDavAddressFields(null, null);
        address.View.Children.Clear(); // The folder and file fields are placed around the list below.
        address.FileName.Header = "Vault file";
        var user = new TextBox { Header = "WebDAV username", MaxLength = 255 };
        var pass = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
        var list = IconAction("Show vaults in this folder", "\uE8B7");
        var listStatus = new InfoBar { IsClosable = false, IsOpen = false };
        var files = new ListView { SelectionMode = ListViewSelectionMode.Single, MaxHeight = 220, Visibility = Visibility.Collapsed };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(files, "Vaults in this folder");
        files.SelectionChanged += (_, _) =>
        {
            if ((files.SelectedItem as ListViewItem)?.Tag is RemoteVaultFile chosen) address.FileName.Text = chosen.Name;
        };
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        list.Click += async (_, _) =>
        {
            if (address.Folder.Text.Trim().Length == 0 || user.Text.Trim().Length == 0 || pass.Password.Length == 0)
            {
                listStatus.Severity = InfoBarSeverity.Error;
                listStatus.Message = "Enter the folder URL, username and password first.";
                listStatus.IsOpen = true;
                return;
            }
            list.IsEnabled = false;
            listStatus.Severity = InfoBarSeverity.Informational;
            listStatus.Message = "Reading the folder…";
            listStatus.IsOpen = true;
            try
            {
                var found = await model.Session.ListRemoteVaultsAsync(address.Folder.Text, user.Text, pass.Password, lifetime.Token, openingTransport);
                if (lifetime.IsCancellationRequested) return;
                files.Items.Clear();
                foreach (var file in found)
                {
                    var details = string.Join(" · ", new[]
                    {
                        file.Bytes is { } bytes ? (bytes < 1024 * 1024 ? $"{bytes / 1024.0:N1} KB" : $"{bytes / 1048576.0:N2} MB") : null,
                        file.Modified is { } when ? "modified " + when.ToLocalTime().ToString("g") : null
                    }.OfType<string>());
                    var row = new StackPanel { Children = { new TextBlock { Text = file.Name } } };
                    if (details.Length != 0) row.Children.Add(SupportingText(details));
                    var item = new ListViewItem { Content = row, Tag = file };
                    Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(item, file.Name);
                    files.Items.Add(item);
                }
                files.Visibility = found.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
                listStatus.Severity = found.Count == 0 ? InfoBarSeverity.Warning : InfoBarSeverity.Success;
                listStatus.Message = found.Count switch
                {
                    0 => "No KDBX files in this folder. Check the folder URL.",
                    1 => "1 vault found. Select it, then choose Download.",
                    _ => $"{found.Count} vaults found. Select one, then choose Download."
                };
                if (found.Count == 1) files.SelectedIndex = 0;
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
            catch (VaultOperationException error)
            {
                files.Visibility = Visibility.Collapsed;
                listStatus.Severity = InfoBarSeverity.Error;
                listStatus.Message = error.Message;
            }
            finally { list.IsEnabled = true; }
        };
        var panel = Panel();
        foreach (var control in new FrameworkElement[] { address.Folder, user, pass, ActionRow(list), listStatus, files,
            address.FileName, SupportingText("Sparta downloads and authenticates the KDBX before saving an encrypted copy.") })
            panel.Children.Add(control);
        string? Validate() =>
            address.Folder.Text.Trim().Length == 0 ? "Enter the WebDAV folder URL." :
            address.FileName.Text.Trim().Length == 0 ? "Choose a vault from the list, or type its file name." :
            address.Validate();
        bool proceed;
        try
        {
            proceed = await ShowScreen("Open from WebDAV", "Enter the folder that holds your vault, then pick the vault.", panel, "Download",
                Validate, address.Folder) == ContentDialogResult.Primary;
        }
        finally { lifetime.Cancel(); }
        if (!proceed)
        {
            pass.Password = "";
            return;
        }
        var webDavPassword = pass.Password;
        pass.Password = "";
        var download = await Opening(stop => model.Session.DownloadRemoteAsync(address.Read()!.AbsoluteUri, user.Text, webDavPassword, stop, openingTransport),
            shutdown.Token, "Downloading your vault…", discard: () => Task.CompletedTask);
        var remember = new CheckBox { Content = "Store the WebDAV password for this Windows user", IsChecked = false };
        var options = ScreenSection("Managed encrypted copy", SupportingText(
            "Sparta keeps an encrypted copy in this Windows profile for offline work and remembers the vault on this device."), remember,
            StoredPasswordWarning());
        if (await ShowScreen("Save encrypted local copy", download.FileName, options, "Continue", initialFocus: remember) != ContentDialogResult.Primary) return;

        string? rememberedKey = null;
        var directory = Guid.NewGuid();
        var profileId = Guid.NewGuid();
        VaultSummary? active = null;
        VaultProfile? added = null;
        var late = false;
        var credentials = await VaultCredentials(vaultName: download.FileName, provider: "WebDAV",
            rememberSelection: path => rememberedKey = path, authenticate: async (master, original, usePassword, _, enroll, token) =>
            {
                // Once the copy is installed it is kept: a cancel that came too late is told, and a lock closes the vault next.
                active = await Opening(async stop =>
                {
                    var done = await model.Session.CompleteManagedRemoteAsync(download, directory, profileId, master, original, usePassword, stop, webDavUser: user.Text);
                    late = stop.IsCancellationRequested;
                    return done;
                }, token, keepResult: true);
                var now = DateTimeOffset.UtcNow;
                try
                {
                    added = profileStore.Save(new(profileId, ProfileName(active), active.Path, download.Endpoint, user.Text,
                    now, null, now, "Remote contents verified", ManagedVaultDirectory: directory, UsesMasterPassword: usePassword, UsesKeyFile: original is not null), remember.IsChecked == true ? webDavPassword : null);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or VaultOperationException)
                {
                    // Core has the new vault open while the window still shows the old state: lock both.
                    lockedNotice = ("Vault not remembered", "The encrypted copy was saved on this computer, but Sparta could not save its settings, so the vault " +
                        "is not in the list. Your previous vault, if one was open, was closed normally. Add the vault again.");
                    await RequestLock();
                    return;
                }
                if (lockRequested) lockedNotice = ("Vault added", AddedBeforeLock);
                if (enroll && original is not null)
                    await TryEnrollManagedKey(added, original, master, usePassword, token);
            }, offerEnrollment: true);
        if (credentials is null || active is null || added is null || lockRequested)
        {
            if (active is not null && !lockRequested) await RequestLock();
            return;
        }
        if (rememberedKey is not null) added = profileStore.Save(added with { KeyFilePath = rememberedKey });
        model.Attach(active);
        await ClearOwnedClipboard();
        SearchBox.Text = "";
        CollectionList.SelectedIndex = 0;
        ChangeProfileAssociation(added);
        NoteOpenedVault(added);
        sessionSyncCredentials = new(download.Endpoint, user.Text, webDavPassword, SyncMode.Intelligent);
        await RefreshWorkspace();
        QueueAutomaticSync(trigger: "open");
        model.Report("Remote vault opened", (late ? "The copy was already saved when you cancelled, so the vault was added and opened. " : "") +
            "An authenticated encrypted local copy was saved.", InfoBarSeverity.Success);
    }


    private async Task RemoveSavedProfile(VaultProfile saved)
    {
        if (ReadManagedKeyStatus(saved.Id) is { Configured: true } or { OriginalRequired: true })
            managedKeys.Remove(saved.Id);
        profileStore.Remove(saved.Id);
        // 1.1 D1: the vault's Windows Hello record and key go with it; an unconfirmed key deletion is reported and retried.
        await RevokeHello(saved.Id);
        await DetachActiveProfile(saved.Id);
    }

    private async Task DetachActiveProfile(Guid id)
    {
        if (profile?.Id != id) return;
        ChangeProfileAssociation(null);
        await model.Session.SuspendManagedAccessAsync(shutdown.Token);
        model.SetRemoteWritable(await model.Session.CanModifyAsync(shutdown.Token));
        model.ClearSynchronizationReview();
        await RefreshLocalSyncStatus();
    }

    private ManagedKeyStatus ReadManagedKeyStatus(Guid id, bool checkLocalRecord = false)
    {
        try { return managedKeys.Status(id, checkLocalRecord); }
        catch (IOException) { return new(false, true, true); }
        catch (UnauthorizedAccessException) { return new(false, true, true); }
    }

    private async Task<bool> TryEnrollManagedKey(VaultProfile selected, string original, string password, bool usePassword, CancellationToken token)
    {
        try
        {
            await model.Session.EnrollManagedKeyAsync(profileStore, selected, managedKeys, original, password, usePassword, token);
            return true;
        }
        catch (VaultOperationException error)
        {
            model.Report("Protected copy unavailable", error.Message, InfoBarSeverity.Warning);
            return false;
        }
    }

    private async Task<bool> UnlockProfile(VaultProfile selected, bool replaceManaged = false, bool localOnly = false, bool readOnly = false)
    {
        var restrictions = new SessionRestrictions(readOnly, localOnly);
        if (selected.Endpoint is not null && IsMissingLocalCopy(selected.VaultPath))
        {
            if (!restrictions.Any) return await DownloadMissingLocalCopy(selected);
            // 1.1.8: a restricted session never downloads: explain instead.
            await Show("No local copy on this computer", SupportingText(
                $"“{selected.Name}” has no encrypted local copy on this computer yet, so it cannot be opened " +
                (localOnly ? "as a local copy only" : "read-only") + ". Nothing was downloaded. Open the vault normally once to " +
                "download its local copy from the WebDAV server."), null, null, "Close");
            return false;
        }
        return await UnlockProfileWith(selected, replaceManaged, restrictions);
    }

    /// <summary>
    /// Unlocks a remembered vault, with Windows Hello first when it is on, then with the master password and key file.
    /// The session's read-only and local-only choices are an argument of each attempt. Returns whether the vault is open.
    /// </summary>
    private async Task<bool> UnlockProfileWith(VaultProfile selected, bool replaceManaged, SessionRestrictions restrictions)
    {
        var localOnly = restrictions.LocalOnly;
        // 1.1 D1: Windows Hello first when it is on for this vault; cancel or failure continues with the credentials below.
        if (!replaceManaged && await TryHelloUnlock(selected, restrictions)) return true;

        var keyStatus = ReadManagedKeyStatus(selected.Id, checkLocalRecord: true);
        if (!keyStatus.Configured) keyStatus = keyStatus with { UsesPassword = selected.UsesMasterPassword };
        string? remembered = selected.KeyFilePath;
        VaultSummary? opened = null;
        VaultProfile latest = selected;
        var usedManaged = false;
        var enrolled = false;
        var usedOriginal = false;
        string? originalKey = null;
        var recoveryRequested = false;
        var needsKey = selected.UsesKeyFile || selected.KeyFilePath is not null || keyStatus.Configured || keyStatus.OriginalRequired;
        var selection = await VaultCredentials(selected.KeyFilePath, selected.Name,
            selected.Endpoint is null ? "User-managed local file" : "WebDAV · Managed encrypted copy", replaceManaged ? path => remembered = path : null,
            authenticate: async (password, original, usePassword, managed, enroll, token) =>
            {
                opened = await Opening(stop => model.Session.OpenProfileAsync(profileStore, selected, managedKeys, password, original, usePassword, managed, stop, restrictions), token);
                usedManaged = managed;
                usedOriginal = original is not null;
                originalKey = original;
                latest = profileStore.List().Single(item => item.Id == selected.Id);
                if (original is null) return;
                if (ReadManagedKeyStatus(selected.Id).OriginalRequired)
                {
                    remembered = null;
                    if (!enroll && !lockRequested)
                        enroll = await Show("Protect a new local key copy?",
                            "Your original key file unlocked this vault. Keeping a protected copy on this computer reduces physical separation. Keep the original independently.",
                            "Enroll protected copy") == ContentDialogResult.Primary;
                }
                if (enroll && !lockRequested)
                    enrolled = await TryEnrollManagedKey(latest, original, password, usePassword, token);
            }, managed: keyStatus, offerEnrollment: replaceManaged, startWithOriginal: replaceManaged,
            routineUnlock: !replaceManaged, requiresKey: needsKey,
            recoverStorage: selected.ManagedVaultDirectory is not null && selected.Endpoint is not null ? () => recoveryRequested = true : null);
        if (selection is null || opened is null || lockRequested)
        {
            if (opened is not null && !lockRequested) await RequestLock();
            if (!recoveryRequested || lockRequested) return false;
            // 1.1.8: recovery downloads from the server or replaces the local copy. Neither fits an open restricted by the
            // user, and the restriction is never dropped silently: the vault has to be opened normally first.
            if (restrictions.Any)
            {
                await ExplainRestrictedRecovery(selected, restrictions);
                return false;
            }
            return await RecoverManagedProfileScreen(selected);
        }
        if (latest.UsesMasterPassword != selection.Value.UsePassword || !usedManaged && latest.KeyFilePath != remembered ||
            !latest.UsesKeyFile && (usedOriginal || usedManaged))
            latest = profileStore.Save(latest with { KeyFilePath = remembered, UsesMasterPassword = selection.Value.UsePassword,
                UsesKeyFile = latest.UsesKeyFile || usedOriginal || usedManaged });
        if (usedOriginal && !enrolled)
        {
            try { managedKeys.OriginalAuthenticated(latest.Id); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        await ShowOpenedVault(opened, latest, localOnly);
        await AdviseKeySeparation(latest, latest.VaultPath, originalKey);
        return true;
    }

    private async Task OfferRememberLocalVault(VaultSummary opened, string? remembered = null)
    {
        var name = new TextBox { Header = "Friendly name", Text = ProfileName(opened), MaxLength = 150 };
        if (await Show("Remember this vault?", name, "Remember vault") == ContentDialogResult.Primary &&
            !string.IsNullOrWhiteSpace(name.Text) && model.Active == opened && !lockRequested)
        {
            var saved = profileStore.Save(new(Guid.NewGuid(), name.Text.Trim(), opened.Path, null, null, KeyFilePath: remembered));
            ChangeProfileAssociation(saved);
            NoteOpenedVault(saved);
        }
    }

    private Task OpenSavedProfile(VaultProfile selected, string password, string? keyFile, bool usePassword, bool localOnly = false) =>
        OpenLocalVault(selected.VaultPath, selected, password, keyFile, usePassword, localOnly);

    private async Task OpenLocalVault(string path, VaultProfile? saved, string password, string? keyFile, bool usePassword,
        bool localOnly = false)
    {
        var opened = await Opening(stop => saved is null
            ? model.Session.OpenAsync(path, password, keyFile, usePassword, stop)
            : model.Session.OpenProfileAsync(profileStore, saved, managedKeys, password, keyFile, usePassword, false, stop), shutdown.Token);
        if (saved is not null && opened.Path != saved.VaultPath)
            saved = profileStore.List().Single(item => item.Id == saved.Id);
        await ShowOpenedVault(opened, saved, localOnly);
        await AdviseKeySeparation(saved, path, keyFile);
    }

    private async Task ShowOpenedVault(VaultSummary opened, VaultProfile? saved, bool localOnly = false, bool refreshOnOpen = true)
    {
        // The previous vault leaves the window before anything is waited for.
        model.Attach(opened);
        await ClearOwnedClipboard();
        // 1.1.8: the session options chosen on Open Vault, as Core applied them.
        var restrictions = model.Session.Restrictions;
        localOnly |= restrictions.LocalOnly;
        ChangeProfileAssociation(saved);
        if (saved is not null) NoteOpenedVault(saved);
        SearchBox.Text = "";
        CollectionList.SelectedIndex = 0;
        await RefreshLocalSyncStatus();
        if (localOnly)
        {
            endpoint = null;
            sessionWebDavUser = null;
            model.UseLocalOnlySession();
        }
        await ShowWorkspaceInSteps();
        if (lockRequested) return;
        openedVaultFocus = true;
        AnnounceOpening("Vault open.");
        if (!localOnly && !restrictions.ReadOnly && refreshOnOpen && saved?.Endpoint is not null)
            QueueAutomaticSync(trigger: "open");
        if (lockRequested) return;
        if (restrictions.Any) model.Report(SessionRestrictionTitle(restrictions), SessionRestrictionMessage(restrictions, saved?.Endpoint is not null));
        else if (opened.CanEdit) model.Report("", "");
        else model.Report("Vault opened read-only", "This vault contains read-only metadata.");
    }

    private void ChangeProfileAssociation(VaultProfile? saved)
    {
        manualSynchronization?.Cancel();
        StopAutomaticSync();
        StopWebsiteIcons();
        profile = saved;
        endpoint = saved?.Endpoint;
        sessionWebDavUser = saved?.WebDavUser;
        sessionSyncCredentials = null;
    }

    private VaultProfile? reconnectAfterSettings;

    /// <summary>
    /// Vault settings: name, storage, WebDAV address and stored password. A new address or account
    /// clears the sync status, and the vault must be unlocked again before it connects there.
    /// </summary>
    private async Task EditProfile(VaultProfile stored)
    {
        reconnectAfterSettings = null;
        var name = new TextBox { Header = "Display name", Text = stored.Name, MaxLength = 150 };
        // A vault opened from WebDAV has no file name of its own (its local copy is managed): the server's name stands.
        var localName = stored.ManagedVaultDirectory is not null && stored.OriginalVaultPath is null
            ? null : Path.GetFileName(stored.OriginalVaultPath ?? stored.VaultPath);
        var address = WebDavAddressFields(stored.Endpoint, localName is null ? null : () => localName);
        var username = new TextBox { Header = "WebDAV username", Text = stored.WebDavUser ?? "", MaxLength = 255 };
        var storage = StorageChoices(stored.Endpoint is not null);
        bool WebDavSelected() => storage.WebDav.IsChecked == true;
        var password = new PasswordBox { Header = "Store or replace WebDAV password", MaxLength = 512 };
        var clear = new CheckBox { Content = "Remove stored WebDAV password" };
        // WebDAV-only controls: hidden while Local is selected, including the stored-password warning.
        var webDavGroup = new StackPanel { Spacing = 10 };
        void UpdateStorage()
        {
            address.View.Visibility = WebDavSelected() ? Visibility.Visible : Visibility.Collapsed;
            webDavGroup.Visibility = address.View.Visibility;
            username.IsEnabled = clear.IsEnabled = WebDavSelected();
            password.IsEnabled = WebDavSelected() && clear.IsChecked != true;
            if (!password.IsEnabled) password.Password = "";
        }
        storage.Local.Checked += (_, _) => UpdateStorage();
        storage.WebDav.Checked += (_, _) => UpdateStorage();
        clear.Checked += (_, _) => UpdateStorage();
        clear.Unchecked += (_, _) => UpdateStorage();
        UpdateStorage();
        Func<Task>? next = null;
        // Export writes the unlocked database, so it is offered only for the vault that is open.
        var export = IconAction("Export KDBX", "\uEDE1");
        var exportable = model.IsUnlocked && profile?.Id == stored.Id;
        export.IsEnabled = exportable;
        ToolTipService.SetToolTip(export, exportable ? "Save a separate standard KDBX copy of this vault"
            : "Unlock this vault to export a KDBX copy");
        export.Click += (_, _) => { next = ExportCurrentKdbx; CompleteScreen(ContentDialogResult.Secondary); };
        // Removing from the list lives on Open Vault; recovery copies live in Recovery Center (also when locked);
        // database details live in Vault Properties.
        // 1.1.8: renaming lives here (the Open Vault screen no longer has its own Rename). It changes only the name Sparta
        // shows: the vault file, WebDAV address, profile and Windows Hello setup stay as they are.
        AutomationProperties.SetName(name, "Vault display name");
        var general = ScreenSection("General", name,
            SupportingText("The name Sparta shows for this vault. Renaming does not change the vault file, its WebDAV address or Windows Hello."),
            SupportingText(stored.StorageSummary), export);
        var credentialStatus = SupportingText(profileStore.HasWebDavPassword(stored.Id) ?
            "A WebDAV password is protected for this Windows user." : "No WebDAV password saved.");

        string? keyPath = stored.KeyFilePath;
        var managed = ReadManagedKeyStatus(stored.Id);
        // The same status bar as Unlock Vault: what Sparta knows about the key file, so Choose and Forget read in context.
        var keyStatus = new InfoBar { IsOpen = true, IsClosable = false };
        var rememberKey = IconAction("Choose key file", "\uE8E5");
        var clearKey = IconAction("Forget location", "\uE711");
        void UpdateKeyLocation()
        {
            (keyStatus.Severity, keyStatus.Title, keyStatus.Message) =
                keyPath is not null ? (InfoBarSeverity.Success, "Key file location remembered",
                    Path.GetFileName(keyPath) + (keyPath == stored.KeyFilePath ? " · Sparta offers it when you unlock." : " · Saved when you select Save settings.")) :
                managed.Configured ? (InfoBarSeverity.Informational, "No key file location stored",
                    "Not needed: Sparta unlocks with the protected copy on this computer.") :
                stored.UsesKeyFile ? (InfoBarSeverity.Informational, "No key file location stored",
                    "Choose the key file so Sparta offers it when you unlock, or select it each time.") :
                (InfoBarSeverity.Informational, "No key file location stored", "This vault does not use a key file.");
            if (keyPath is null && stored.KeyFilePath is not null)
                keyStatus.Message += " The stored location is forgotten when you select Save settings.";
            ToolTipService.SetToolTip(keyStatus, keyPath);
            var chooseLabel = keyPath is null ? "Choose key file" : "Choose another key file";
            rememberKey.Content = ActionContent("\uE8E5", chooseLabel);
            AutomationProperties.SetName(rememberKey, chooseLabel);
            clearKey.IsEnabled = keyPath is not null;
        }
        UpdateKeyLocation();
        rememberKey.Click += async (_, _) =>
        {
            if (await PickFile("*") is not { } chosen || lockRequested) return;
            keyPath = chosen;
            UpdateKeyLocation();
        };
        clearKey.Click += (_, _) => { keyPath = null; UpdateKeyLocation(); };
        var importKey = IconAction(managed.Configured ? "Replace protected copy" : "Import protected copy", "\uE8D7");
        importKey.Click += (_, _) =>
        {
            next = () => UnlockProfile(stored, replaceManaged: true);
            CompleteScreen(ContentDialogResult.Secondary);
        };
        var removeKey = IconAction("Remove protected copy", "\uE74D");
        removeKey.IsEnabled = managed.Configured;
        removeKey.Click += (_, _) =>
        {
            next = async () =>
            {
                if (await Show("Remove protected copy",
                    "You will need the original key file to unlock. Sparta leaves the original file and database where they are.",
                    "Remove protected copy") != ContentDialogResult.Primary) return;
                managedKeys.Remove(stored.Id);
                if (stored.KeyFilePath is not null) ApplyProfileEdit(profileStore.Save(stored with { KeyFilePath = null }), false);
            };
            CompleteScreen(ContentDialogResult.Secondary);
        };
        // D-095-11: the master password changes only for the vault that is open, which proves the current credentials.
        var changeOpen = model.IsUnlocked && profile?.Id == stored.Id && stored.UsesMasterPassword;
        var changePassword = IconAction("Change master password", "\uE8D7");
        changePassword.IsEnabled = changeOpen;
        ToolTipService.SetToolTip(changePassword, changeOpen ? "Re-encrypt this vault with a new master password"
            : stored.UsesMasterPassword ? "Unlock this vault to change its master password" : "This vault unlocks with a key file only");
        changePassword.Click += (_, _) =>
        {
            // Runs after this action ends: the change synchronizes, which must never run inside Execute.
            next = () =>
            {
                RunWhenIdle(() => ChangeMasterPassword(stored), execute: false);
                return Task.CompletedTask;
            };
            CompleteScreen(ContentDialogResult.Secondary);
        };
        // D-095-12: replace the key file (the vault always keeps one).
        var changeKey = IconAction("Change key file", "\uE8D7");
        var keyOpen = model.IsUnlocked && profile?.Id == stored.Id && stored.UsesKeyFile && stored.UsesMasterPassword;
        changeKey.IsEnabled = keyOpen;
        ToolTipService.SetToolTip(changeKey, keyOpen ? "Re-encrypt this vault with a different key file"
            : !stored.UsesKeyFile ? "This vault does not use a key file" : "Unlock this vault to change its key file");
        changeKey.Click += (_, _) =>
        {
            next = () =>
            {
                RunWhenIdle(() => ChangeMasterPassword(stored, keyFile: true), execute: false);
                return Task.CompletedTask;
            };
            CompleteScreen(ContentDialogResult.Secondary);
        };
        var authentication = ScreenSection("Authentication", [
            SupportingText(stored.UsesMasterPassword ? "Unlocks with the master password" + (stored.UsesKeyFile ? " and a key file." : ".") : "Unlocks with a key file only."),
            new InfoBar
            {
                IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Informational, Title = "No recovery without your credentials",
                Message = "Sparta cannot reset or recover a master password or key file: without them the vault cannot be opened, by design. " +
                    "Use a long, unique master password (a passphrase of five or more random words works well) that you use nowhere else. " +
                    "The key file is a second factor: a small file of random data that must be present along with the password. " +
                    "Keep a copy of the key file and a written record of the master password in a safe place, away from the vault itself."
            },
            ActionRow(changePassword, changeKey),
            Subheading("Remembered key file location"), keyStatus, ActionRow(rememberKey, clearKey),
            Subheading("Protected key copy on this computer"),
            SupportingText(managed.Configured ? "A protected key file copy is enrolled for this Windows user." : "No protected key file copy is enrolled."),
            ActionRow(importKey, removeKey), SupportingText("Keep the original key file independently of this Windows account and computer."),
            .. HelloSettings(stored, action => { next = action; CompleteScreen(ContentDialogResult.Secondary); })]);
        var verified = stored.LastVerified is { } time ? $"Last verified {time.ToLocalTime():g}" : "No verified synchronization recorded.";
        foreach (var control in new FrameworkElement[] { username, Subheading("WebDAV password"), credentialStatus, password, clear, StoredPasswordWarning() })
            webDavGroup.Children.Add(control);
        UpdateStorage();
        var synchronization = ScreenSection("Synchronization",
            Subheading("Status"), SupportingText(stored.Id == profile?.Id ? model.SyncStatus : stored.LastStatus ?? RememberedVaultStatus(stored)),
            SupportingText(verified),
            Subheading("Connection"), storage.View, address.View, webDavGroup);
        // Vault Properties: the last tab, for the vault that is open (its details come from the authenticated database).
        FrameworkElement propertiesView = model.IsUnlocked && profile?.Id == stored.Id
            ? await VaultPropertiesView(stored)
            : ScreenSection("Properties", SupportingText("Unlock this vault to see its database properties."));
        var fields = SettingsCategories(true, ("General", general), ("Authentication", authentication),
            ("Synchronization", synchronization), ("Properties", propertiesView));

        string? Validate()
        {
            if (string.IsNullOrWhiteSpace(name.Text)) return "Enter a friendly name.";
            if (WebDavSelected() && address.Validate() is { } invalid) return "Synchronization: " + invalid;
            return null;
        }
        try
        {
            var current = model.IsUnlocked && profile?.Id == stored.Id;
            var result = await ShowScreen(current ? "Current Vault Settings" : "Vault Settings", stored.Name, fields, "Save settings", Validate, name,
                maxWidth: 850, backLabel: "Close", popup: true, popupSize: new(880, 780));
            if (lockRequested) return;
            if (result != ContentDialogResult.Primary)
            {
                password.Password = "";
                if (next is not null) await next();
                return;
            }
            var url = WebDavSelected() ? address.Read()!.AbsoluteUri : null;
            // An unchanged address keeps its saved spelling, so re-saving settings never looks like a new connection.
            if (url is not null && Uri.TryCreate(stored.Endpoint, UriKind.Absolute, out var prior) && prior.AbsoluteUri == url) url = stored.Endpoint;
            var user = url is null ? null : username.Text;
            var scopeChanged = stored.Endpoint != url || stored.WebDavUser != user;
            var replacement = url is null || clear.IsChecked == true ? "" : password.Password.Length > 0 ? password.Password : null;
            var saved = profileStore.Save(stored with
            {
                Name = name.Text.Trim(), Endpoint = url, WebDavUser = user, KeyFilePath = keyPath, AutoSync = true,
                LastSync = scopeChanged ? null : stored.LastSync, LastVerified = scopeChanged ? null : stored.LastVerified,
                LastStatus = scopeChanged ? null : stored.LastStatus
            }, replacement);
            ApplyProfileEdit(saved, scopeChanged);
            if (profile?.Id == saved.Id && model.IsUnlocked)
            {
                if (replacement is not null) sessionSyncCredentials = null;
                await model.Session.UpdateManagedPolicyAsync(saved, replacement is not null, shutdown.Token);
                await RefreshWorkspace();
                if (scopeChanged)
                {
                    model.SetStatus("Unlock this vault again to connect it to WebDAV");
                    reconnectAfterSettings = saved.Endpoint is not null ? saved : null;
                }
                else if (saved.Endpoint is not null) QueueAutomaticSync(reconnect: true);
            }
            VaultDiagnostics.RecordVaultSettingsSaved();
            model.Report("Vault profile updated", "Profile settings saved.");
            if (reconnectAfterSettings is { } reconnect && profile?.Id == reconnect.Id && !lockRequested)
            {
                reconnectAfterSettings = null;
                // Moving to WebDAV sets up the protected local copy, which needs the vault's credentials once.
                if (await Show("Connect to WebDAV now?",
                    "Sparta locks this vault and asks for its master password and key file once, to set up the protected local copy. " +
                    "If the WebDAV file does not exist yet, Sparta then offers to upload this vault.", "Connect now", close: "Later") ==
                    ContentDialogResult.Primary && !lockRequested)
                {
                    var id = reconnect.Id;
                    RunWhenIdle(async () =>
                    {
                        if (lockRequested || profile?.Id != id) return;
                        await RequestLock();
                        if (!model.IsUnlocked && !busy && profileStore.List().SingleOrDefault(item => item.Id == id) is { } latest)
                            await Execute(() => UnlockProfile(latest));
                    }, execute: false);
                }
            }
        }
        finally { password.Password = ""; }
    }

    private void ApplyProfileEdit(VaultProfile saved, bool endpointChanged)
    {
        if (profile?.Id != saved.Id) return;
        if (!endpointChanged)
        {
            profile = saved;
            return;
        }

        ChangeProfileAssociation(saved);
        model.ClearSynchronizationReview();
        model.SetStatus(saved.Endpoint is null ? "Vault open locally" : "New endpoint requires verification");
    }

    private static string ProfileName(VaultSummary active) =>
        active.Name.Length == 0 ? Path.GetFileName(active.Path) : active.Name;

    private static bool SafeFileName(string name) => !string.IsNullOrWhiteSpace(name) &&
        name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 && !name.EndsWith('.') && !name.EndsWith(' ') &&
        !ReservedWindowsName(name.Split('.')[0]);

    private static bool ReservedWindowsName(string stem) => stem.ToUpperInvariant() is "CON" or "PRN" or "AUX" or "NUL" ||
        (stem.Length == 4 && "123456789¹²³".Contains(stem[3]) &&
        (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)));

    // The status bar's "Sign in to WebDAV": opens Current Vault Settings, where the WebDAV password is entered and can be
    // remembered; automatic sync resumes once it is saved.
    private async void SignInWebDav(object sender, RoutedEventArgs args)
    {
        if (profile is { } stored && model.IsUnlocked && currentScreen is null && !model.IsEditingEntry)
            await Execute(() => EditProfile(stored));
    }

    private async void ContextualRecovery(object sender, RoutedEventArgs args)
    {
        if (model.Review?.Reason == SyncReviewReason.CompetingChanges) ReviewConflict(sender, args);
        else await Execute(() => RecoveryWorkspace(model.Review?.RemoteHash));
    }

    /// <summary>A recovery copy as the list shows it.</summary>
    private sealed record RecoveryRow(RecoveryItem Item)
    {
        public string Title => SnapshotReason(Item.Origin);
        public string Description => $"{Title}\n{Summary}";
        public string Summary => $"{Item.LastWriteTime.ToLocalTime():g} · {Item.EncryptedBytes:N0} bytes";

        private static string SnapshotReason(string origin) => origin switch
        {
            "local_saved" or "local_before_save" or "previous_recovery" or "before_switch" or "previous_version" or "Previous local version" => "Previous local version",
            "before_restore" => "Local version before restoration",
            VaultSession.ImportSnapshotRole => "Before import",
            VaultSession.RestoreServerCopyRole => "WebDAV copy before restore",
            "restore_selected" or "restore_verify_local" => "Manually restored version",
            "restore_verify_server" or "publish_readback" or "publish_follow_up" => "Previous server version",
            "two_input_review_local" => "Conflict recovery snapshot · Local",
            "two_input_review_remote" or "two_input_review_readback" => "Conflict recovery snapshot · Server",
            _ when origin.StartsWith("publication_", StringComparison.Ordinal) ||
                origin.StartsWith("two_input_publish_", StringComparison.Ordinal) => "Interrupted synchronization snapshot",
            _ when origin.StartsWith("Historical", StringComparison.Ordinal) => "Previous Sparta version",
            _ => "Encrypted recovery snapshot"
        };
    }

    // The same encrypted bytes can be kept in more than one store or under more than one role. List them once,
    // preferring the WebDAV copy taken before a restore, then the most recent record.
    internal static IReadOnlyList<RecoveryItem> DistinctRecoveryCopies(IEnumerable<RecoveryItem> copies) => copies
        .GroupBy(item => item.Hash, StringComparer.OrdinalIgnoreCase)
        .Select(same => same.OrderByDescending(item => item.Origin == VaultSession.RestoreServerCopyRole)
            .ThenByDescending(item => item.LastWriteTime).First())
        .OrderByDescending(item => item.LastWriteTime)
        .ToArray();

    /// <summary>
    /// The Recovery Center: the vault's encrypted copies, a comparison of the selected one with the current vault, and
    /// the actions Restore, Export and Open folder.
    /// </summary>
    private async Task RecoveryWorkspace(string? focusHash = null)
    {
        var copies = DistinctRecoveryCopies(await model.Session.RecoveryAsync(shutdown.Token));
        var webDav = profile is { Endpoint: not null } && model.Active?.CanEdit == true ? profile : null;
        if (copies.Count == 0)
        {
            if (await ShowScreen("Recovery Center", "", ScreenSection("No snapshots for this vault",
                    SupportingText("Sparta keeps encrypted copies before important saves, reconciliation and publication.")),
                    webDav is null ? null : ReplaceLocalLabel, backLabel: "Close") == ContentDialogResult.Primary &&
                webDav is not null && !lockRequested)
                await ConfirmAndReplaceLocalFromWebDav(webDav);
            return;
        }
        // Same layout and rhythm as Synchronization conflict review: a checklist of snapshots on the left, and on the
        // right the selected snapshot with its actions above a side-by-side comparison with the current vault (what
        // restoring would change), loaded when a snapshot is selected. Restore is the screen's primary action.
        var rows = copies.Select(item => new RecoveryRow(item)).ToArray();
        var list = new ListView
        {
            ItemsSource = rows, SelectionMode = ListViewSelectionMode.Single,
            ItemTemplate = (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
                "<DataTemplate xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\"><StackPanel Spacing=\"1\" Padding=\"0,6\">" +
                "<TextBlock Text=\"{Binding Title}\" FontWeight=\"SemiBold\" TextTrimming=\"CharacterEllipsis\"/>" +
                "<TextBlock Text=\"{Binding Summary}\" FontSize=\"12\" Opacity=\"0.75\"/></StackPanel></DataTemplate>"),
            SelectedIndex = Math.Max(0, Array.FindIndex(rows, row => row.Item.Hash == focusHash))
        };
        AutomationProperties.SetName(list, "Encrypted snapshots");
        var count = SupportingText(copies.Count == 1 ? "1 encrypted snapshot" : $"{copies.Count} encrypted snapshots");
        var sorting = new ComboBox { ItemsSource = new[] { "Newest first", "Oldest first", "Largest first" }, SelectedIndex = 0, MinWidth = 140 };
        AutomationProperties.SetName(sorting, "Sort snapshots");
        sorting.SelectionChanged += (_, _) =>
        {
            var selection = (list.SelectedItem as RecoveryRow)?.Item.Hash;
            var sorted = (sorting.SelectedIndex switch
            {
                1 => copies.OrderBy(item => item.LastWriteTime),
                2 => copies.OrderByDescending(item => item.EncryptedBytes),
                _ => copies.OrderByDescending(item => item.LastWriteTime)
            }).Select(item => new RecoveryRow(item)).ToArray();
            list.ItemsSource = sorted;
            list.SelectedItem = sorted.FirstOrDefault(row => row.Item.Hash == selection) ?? sorted[0];
        };
        var checklistHeader = Panel();
        checklistHeader.Children.Add(count);
        checklistHeader.Children.Add(sorting);
        var checklist = new Grid { RowSpacing = 6 };
        checklist.RowDefinitions.Add(new() { Height = GridLength.Auto });
        checklist.RowDefinitions.Add(new());
        checklist.Children.Add(checklistHeader);
        Grid.SetRow(list, 1);
        checklist.Children.Add(list);

        var action = -1;
        RecoveryItem? target = null;
        void Choose(int index)
        {
            if (list.SelectedItem is not RecoveryRow { Item: var item }) return;
            target = item;
            action = index;
            CompleteScreen(ContentDialogResult.Secondary);
        }
        static StackPanel Labelled(string glyph, string label) => new()
        {
            Orientation = Orientation.Horizontal, Spacing = 8,
            Children = { new FontIcon { Glyph = glyph, FontSize = 15 }, new TextBlock { Text = label } }
        };
        DropDownButton Menu(string glyph, string label, params (string Glyph, string Text, int Index)[] items)
        {
            var flyout = new MenuFlyout { Placement = Microsoft.UI.Xaml.Controls.Primitives.FlyoutPlacementMode.BottomEdgeAlignedLeft };
            foreach (var (itemGlyph, text, index) in items)
            {
                var entry = new MenuFlyoutItem { Text = text, Icon = new FontIcon { Glyph = itemGlyph } };
                entry.Click += (_, _) => Choose(index);
                flyout.Items.Add(entry);
            }
            var button = new DropDownButton { Content = Labelled(glyph, label), Flyout = flyout };
            AutomationProperties.SetName(button, label);
            return button;
        }
        var restoreLabel = profile?.Endpoint is not null ? "Restore over WebDAV" : "Restore this version";
        var restore = ScreenAction(restoreLabel, primary: true);
        restore.IsEnabled = model.Active?.CanEdit == true;
        ToolTipService.SetToolTip(restore, profile?.Endpoint is not null
            ? "Restore the selected version and replace the WebDAV version after you confirm"
            : "Restore the selected version as the current vault");
        // 1.1: the other direction. Not tied to a snapshot: it takes the current WebDAV version.
        var replaceLocal = false;
        FrameworkElement[]? replaceAction = null;
        if (webDav is not null)
        {
            var replace = ScreenAction(ReplaceLocalLabel);
            ToolTipService.SetToolTip(replace, "Replace the local copy on this device with the current WebDAV version after you confirm");
            replace.Click += (_, _) => { replaceLocal = true; CompleteScreen(ContentDialogResult.Secondary); };
            replaceAction = [replace];
        }
        var selectedTitle = new TextBlock { TextWrapping = TextWrapping.Wrap, Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(selectedTitle, AutomationHeadingLevel.Level2);
        var selectedSummary = SupportingText("");
        var heading = new StackPanel { Spacing = 6 };
        heading.Children.Add(selectedTitle);
        // The comparison already shows what the snapshot holds and its hash, so one menu is enough.
        heading.Children.Add(WithActions(selectedSummary,
            Menu("\uE8FD", "Recovery actions", ("\uEDE1", "Export encrypted copy", 1), ("\uE838", "Open recovery folder", 3))));
        var comparison = Panel();
        var compareScroll = new ScrollViewer { Content = comparison, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalContentAlignment = HorizontalAlignment.Stretch };
        AutomationProperties.SetName(compareScroll, "Selected snapshot comparison");
        var detailPane = new Grid { RowSpacing = 8 };
        detailPane.RowDefinitions.Add(new() { Height = GridLength.Auto });
        detailPane.RowDefinitions.Add(new());
        detailPane.Children.Add(heading);
        Grid.SetRow(compareScroll, 1);
        detailPane.Children.Add(compareScroll);

        var panel = new Grid { ColumnSpacing = 18, RowSpacing = 12 };
        panel.ColumnDefinitions.Add(new() { Width = new GridLength(268) });
        panel.ColumnDefinitions.Add(new());
        panel.RowDefinitions.Add(new());
        panel.RowDefinitions.Add(new() { Height = new GridLength(0) });
        panel.Children.Add(checklist);
        panel.Children.Add(detailPane);
        Grid.SetColumn(detailPane, 1);
        panel.SizeChanged += (_, args) =>
        {
            var narrow = args.NewSize.Width < 665;
            panel.ColumnDefinitions[0].Width = narrow ? new GridLength(1, GridUnitType.Star) : new GridLength(268);
            panel.ColumnDefinitions[1].Width = narrow ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
            panel.RowDefinitions[0].Height = narrow ? new GridLength(170) : new GridLength(1, GridUnitType.Star);
            panel.RowDefinitions[1].Height = narrow ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
            Grid.SetColumn(detailPane, narrow ? 0 : 1);
            Grid.SetRow(detailPane, narrow ? 1 : 0);
        };

        var version = 0;
        static string FieldName(string field) => field switch { "UserName" => "Username", "URL" => "Website", _ => field };
        static FrameworkElement Side(string title, params string[] lines)
        {
            var card = Panel();
            card.Children.Add(new TextBlock { Text = title, Style = SpartaStyle("SpartaSectionTitle") });
            foreach (var line in lines) card.Children.Add(SupportingText(line));
            return new Border { Style = SpartaStyle("SpartaCard"), Child = card };
        }
        async Task LoadComparison(RecoveryRow row)
        {
            var load = ++version;
            selectedTitle.Text = row.Title;
            selectedSummary.Text = row.Summary;
            comparison.Children.Clear();
            comparison.Children.Add(WithActions(SupportingText("Authenticating the snapshot to compare it with the current vault…"),
                new ProgressRing { IsActive = true, Width = 20, Height = 20 }));
            try
            {
                var result = await model.Session.CompareSnapshotAsync(row.Item, shutdown.Token);
                if (load != version || lockRequested) return;
                comparison.Children.Clear();
                var item = row.Item;
                var info = result.Inspection;
                var columns = new Grid { ColumnSpacing = 14 };
                columns.ColumnDefinitions.Add(new());
                columns.ColumnDefinitions.Add(new());
                var left = Side("This snapshot", item.LastWriteTime.ToLocalTime().ToString("G"), $"{info.Entries:N0} entries · {info.Groups:N0} groups",
                    $"{item.EncryptedBytes:N0} encrypted bytes");
                var right = Side("Current vault", "Open now", $"{result.CurrentEntries:N0} entries",
                    result.Differences.Count == 0 ? "Same entries as this snapshot" : "");
                Grid.SetColumn(right, 1);
                columns.Children.Add(left);
                columns.Children.Add(right);
                comparison.Children.Add(columns);

                var changes = Panel();
                changes.Children.Add(new TextBlock { Text = result.Differences.Count == 0 ? "Restoring changes no entries"
                    : result.Differences.Count == 1 ? "Restoring changes 1 entry" : $"Restoring changes {result.Differences.Count} entries",
                    Style = SpartaStyle("SpartaSectionTitle") });
                foreach (var difference in result.Differences.Take(200))
                {
                    var effect = difference.SnapshotTitle is null ? "Not in this snapshot · removed by restoring"
                        : difference.CurrentTitle is null ? "Only in this snapshot · brought back by restoring"
                        : "Different · " + string.Join(", ", difference.Fields.Select(FieldName));
                    var line = new StackPanel { Spacing = 1, Children =
                    {
                        new TextBlock { Text = difference.Title, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis },
                        SupportingText(effect)
                    } };
                    AutomationProperties.SetName(line, $"{difference.Title}, {effect}");
                    changes.Children.Add(line);
                }
                if (result.Differences.Count > 200) changes.Children.Add(SupportingText($"… and {result.Differences.Count - 200} more"));
                comparison.Children.Add(new Border { Style = SpartaStyle("SpartaCard"), Child = changes });

                comparison.Children.Add(Side("Snapshot details",
                    $"Store  {item.Store} · Checkpoint  {row.Title}",
                    $"KDBX {info.KdbxVersion >> 16}.{info.KdbxVersion & 0xffff} · {info.Cipher} · {info.KeyDerivation}{(info.CanRewrite ? "" : " · read-only")}",
                    $"Vault identity  {item.VaultIdentity}", $"Encrypted SHA-256  {item.Hash}"));
            }
            catch (VaultOperationException failure)
            {
                if (load != version || lockRequested) return;
                comparison.Children.Clear();
                var retry = ScreenAction("Retry comparison");
                retry.Click += async (_, _) => await LoadComparison(row);
                comparison.Children.Add(SupportingText("This snapshot could not be authenticated with the current vault credentials. " + failure.Message));
                comparison.Children.Add(retry);
            }
            catch (OperationCanceledException) { }
        }
        list.SelectionChanged += async (_, _) => { if (list.SelectedItem is RecoveryRow row) await LoadComparison(row); };
        list.Loaded += async (_, _) => { if (version == 0 && list.SelectedItem is RecoveryRow row) await LoadComparison(row); };

        ContentDialogResult closed;
        try
        {
            closed = await ShowScreen("Recovery Center",
                webDav is null ? "Choose an encrypted snapshot to compare with the current vault, then restore it if it is the version you need."
                    : "Choose an encrypted snapshot to compare with the current vault, then restore it if it is the version you need. " +
                      "To use the WebDAV version on this device instead, select Replace local with WebDAV.", panel,
                restoreLabel, initialFocus: list, primaryButton: restore, maxWidth: 1240, fillBody: true, backLabel: "Close",
                stepActions: replaceAction);
        }
        finally { version++; comparison.Children.Clear(); }
        if (replaceLocal)
        {
            if (webDav is not null && !lockRequested) await ConfirmAndReplaceLocalFromWebDav(webDav);
            return;
        }
        if (closed == ContentDialogResult.Primary && list.SelectedItem is RecoveryRow { Item: var chosen })
        {
            target = chosen;
            action = 2;
        }
        if (target is not { } selected || lockRequested) return;
        switch (action)
        {
            // Inspect is no longer a separate action: selecting a snapshot authenticates and compares it.
            case 1:
                if (await PickDestinationFolder() is not { } destination) return;
                await model.Session.ExportSnapshotAsync(selected, Path.Combine(destination, $"Sparta-recovery-{selected.ShortId}.kdbx"), shutdown.Token);
                model.Report("Encrypted copy exported", "The export remains protected by the original vault credentials.", InfoBarSeverity.Success);
                break;
            case 2:
                await ConfirmAndRestore(selected);
                break;
            case 3:
                var folder = await model.Session.RecoveryDirectoryAsync(shutdown.Token);
                Directory.CreateDirectory(folder);
                OpenDirectory(folder);
                break;
        }
    }

    private async void ReviewConflict(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Review is not { } review) return;
        var panel = Panel();
        panel.Children.Add(SupportingText(new SyncOutcome(SyncResult.ReviewRequired, Review: review).Description));
        panel.Children.Add(new Expander { Header = "Technical details", Content = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true,
            Text = $"Reason  {review.Reason}\nEvidence  {review.Cause}\nLocal  {review.LocalHash}\nRemote  {review.RemoteHash ?? "Unavailable"}\nBaseline  {review.BaselineHash ?? "Unavailable"}"
        } });
        var recovery = ScreenAction("Inspect or export encrypted recovery");
        var openRecovery = false;
        recovery.Click += (_, _) => { openRecovery = true; activeDialog?.Hide(); };
        panel.Children.Add(recovery);
        var candidates = review.Reason == SyncReviewReason.CompetingChanges && review.RemoteHash is not null
            ? await model.Session.InspectConflictAsync(review, shutdown.Token) : [];
        if (review is { DirectEntryResolution: true, BaselineHash: null } && candidates.Any(item => item.CanChooseRemote))
        {
            await ReviewEntryBatch(review, candidates.Where(item => item.CanChooseRemote).ToArray());
            return;
        }
        var entries = new ListView
        {
            ItemsSource = candidates, DisplayMemberPath = nameof(ConflictEntry.Label), MaxHeight = 230,
            SelectionMode = ListViewSelectionMode.Single
        };
        if (candidates.Count != 0) panel.Children.Add(entries);
        var result = await Show("Synchronization conflict review", panel, candidates.Any(entry => entry.CanChooseRemote) ? "Review selected entry" : null);
        if (lockRequested) return;
        if (openRecovery) { await RecoveryWorkspace(review.RemoteHash); return; }
        if (result != ContentDialogResult.Primary || entries.SelectedItem is not ConflictEntry { CanChooseRemote: true } chosen) return;
        var choice = new ComboBox { Header = "Revision to keep", ItemsSource = new[] { "Local revision", "Remote revision" } };
        choice.SelectedIndex = review.BaselineHash is null ? -1 : 1;
        choice.IsEnabled = review.BaselineHash is null;
        var selection = await ShowScreen("Choose an entry revision",
            "The selected entry changes locally. Sparta retains both encrypted inputs. Other entries still require reconciliation.",
            choice, "Confirm entry revision", () => choice.SelectedIndex < 0 ? "Select a revision." : null, choice);
        if (selection != ContentDialogResult.Primary || lockRequested) return;
        await model.Session.ChooseConflictEntryAsync(review, chosen.Id, choice.SelectedIndex == 1, shutdown.Token);
        await RefreshWorkspace();
        model.SetSynchronization(new(SyncResult.LocalChangesSaved));
        model.SetStatus("Saved locally · Synchronization pending");
        QueueAutomaticSync(trigger: "conflict_resolution");
    });

    private Action? hideConflictValues;

    /// <summary>
    /// The conflict review: entries on the left, a side-by-side comparison on the right, one decision each. Nothing is
    /// applied until every entry has a decision. Decisions from an earlier review are kept for entries that have not
    /// changed since.
    /// </summary>
    private async Task ReviewEntryBatch(SyncReview review, ConflictEntry[] candidates,
        IReadOnlyDictionary<Guid, (string Stamp, bool KeepRemote)>? prior = null)
    {
        StopAutomaticSync();
        var decisions = new Dictionary<Guid, bool>();
        foreach (var candidate in candidates)
        {
            if (candidate.RevisionStamp is { } stamp && prior?.TryGetValue(candidate.Id, out var saved) == true && saved.Stamp == stamp)
                decisions.Add(candidate.Id, saved.KeepRemote);
        }
        var entries = new ListView { SelectionMode = ListViewSelectionMode.Single };
        AutomationProperties.SetName(entries, "Entries requiring conflict review");
        var marks = new List<(ListViewItem Row, FontIcon Mark, TextBlock State)>();
        var accessibility = new Windows.UI.ViewManagement.AccessibilitySettings();
        var checkedMark = new Microsoft.UI.Xaml.Media.SolidColorBrush(Shell.ActualTheme == ElementTheme.Dark
            ? Windows.UI.Color.FromArgb(255, 115, 216, 139) : Windows.UI.Color.FromArgb(255, 13, 115, 48));
        for (var index = 0; index < candidates.Length; index++)
        {
            var entry = candidates[index];
            var title = entry.LocalTitle == entry.RemoteTitle ? entry.LocalTitle : $"{entry.LocalTitle} / {entry.RemoteTitle}";
            var row = new ListViewItem { HorizontalContentAlignment = HorizontalAlignment.Stretch, Tag = entry };
            AutomationProperties.SetName(row, title);
            var glyph = new FontIcon { FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Segoe Fluent Icons"), FontSize = 16 };
            var state = SupportingText("");
            var rowText = new StackPanel { Spacing = 1 };
            rowText.Children.Add(new TextBlock { Text = title, TextTrimming = TextTrimming.CharacterEllipsis,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
            rowText.Children.Add(state);
            row.Content = WithActions(rowText, glyph);
            marks.Add((row, glyph, state));
            entries.Items.Add(row);
        }
        var count = SupportingText("");
        var progress = new ProgressBar { Maximum = candidates.Length };
        AutomationProperties.SetName(progress, "Conflict decisions progress");
        var comparison = Panel();
        var differencesOnly = new CheckBox { Content = "Show differences only", IsChecked = true };
        Action? renderCurrentComparison = null;
        differencesOnly.Checked += (_, _) => renderCurrentComparison?.Invoke();
        differencesOnly.Unchecked += (_, _) => renderCurrentComparison?.Invoke();
        var previous = ScreenAction("Previous");
        var next = ScreenAction("Next");
        var keepLocal = ScreenAction("Keep local");
        var keepRemote = ScreenAction("Keep remote");
        var apply = ScreenAction("Apply all decisions", primary: true);
        var differences = SupportingText("");
        var selectedTitle = new TextBlock { TextWrapping = TextWrapping.Wrap, Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(selectedTitle, AutomationHeadingLevel.Level2);
        var checklistHeader = Panel();
        checklistHeader.Children.Add(WithActions(count, previous, next));
        checklistHeader.Children.Add(progress);
        var checklist = new Grid { RowSpacing = 6 };
        checklist.RowDefinitions.Add(new() { Height = GridLength.Auto });
        checklist.RowDefinitions.Add(new());
        checklist.Children.Add(checklistHeader);
        Grid.SetRow(entries, 1);
        checklist.Children.Add(entries);

        var heading = new StackPanel { Spacing = 6 };
        heading.Children.Add(selectedTitle);
        heading.Children.Add(WithActions(differences, keepLocal, keepRemote));
        heading.Children.Add(differencesOnly);
        var compareScroll = new ScrollViewer { Content = comparison, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalContentAlignment = HorizontalAlignment.Stretch };
        AutomationProperties.SetName(compareScroll, "Selected entry comparison");
        var detailPane = new Grid { RowSpacing = 8 };
        detailPane.RowDefinitions.Add(new() { Height = GridLength.Auto });
        detailPane.RowDefinitions.Add(new());
        detailPane.Children.Add(heading);
        Grid.SetRow(compareScroll, 1);
        detailPane.Children.Add(compareScroll);

        var panel = new Grid { ColumnSpacing = 18, RowSpacing = 12 };
        panel.ColumnDefinitions.Add(new() { Width = new GridLength(268) });
        panel.ColumnDefinitions.Add(new());
        panel.RowDefinitions.Add(new());
        panel.RowDefinitions.Add(new() { Height = new GridLength(0) });
        panel.Children.Add(checklist);
        panel.Children.Add(detailPane);
        Grid.SetColumn(detailPane, 1);
        panel.SizeChanged += (_, args) =>
        {
            var narrow = args.NewSize.Width < 665;
            panel.ColumnDefinitions[0].Width = narrow ? new GridLength(1, GridUnitType.Star) : new GridLength(268);
            panel.ColumnDefinitions[1].Width = narrow ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
            panel.RowDefinitions[0].Height = narrow ? new GridLength(142) : new GridLength(1, GridUnitType.Star);
            panel.RowDefinitions[1].Height = narrow ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
            Grid.SetColumn(detailPane, narrow ? 0 : 1);
            Grid.SetRow(detailPane, narrow ? 1 : 0);
        };

        const string Mask = "••••••••";
        var version = 0;
        var renderVersion = 0;
        var loading = false;
        var comparisonAvailable = false;
        void RefreshActions()
        {
            var index = entries.SelectedIndex;
            previous.IsEnabled = index > 0;
            next.IsEnabled = index >= 0 && index + 1 < candidates.Length;
            keepLocal.IsEnabled = keepRemote.IsEnabled = comparisonAvailable && !loading && index >= 0;
            var remaining = candidates.Length - decisions.Count;
            apply.IsEnabled = remaining == 0 && !loading && comparisonAvailable;
            var applyText = remaining == 0 ? "Apply all decisions and synchronize" : $"Apply all decisions ({remaining} remaining)";
            apply.Content = applyText;
            AutomationProperties.SetName(apply, applyText);
            count.Text = $"{decisions.Count} of {candidates.Length} reviewed · {remaining} pending";
            progress.Value = decisions.Count;
            for (var rowIndex = 0; rowIndex < marks.Count; rowIndex++)
            {
                var (row, mark, state) = marks[rowIndex];
                var chosen = decisions.TryGetValue(candidates[rowIndex].Id, out var chooseRemote);
                state.Text = chosen ? chooseRemote ? "Keep remote" : "Keep local" : "Pending review";
                mark.Glyph = chosen ? "\uE73A" : "\uE739";
                if (chosen && !accessibility.HighContrast) mark.Foreground = checkedMark;
                else mark.ClearValue(FontIcon.ForegroundProperty);
                AutomationProperties.SetItemStatus(row, state.Text);
            }
            differences.Text = entries.SelectedItem is ListViewItem { Tag: ConflictEntry entry }
                ? decisions.TryGetValue(entry.Id, out var remote) ? remote ? "Keeping remote" : "Keeping local" : "Choose the revision to keep"
                : "";
        }
        void Choose(bool remote)
        {
            if (!comparisonAvailable || entries.SelectedItem is not ListViewItem { Tag: ConflictEntry selected }) return;
            decisions[selected.Id] = remote;
            RefreshActions();
            for (var offset = 1; offset < candidates.Length; offset++)
            {
                var pending = (entries.SelectedIndex + offset) % candidates.Length;
                if (decisions.ContainsKey(candidates[pending].Id)) continue;
                entries.SelectedIndex = pending;
                entries.ScrollIntoView(entries.SelectedItem);
                break;
            }
        }
        previous.Click += (_, _) => entries.SelectedIndex--;
        next.Click += (_, _) => entries.SelectedIndex++;
        keepLocal.Click += (_, _) => Choose(false);
        keepRemote.Click += (_, _) => Choose(true);

        async Task LoadComparison(ConflictEntry selected)
        {
            var load = ++version;
            hideConflictValues?.Invoke();
            hideConflictValues = null;
            renderCurrentComparison = null;
            comparison.Children.Clear();
            selectedTitle.Text = selected.LocalTitle == selected.RemoteTitle
                ? selected.LocalTitle : $"{selected.LocalTitle} / {selected.RemoteTitle}";
            var loadingMessage = SupportingText("Loading authenticated revisions…");
            AutomationProperties.SetLiveSetting(loadingMessage, AutomationLiveSetting.Polite);
            comparison.Children.Add(loadingMessage);
            compareScroll.ChangeView(null, 0, null);
            loading = true;
            comparisonAvailable = false;
            RefreshActions();
            try
            {
                var detail = await model.Session.CompareConflictEntryAsync(review, selected.Id, shutdown.Token);
                if (lockRequested || load != version) return;
                renderCurrentComparison = Render;
                Render();
                comparisonAvailable = true;

                void Render()
                {
                    var render = ++renderVersion;
                    hideConflictValues?.Invoke();
                    comparison.Children.Clear();
                    var revealed = new Dictionary<TextBlock, Button>();
                    hideConflictValues = () =>
                    {
                        foreach (var (value, button) in revealed)
                        {
                            value.Text = Mask;
                            button.IsEnabled = false;
                            button.Tag = null;
                        }
                        revealed.Clear();
                    };

                    AddPair(Revision("Local revision", detail.LocalModified, detail.LocalHistory),
                        Revision("Remote revision", detail.RemoteModified, detail.RemoteHistory));
                    foreach (var field in detail.Fields.Where(field => differencesOnly.IsChecked != true || field.Different))
                    {
                        var indicator = field.Different ? "Different" : "Identical";
                        if (field.Different && field.LocalAttributeProtected != field.RemoteAttributeProtected)
                            indicator += " · Protection differs";
                        var label = new TextBlock
                        {
                            Text = $"{field.Name} · {indicator}",
                            TextWrapping = TextWrapping.Wrap,
                            FontWeight = field.Different ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal
                        };
                        comparison.Children.Add(label);
                        AddPair(FieldValue(field, remoteSide: false), FieldValue(field, remoteSide: true));
                    }
                    if (differencesOnly.IsChecked != true || detail.DifferentAttachments.Count != 0)
                        AddPair(Attachments(detail.LocalAttachments), Attachments(detail.RemoteAttachments));
                    // 1.1.4: names each kind of difference (never its values), so a choice need not be a guess.
                    if (selected.ChangedFields.Where(name => ConflictDifferences.Categories.Contains(name) || name == "History, attachments or metadata").ToArray() is { Length: > 0 } other)
                        comparison.Children.Add(SupportingText("Also different between these revisions: " + string.Join(", ", other) + "."));

                    FrameworkElement FieldValue(ConflictField field, bool remoteSide)
                    {
                        var masked = remoteSide ? field.RemoteProtected : field.LocalProtected;
                        var value = remoteSide ? field.RemoteValue : field.LocalValue;
                        var protectedAttribute = remoteSide ? field.RemoteAttributeProtected : field.LocalAttributeProtected;
                        var otherProtected = remoteSide ? field.LocalAttributeProtected : field.RemoteAttributeProtected;
                        var valueText = masked ? Mask : DisplayValue(value);
                        if (field.Different && protectedAttribute != otherProtected && (masked || value is not null))
                            valueText += protectedAttribute ? " · Protected" : " · Unprotected";
                        var text = SupportingText(valueText);
                        var copy = ScreenAction("Copy");
                        AutomationProperties.SetName(copy, $"Copy {field.Name} from {(remoteSide ? "remote" : "local")} revision");
                        copy.IsEnabled = !masked && value is not null;
                        copy.Click += (_, _) =>
                        {
                            if (load == version && render == renderVersion && !lockRequested)
                                CopySecret(masked ? (string)copy.Tag : value!);
                        };
                        if (!masked) return WithActions(text, copy);
                        AutomationProperties.SetName(text, "Protected value");
                        var reveal = ScreenAction("Reveal");
                        AutomationProperties.SetName(reveal, $"Reveal {field.Name} in {(remoteSide ? "remote" : "local")} revision");
                        reveal.Click += async (_, _) =>
                        {
                            if (revealed.Remove(text))
                            {
                                text.Text = valueText;
                                copy.IsEnabled = false;
                                copy.Tag = null;
                                return;
                            }
                            reveal.IsEnabled = false;
                            try
                            {
                                var cleartext = await model.Session.RevealConflictFieldAsync(review, selected.Id, field.Name, remoteSide, shutdown.Token);
                                if (lockRequested || load != version || render != renderVersion) return;
                                text.Text = DisplayValue(cleartext);
                                revealed.Add(text, copy);
                                copy.IsEnabled = cleartext is not null;
                                copy.Tag = cleartext;
                                ArmPasswordReveal();
                            }
                            catch (VaultOperationException failure) { model.Report("Value unavailable", failure.Message); }
                            catch (OperationCanceledException) { }
                            finally { reveal.IsEnabled = true; }
                        };
                        var fieldPanel = Panel();
                        fieldPanel.Children.Add(text);
                        fieldPanel.Children.Add(WithActions(SupportingText(""), reveal, copy));
                        return fieldPanel;
                    }

                    FrameworkElement Attachments(IReadOnlyList<string> names) =>
                        ScreenSection("Attachments", SupportingText(names.Count == 0 ? "(Absent)" :
                            string.Join(Environment.NewLine, names.Select(name =>
                                detail.DifferentAttachments.Contains(name) ? $"{name} · Different" : name))));

                    void AddPair(FrameworkElement local, FrameworkElement remote)
                    {
                        var columns = new Grid { ColumnSpacing = 14 };
                        columns.ColumnDefinitions.Add(new());
                        columns.ColumnDefinitions.Add(new());
                        Grid.SetColumn(remote, 1);
                        columns.Children.Add(local);
                        columns.Children.Add(remote);
                        comparison.Children.Add(columns);
                    }
                }
            }
            catch (VaultOperationException failure)
            {
                if (!lockRequested && load == version)
                {
                    comparison.Children.Clear();
                    var retry = ScreenAction("Retry comparison");
                    retry.Click += async (_, _) => await LoadComparison(selected);
                    comparison.Children.Add(SupportingText("The selected revisions could not be loaded. " + failure.Message));
                    comparison.Children.Add(retry);
                }
            }
            catch (OperationCanceledException) { }
            finally
            {
                if (load == version) { loading = false; RefreshActions(); }
            }
        }

        static string DisplayValue(string? value) => value is null ? "(Absent)" : value.Length == 0 ? "(Empty)" : value;
        static FrameworkElement Revision(string title, DateTimeOffset? time, int history) =>
            ScreenSection(title, SupportingText(time?.ToLocalTime().ToString("G") ?? "(Unavailable)"),
                SupportingText(history == 1 ? "1 historical revision" : $"{history} historical revisions"));

        entries.SelectionChanged += async (_, _) =>
        {
            if (entries.SelectedItem is ListViewItem { Tag: ConflictEntry selected }) await LoadComparison(selected);
        };
        entries.Loaded += async (_, _) =>
        {
            if (version == 0 && entries.SelectedItem is ListViewItem { Tag: ConflictEntry selected })
                await LoadComparison(selected);
        };
        var changed = false;
        ContentDialogResult result;
        try
        {
            entries.SelectedIndex = Array.FindIndex(candidates, entry => !decisions.ContainsKey(entry.Id));
            if (entries.SelectedIndex < 0) entries.SelectedIndex = 0;
            RefreshActions();
            result = await ShowScreen("Synchronization conflict review",
                "Choose all revisions before applying the changes together.", panel, "Apply all decisions",
                () => decisions.Count == candidates.Length ? null : "Choose a revision for each unresolved entry.",
                entries, backLabel: "Cancel", primaryButton: apply, validateAsync: Apply, maxWidth: 1240, fillBody: true);
        }
        finally
        {
            version++;
            hideConflictValues?.Invoke();
            hideConflictValues = null;
            comparison.Children.Clear();
        }

        if (lockRequested) return;
        if (result != ContentDialogResult.Primary)
        {
            await model.Session.CancelConflictReviewAsync(review, decisions.Count, shutdown.Token);
            return;
        }
        if (!changed)
        {
            model.ClearSynchronizationReview();
            model.SetSynchronization(new(SyncResult.LocalChangesSaved));
            model.SetStatus("Saved locally · Synchronization pending");
        }
        if (profile is { } current && SavedSyncRequest(current) is { } request)
            _ = ContinueAfterReview(model.Active, request);
        else await RefreshWorkspace();

        async Task ContinueAfterReview(VaultSummary? active, SyncRequest request)
        {
            bool Current() => model.Active is not null && ReferenceEquals(model.Active, active) && !lockRequested && !closing;
            while (Current() && busy) await Task.Delay(100);
            if (!Current()) return;
            await RunRequestedSynchronization(request, changed ? "reconnection" : "conflict_resolution");
            if (!changed || !Current() || model.Review is not { DirectEntryResolution: true, BaselineHash: null } refreshed ||
                ReferenceEquals(refreshed, review)) return;

            var saved = candidates.Where(entry => decisions.ContainsKey(entry.Id) && entry.RevisionStamp is not null)
                .ToDictionary(entry => entry.Id, entry => (entry.RevisionStamp!, decisions[entry.Id]));
            await Execute(async () =>
            {
                var nextReview = await model.Session.InspectConflictAsync(refreshed, shutdown.Token);
                await ReviewEntryBatch(refreshed, nextReview.Where(entry => entry.CanChooseRemote).ToArray(), saved);
            });
        }

        async Task<string?> Apply(CancellationToken token)
        {
            try
            {
                await model.Session.ResolveConflictEntriesAsync(review, decisions, token);
                return null;
            }
            catch (VaultOperationException failure) when (failure.Code == "conflict_review_changed")
            {
                changed = true;
                return null;
            }
        }
    }

    private async void Diagnostics(object sender, RoutedEventArgs args) => await Execute(ShowDiagnostics);

    private async Task ShowDiagnostics()
    {
        var info = new TextBlock { Text = AboutText(), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
        var panel = DiagnosticsTools(null);
        panel.Children.Insert(0, ScreenSection("Build", info));
        await ShowScreen("Diagnostics", "Review build details and sanitized operation logs.", panel, backLabel: "Close");
    }

    /// <summary>Writes an export to a folder the user picks; null when the user cancels.</summary>
    private async Task<string?> ExportDiagnostics(bool currentSession)
    {
        if (await PickDestinationFolder() is not { } folder || lockRequested) return null;
        var path = Path.Combine(folder, $"Sparta-diagnostics-export-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmssfff}.jsonl");
        await Task.Run(() => VaultDiagnostics.ExportTo(path, currentSession), shutdown.Token);
        return path;
    }

    private async Task<string> DiagnosticText(bool currentSession)
    {
        var data = await Task.Run(() => currentSession ? VaultDiagnostics.ExportCurrentSession() : VaultDiagnostics.Export(), shutdown.Token);
        return $"{AboutText()}\n{data}";
    }

    /// <summary>
    /// Shows a folder in File Explorer. The trailing separator keeps the Windows shell from resolving a folder name to a
    /// program of the same name beside it ("Vaults" and "Vaults.exe").
    /// </summary>
    private static void OpenDirectory(string directory)
    {
        if (!Directory.Exists(directory)) return;
        Process.Start(new ProcessStartInfo(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar)
            { UseShellExecute = true });
    }
}
