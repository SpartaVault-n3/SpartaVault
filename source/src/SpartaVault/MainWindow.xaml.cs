using System.Diagnostics;
using System.Reflection;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace SpartaVault;

/// <summary>
/// The application window and its workflows. It is split into partial files by feature (unlock, editor, sync, recovery,
/// settings, ...) and talks to Core only through VaultSession; WorkspaceViewModel holds what the workspace shows. Files
/// named *Check.cs are the packaged walkthroughs run by the build, never by users.
/// </summary>
public sealed partial class MainWindow : Window
{
    private const string ClipboardMarker = "SpartaVault.SecretOwnership";
    private readonly WorkspaceViewModel model = new();
    private ProfileStore profileStore = new();
    private readonly ManagedKeys managedKeys = new();
    private VaultProfile? activeProfile;
    private VaultProfile? profile
    {
        get => activeProfile;
        set
        {
            activeProfile = value;
            model.SetProfileName(value?.Name);
        }
    }
    private uint clipboardSequence;
    private readonly DispatcherQueueTimer timer;
    private readonly CancellationTokenSource shutdown = new();
    private DateTimeOffset lastActivity = DateTimeOffset.UtcNow;
    private TimeSpan idleTimeout = TimeSpan.FromMinutes(5);
    private string? clipboardToken;
    private DateTimeOffset clipboardExpires;
    private string? endpoint;
    private string? sessionWebDavUser;
    private ContentDialog? activeDialog;
    private volatile bool busy;
    private bool closing;
    private bool lockRequested;
    private int searchVersion;

    public MainWindow()
    {
        InitializeComponent();
        var build = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        VaultDiagnostics.IdentifySession(ReleaseVersion, Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal),
            build?.Split('+', 2).Last());
        Shell.DataContext = model;
        BuildHelpMenu();
        model.PropertyChanged += (_, _) => { UpdateAttachmentActions();
            if (inlineCustomDetail is not null && inlineCustomDetail != model.Detail) hideInlineCustomValue?.Invoke();
            CheckPasswordSelection(); UpdateDetailIcon(); RefreshInlineNotes(); RefreshOneTimePasswords(); };
        if (Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal))
        {
            profileStore = new ProfileStore(Path.Combine(Path.GetTempPath(), $"Sparta-ui-settings-{Environment.ProcessId}-{Guid.NewGuid():N}.json"));
            model.PersistUsage = false;
        }
        if (!Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal))
        {
            try
            {
                preferences = profileStore.Preferences();
                idleTimeout = TimeSpan.FromMinutes(Math.Clamp(preferences.InactivityMinutes, 1, 60));
                Shell.RequestedTheme = (ElementTheme)Math.Clamp(preferences.Theme, 0, 2);
                VaultDiagnostics.Configure(preferences.Logging, preferences.LogRetentionDays);
                model.Sort = preferences.Sort;
                model.SortDescending = preferences.SortDescending;
                // 1.1 B: new protected copies go to the chosen folder (checked again on every use), and an interrupted move,
                // rename or cleanup is completed or undone before any vault is listed.
                VaultSession.UseLocalCopyFolder(preferences.LocalCopyFolder);
                if (VaultSession.ResumeStorageTransitions(profileStore) is { Count: > 0 } pending)
                    model.Report("Storage change pending", string.Join(" ", pending), InfoBarSeverity.Warning);
                _ = Task.Run(() =>
                {
                    try { managedKeys.RetryCleanup(); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    catch (System.Security.SecurityException) { }
                });
                // 1.1 D1: a Windows Hello key whose deletion was not confirmed is deleted again (no prompt needed).
                _ = RetryHelloRevocations(reportOnlyFailures: true);
            }
            catch { model.Report("Settings unavailable", "Using session defaults.", InfoBarSeverity.Warning); }
        }
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(TitleStrip);
        ApplyTitleBackdrop(preferences.TitleBackdrop);
        // The theme is known once the window content loads; the locked screen's scene follows it from then on.
        FollowHighContrast();
        Shell.Loaded += async (_, _) =>
        {
            ApplyHomeScene();
            FocusLockedHome();
            if (!Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal)) await Execute(ShowWelcomeOnce);
        };
        Shell.PreviewKeyDown += GuardAfterWelcome;
        Shell.ActualThemeChanged += (_, _) => ApplyHomeScene();
        EmptyDetailArt.Children.Add(HeroArt(HeroKind.Unlocked, 220));
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1170, 815));
        Shell.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler(Activity), true);
        Shell.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(Activity), true);
        security = StartSecurityMonitor();
        timer = DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromSeconds(2);
        timer.Tick += Tick;
        timer.Start();
        AppWindow.Closing += Closing;
        Activated += WindowActivated;
        AppWindow.Changed += WindowPresenterChanged;
        RefreshHome();
        SetWorkspaceVisible(true);
    }

    internal void QueuePackagedWorkspaceCheck()
    {
        if (!DispatcherQueue.TryEnqueue(VerifyPackagedWorkspace))
            Environment.Exit(1);
    }

    private async void VerifyPackagedWorkspace()
    {
        var log = CheckLog();
        StartCheckWatchdog();
        try { BeginCheckOwnership(); }
        catch (Exception error)
        {
            // Without its ownership ledger the check could not tell its own resources apart, so it does not run.
            File.AppendAllText(log, "check_ownership_unavailable " + error.GetType().Name + Environment.NewLine);
            if (Interlocked.CompareExchange(ref checkFinishing, FinishingNormally, Running) == Running) Environment.Exit(1);
            return;
        }
        int code;
        try { code = await CheckPackagedWorkspace(log); }
        catch (Exception error)
        {
            // Type, message and stack of the check code: synthetic data only, no secrets reach these messages.
            File.AppendAllText(log, error.ToString() + Environment.NewLine);
            code = 1;
        }
        // A session or power lock during the check invalidates its result (issue #11): fail instead of reporting a pass.
        if (externalLockDuringCheck is { } reason)
        {
            File.AppendAllText(log, $"check_invalidated_by_external_lock reason={reason}{Environment.NewLine}");
            code = code == 0 ? 1 : code;
        }
        // The watchdog may already be failing the check at its deadline; only one path cleans up and exits.
        // The deadline stays armed during this cleanup: if it expires first, the deadline thread ends the process.
        if (Interlocked.CompareExchange(ref checkFinishing, FinishingNormally, Running) != Running) return;
        CheckStep("residue_cleanup");
        // Environment.Exit skips finally blocks, so synthetic credentials and folders are removed before it.
        // A cleanup that could not remove or had to refuse a recorded resource fails the check.
        try
        {
            var residue = DiscardCheckResidue(CheckRunId);
            File.AppendAllText(log, residue + Environment.NewLine);
            if (!residue.Contains(" refused=0 failed=0 ", StringComparison.Ordinal) && code == 0) code = 1;
        }
        catch (Exception error) { File.AppendAllText(log, "check_residue_failed " + error.GetType().Name + Environment.NewLine); code = code == 0 ? 1 : code; }
        watchdog?.Write($"check_exit code={code}");
        Environment.Exit(code);
    }

    private async Task<int> CheckPackagedWorkspace(string log)
    {
        var elapsed = Stopwatch.StartNew();
        File.AppendAllText(log, "window_loaded"+Environment.NewLine);
        CheckStep("window_loaded");
        // Startup ends when the check's own code runs: loading it can take seconds on a first start (issue #11 traces).
        SignalCheckReady();
        // The whole check runs in a known window state on a known display (synthetic checks only).
        await PlaceCheckWindow(1120, "start");
        if (SearchBox is null || EntriesList is null || GroupsList is null ||
            !AboutText().Contains(ReleaseVersion, StringComparison.Ordinal))
            return 1;
        var qaArgs = Environment.GetCommandLineArgs();
        if (qaArgs is [_, "--ui-check", "--check-reopened-fixture", var fixture])
            return await CheckRestartedProfile(fixture);
        var correction = Array.IndexOf(qaArgs, "--correction-ux");
        if (correction > 0)
        {
            if (correction + 1 >= qaArgs.Length || !Path.IsPathFullyQualified(qaArgs[correction + 1])) return 1;
            return await CheckCorrectionWorkspace(qaArgs[correction + 1], log);
        }
        var qaIndex = Array.IndexOf(qaArgs, "--release-ux");
        var fixtureRoot = qaIndex >= 0 && qaIndex + 1 < qaArgs.Length && Path.IsPathFullyQualified(qaArgs[qaIndex + 1])
            ? Path.GetFullPath(qaArgs[qaIndex + 1]) : Path.GetTempPath();
        CheckStep("fixture_folder");
        var folder = Path.Combine(fixtureRoot, "synthetic-" + Path.GetRandomFileName());
        Directory.CreateDirectory(folder);
        checkFixtureFolder = folder;
        var path = Path.Combine(folder, "synthetic.kdbx");
        try
        {
            if (qaArgs.Contains("--opening-measure", StringComparer.Ordinal)) return await MeasureOpening120(folder, log);
            if (qaArgs.Contains("--network-ux", StringComparer.Ordinal)) return await NetworkCheck120(folder, log);
            var screens = Array.IndexOf(qaArgs, "--manual-screens");
            if (screens > 0 && screens + 1 < qaArgs.Length && Path.IsPathFullyQualified(qaArgs[screens + 1]))
                return await MakeManualScreens120(qaArgs[screens + 1], folder, log);
            if (qaArgs.Contains("--help-ux", StringComparer.Ordinal)) return await CheckHelp120(log) ? 0 : 1;
            if (qaArgs.Contains("--welcome-ux", StringComparer.Ordinal)) return await CheckWelcome120(folder, log);
            if (qaArgs.Contains("--welcome-close", StringComparer.Ordinal)) return await CheckWelcomeClosing120(log);
            var noticePictures = Array.IndexOf(qaArgs, "--notice-screens");
            if (noticePictures > 0)
                return noticePictures + 1 < qaArgs.Length && Path.IsPathFullyQualified(qaArgs[noticePictures + 1]) ? await MakeNoticeScreens120(qaArgs[noticePictures + 1], log) : 1;
            var openingPictures = Array.IndexOf(qaArgs, "--opening-screens");
            if (openingPictures > 0)
                return openingPictures + 1 < qaArgs.Length && Path.IsPathFullyQualified(qaArgs[openingPictures + 1])
                    ? await MakeOpeningScreens120(qaArgs[openingPictures + 1], folder, log) : 1;
            var vaultPictures = Array.IndexOf(qaArgs, "--vault-screens");
            if (vaultPictures > 0)
                return vaultPictures + 1 < qaArgs.Length && Path.IsPathFullyQualified(qaArgs[vaultPictures + 1])
                    ? await MakeVaultScreens120(qaArgs[vaultPictures + 1], folder, log) : 1;
            if (qaArgs.Contains("--vaults-ux", StringComparer.Ordinal)) return await CheckVaultScreens120(folder, log);
            if (qaArgs.Contains("--safeguards-ux", StringComparer.Ordinal)) return await CheckSafeguards120(folder, log);
            if (qaArgs.Contains("--opening-ux", StringComparer.Ordinal)) return await CheckOpeningUx120(folder, log);
            CheckStep("create_fixture");
            var created = await model.Session.CreateAsync(path, "Incoming", "Synthetic UI fixture!");
            File.AppendAllText(log, "created"+Environment.NewLine);
            model.Attach(created);
            var group = await model.Session.CreateGroupAsync(created.RootGroup, "Synthetic UI group");
            var item = await model.Session.UpdateEntryAsync(new(null, group, "Synthetic UI entry", "demo@example.test", "https://example.test", "Disposable verification data", "Test secret", "Favorite"));
            await model.Session.UpdateEntryAsync(new(null, group, "Email", "demo@example.test", "", "", ""));
            await model.Session.UpdateEntryAsync(new(null, created.RootGroup, "Software licenses", "", "", "", ""));
            File.AppendAllText(log, "before_save"+Environment.NewLine);
            await model.Session.SaveAsync();
            File.AppendAllText(log, $"saved elapsed_ms={elapsed.ElapsedMilliseconds}{Environment.NewLine}");
            CheckStep("workspace_identity");
            if (!await CheckWorkspaceIdentity(created, log)) return 1;
            await model.Refresh("UI entry");
            var found = model.Entries.Single();
            model.SetDetails(await model.Session.DetailsAsync(found.Id));
            var secret = await model.Session.RevealPasswordAsync(item);
            if (found.Id != item || !model.Groups.Any(value => value.Id == group) || model.Detail?.Notes != "Disposable verification data" ||
                secret != "Test secret" || model.DetailVisibility != Visibility.Visible) return 1;
            CheckStep("packaged_controls");
            return await ExercisePackagedControls(folder, group, item, log, elapsed) ? 0 : 1;
        }
        catch (Exception error)
        {
            File.AppendAllText(log, error + Environment.NewLine);
            return 1;
        }
        finally
        {
            CheckStep("session_dispose");
            await model.Session.DisposeAsync();
            CheckStep("fixture_delete");
            Directory.Delete(folder, recursive: true);
            checkFixtureFolder = null;
            File.AppendAllText(log, $"fixture_removed elapsed_ms={elapsed.ElapsedMilliseconds}{Environment.NewLine}");
        }
    }

    /// <summary>Reads only the unencrypted signature and version, so an older KDBX file is explained before any password prompt.</summary>
    private static string? UnsupportedVaultFormat(string path)
    {
        try
        {
            Span<byte> header = stackalloc byte[12];
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var read = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
            return Sparta.Kdbx.KdbxFile.UnsupportedFormat(header[..read]);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Opens a vault file the user picks. A file that belongs to a remembered vault is opened as that vault, so its
    /// settings and synchronization are not bypassed by accident.
    /// </summary>
    private async Task OpenLocal()
    {
        var file = await PickFile(".kdbx");
        if (file is null)
            return;
        if (UnsupportedVaultFormat(file) is { } unsupported)
        {
            await Show("This vault format is not supported", SupportingText(unsupported), close: "Close");
            return;
        }
        var saved = profileStore.FindByVaultPath(file);
        var localOnly = false;
        // 1.1 B2: the original kept after conversion is never opened as the vault: open the vault, or view the backup read-only.
        if (saved?.RetiredVaultPath is { } kept && string.Equals(Path.GetFullPath(kept), Path.GetFullPath(file), StringComparison.OrdinalIgnoreCase))
        {
            var choice = await Show("This is a kept backup",
                $"{Path.GetFileName(file)} is the original kept when \"{saved.Name}\" moved to WebDAV. Open the vault itself, or view the backup read-only.",
                "Open the vault", close: "View backup read-only");
            if (lockRequested) return;
            if (choice == ContentDialogResult.Primary) await UnlockProfile(saved);
            else await OpenRetiredBackup(saved);
            return;
        }
        if (saved?.Endpoint is not null)
        {
            var options = new RadioButtons { Header = "How to open this vault" };
            options.Items.Add("Open configured vault");
            options.Items.Add("Open as local-only");
            options.SelectedIndex = 0;
            if (await ShowScreen(saved.Name, "This file belongs to a remembered WebDAV vault.", options, "Continue",
                initialFocus: options) != ContentDialogResult.Primary) return;
            if (options.SelectedIndex == 1) localOnly = true;
        }

        if (saved is not null)
        {
            await UnlockProfile(saved, localOnly: localOnly);
            return;
        }
        VaultSummary? opened = null;
        string? remembered = null;
        string? usedKey = null;
        var result = await VaultCredentials(vaultName: Path.GetFileName(file), rememberSelection: path => remembered = path,
            authenticate: async (password, key, usePassword, _, _, token) =>
            {
                opened = await Opening(stop => model.Session.OpenAsync(file, password, key, usePassword, stop), token);
                usedKey = key;
            });
        if (result is null || opened is null || lockRequested)
        {
            if (opened is not null && !lockRequested) await RequestLock();
            return;
        }
        await ShowOpenedVault(opened, null, localOnly);
        await AdviseKeySeparation(null, opened.Path, usedKey);
        RememberVaultFolder(Path.GetDirectoryName(opened.Path));
        if (!lockRequested && profileStore.FindByVaultPath(file) is null)
            await OfferRememberLocalVault(opened, remembered);
    }

    private async Task<bool> OpenPickedVault(string file,
        Func<string?, Task<(string Password, string? KeyFile, bool UsePassword)?>> readCredentials,
        Func<string, VaultProfile?>? findProfile = null, bool localOnly = false)
    {
        var saved = (findProfile ?? profileStore.FindByVaultPath)(file);
        var credentials = await readCredentials(saved?.KeyFilePath);
        if (credentials is not { } value || lockRequested) return false;
        await OpenLocalVault(saved?.VaultPath ?? file, saved, value.Password, value.KeyFile, value.UsePassword, localOnly);
        RememberVaultFolder(Path.GetDirectoryName(model.Active?.Path));
        return true;
    }

    /// <summary>
    /// Asks for the master password and key file. With <paramref name="authenticate"/> the screen stays open until a
    /// vault opens or the user cancels, showing each failure in place. Null when cancelled.
    /// </summary>
    private async Task<(string Password, string? KeyFile, bool UsePassword)?> VaultCredentials(
        string? rememberedKey = null, string? vaultName = null, string provider = "Local device", Action<string?>? rememberSelection = null,
        Func<string, string?, bool, bool, bool, CancellationToken, Task>? authenticate = null, ManagedKeyStatus? managed = null,
        bool offerEnrollment = false, bool startWithOriginal = false, bool routineUnlock = false, bool requiresKey = false,
        Action? recoverStorage = null)
    {
        var panel = Panel();
        var pass = new PasswordBox { Header = "Master password", PasswordRevealMode = PasswordRevealMode.Hidden, MaxLength = MasterPasswordLimit,
            HorizontalAlignment = HorizontalAlignment.Stretch };
        // The same eye toggle as the entry editor.
        var reveal = IconToggle("\uE7B3", "Reveal password");
        reveal.Checked += (_, _) => { pass.PasswordRevealMode = PasswordRevealMode.Visible; Relabel(reveal, "\uED1A", "Hide password"); ArmPasswordReveal(); };
        reveal.Unchecked += (_, _) => { pass.PasswordRevealMode = PasswordRevealMode.Hidden; Relabel(reveal, "\uE7B3", "Reveal password"); };
        var usePassword = new CheckBox { Content = "Use a master password", IsChecked = managed?.UsesPassword ?? true };
        pass.IsEnabled = reveal.IsEnabled = usePassword.IsChecked == true;
        usePassword.Checked += (_, _) => pass.IsEnabled = reveal.IsEnabled = true;
        usePassword.Unchecked += (_, _) => { pass.Password = ""; reveal.IsChecked = false; pass.IsEnabled = reveal.IsEnabled = false; };

        var protectedCopyUnavailable = managed?.OriginalRequired == true;
        var useManaged = managed?.Configured == true && !startWithOriginal && !protectedCopyUnavailable;
        var requiresOriginal = startWithOriginal || protectedCopyUnavailable || requiresKey && !useManaged && rememberedKey is null;
        var keyPath = useManaged || requiresOriginal ? null : rememberedKey;
        var keyStatus = new InfoBar { IsOpen = true, IsClosable = false };
        void UpdateKeyStatus()
        {
            (keyStatus.Severity, keyStatus.Title, keyStatus.Message) =
                useManaged ? (InfoBarSeverity.Success, "Protected key file configured", "Sparta checks it when you unlock.") :
                File.Exists(keyPath) ? (InfoBarSeverity.Informational, "Key file selected", Path.GetFileName(keyPath)!) :
                protectedCopyUnavailable ? (InfoBarSeverity.Error, "Protected key file unavailable", "Select your original key file to recover access.") :
                requiresOriginal || requiresKey || keyPath is not null ? (InfoBarSeverity.Warning, "Key file required", "Select your original key file.") :
                (InfoBarSeverity.Informational, "No key file selected", "");
        }
        UpdateKeyStatus();
        var remember = new CheckBox { Content = "Remember this key file location", IsChecked = rememberedKey is not null && rememberedKey == keyPath, IsEnabled = keyPath is not null };
        var enroll = new CheckBox { Content = "Keep a protected copy on this computer", IsEnabled = keyPath is not null };
        var chooseKey = ScreenAction(rememberedKey is null ? "Choose key file" : "Change key file");
        var clear = ScreenAction("Use no key file");
        clear.IsEnabled = keyPath is not null;
        chooseKey.Click += async (_, _) =>
        {
            var showing = currentScreen;
            if (await PickFile("*") is not { } chosen || showing != currentScreen || lockRequested) return;
            keyPath = chosen;
            remember.IsChecked = enroll.IsChecked = false;
            useManaged = false;
            UpdateKeyStatus();
            remember.IsEnabled = enroll.IsEnabled = true;
            clear.IsEnabled = !requiresOriginal;
        };
        clear.Click += (_, _) =>
        {
            keyPath = null;
            UpdateKeyStatus();
            clear.IsEnabled = remember.IsEnabled = enroll.IsEnabled = false;
            remember.IsChecked = enroll.IsChecked = false;
        };
        remember.Checked += (_, _) => enroll.IsChecked = false;
        enroll.Checked += (_, _) => remember.IsChecked = false;
        var options = Panel();
        foreach (var control in new FrameworkElement[] { usePassword, keyStatus, chooseKey, clear }) options.Children.Add(control);
        if (rememberSelection is not null)
        {
            options.Children.Add(remember);
            options.Children.Add(SupportingText("Remembers the location. Keep the original key file available."));
        }
        if (offerEnrollment)
        {
            options.Children.Add(enroll);
            options.Children.Add(SupportingText("Keeping both files on this computer reduces physical separation. Keep an independent original key file."));
        }
        var recovery = ScreenAction("Recovery options");
        recovery.Visibility = Visibility.Collapsed;
        recovery.Click += (_, _) => { recoverStorage?.Invoke(); CompleteScreen(ContentDialogResult.Secondary); };
        var more = new Expander { Header = "Authentication options", Content = options,
            IsExpanded = rememberedKey is not null || managed is { Configured: true } or { OriginalRequired: true } };
        if (routineUnlock)
        {
            // Reparent the key status and picker into the fixed routine layout.
            options.Children.Remove(keyStatus);
            options.Children.Remove(chooseKey);
            var passwordRow = WithActions(pass, reveal);
            passwordRow.Visibility = usePassword.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            panel.Children.Add(ScreenSection(vaultName ?? "Encrypted database", passwordRow,
                WithActions(keyStatus, chooseKey), recovery));
        }
        else
        {
            panel.Children.Add(ScreenSection(vaultName ?? "Encrypted database", WithActions(pass, reveal)));
            panel.Children.Add(more);
        }

        string? Validate()
        {
            if (keyPath is not null && !File.Exists(keyPath))
            {
                more.IsExpanded = true;
                return "The selected key file is unavailable. Reconnect the device or choose the correct file.";
            }
            if (requiresOriginal && keyPath is null && !useManaged)
            {
                more.IsExpanded = true;
                return "Choose the original key file before retrying.";
            }
            if (usePassword.IsChecked == true && pass.Password.Length > 0 || usePassword.IsChecked != true && (keyPath is not null || useManaged))
                return null;
            more.IsExpanded = true;
            return "Enter the master password or clear the password option and choose a key file.";
        }

        try
        {
            async Task<string?> Attempt(CancellationToken token)
            {
                try
                {
                    await authenticate!(pass.Password, keyPath, usePassword.IsChecked == true, useManaged, enroll.IsChecked == true, token);
                    return null;
                }
                catch (VaultOperationException error)
                {
                    if (error.Code is "managed_key_original_required" or "managed_credential_unavailable")
                    {
                        useManaged = false;
                        requiresOriginal = true;
                        keyPath = null;
                        clear.IsEnabled = remember.IsEnabled = enroll.IsEnabled = false;
                        protectedCopyUnavailable = true;
                        UpdateKeyStatus();
                        more.IsExpanded = true;
                    }
                    if (recoverStorage is not null && error.Code is
                        ("vault_envelope_key_unavailable" or "vault_generation_review" or "vault_envelope_invalid" or "vault_envelope_nonce_unavailable"))
                        recovery.Visibility = Visibility.Visible;
                    return error.Message;
                }
                finally
                {
                    reveal.IsChecked = false;
                    pass.Password = "";
                }
            }
            // Enter in the master password box presses Unlock (same validation and authentication as a click).
            var unlock = ScreenAction("Unlock", primary: true);
            pass.KeyDown += (_, args) =>
            {
                if (args.Key != Windows.System.VirtualKey.Enter || !unlock.IsEnabled) return;
                args.Handled = true;
                (new Microsoft.UI.Xaml.Automation.Peers.ButtonAutomationPeer(unlock)
                    .GetPattern(Microsoft.UI.Xaml.Automation.Peers.PatternInterface.Invoke) as Microsoft.UI.Xaml.Automation.Provider.IInvokeProvider)?.Invoke();
            };
            var screen = ShowScreen(UnlockVaultTitle, provider, panel, "Unlock", Validate, pass.IsEnabled ? pass : chooseKey,
                primaryButton: unlock, validateAsync: authenticate is null ? null : Attempt);
            hideUnlockPassword = () => reveal.IsChecked = false;
            if (await screen != ContentDialogResult.Primary || lockRequested)
                return null;
            if (!useManaged) rememberSelection?.Invoke(remember.IsChecked == true ? keyPath : null);
            return (pass.Password, keyPath, usePassword.IsChecked == true);
        }
        finally
        {
            hideUnlockPassword = null;
            pass.PasswordRevealMode = PasswordRevealMode.Hidden;
            pass.Password = "";
        }
    }

    private async Task<string?> PickFile(string extension)
    {
        var picker = new Microsoft.Windows.Storage.Pickers.FileOpenPicker(AppWindow.Id);
        picker.FileTypeFilter.Add(extension);
        if (extension == ".kdbx") picker.SuggestedFolder = VaultWorkingFolder;
        else if (preferences.KeyFileFolder is { } folder) picker.SuggestedFolder = folder;
        return (await picker.PickSingleFileAsync())?.Path;
    }

    private async void Lock(object sender, RoutedEventArgs args) => await RequestLock();

    /// <summary>
    /// Locks the vault. Everything that shows or holds a secret is closed at once. If an action is still running, the
    /// lock stays requested and is completed when that action ends (Execute).
    /// </summary>
    private async Task RequestLock()
    {
        watchdog?.Write($"lock_requested busy={busy} unlocked={model.IsUnlocked} editing={model.IsEditingEntry}");
        lockRequested = true;
        // 1.2.0 WP1: a vault that is still opening must end up locked.
        CancelOpening();
        // 1.1.8: a plaintext export stops now, not when it is done; its save dialog closes and the review context ends.
        model.Session.CancelPlaintextExport();
        exportDialog?.Cancel();
        model.SetDuplicateReview(null);
        manualSynchronization?.Cancel();
        StopWebsiteIcons();
        StopAutomaticSync();
        sessionSyncCredentials = null;
        RetirePasswordReveal();
        EndEntryEditor(restoreFocus: false);
        CompleteScreen(ContentDialogResult.None);
        activeDialog?.Hide();
        model.SetDetails(null);
        if (busy)
        {
            model.Entries.Clear();
            model.Groups.Clear();
            RefreshNavigation();
            await ClearOwnedClipboard();
            return;
        }
        lockRequested = false;
        await Execute(async () =>
        {
            await model.Session.LockAsync(shutdown.Token);
            watchdog?.Write("core_session_locked");
            model.Attach(null);
            openedInCore = null;
            ChangeProfileAssociation(null);
            await RefreshWorkspace();
            SearchBox.Text = "";
            await ClearOwnedClipboard();
            var (title, message) = lockedNotice ?? ("", "");
            lockedNotice = null;
            model.Report(title, message, InfoBarSeverity.Informational);
            lockedHomeFocus = true;
        });
    }

    // 1.2.0 WP1: what a lock interrupted but had already been completed on disk. Shown once, on the locked screen. Names no vault.
    private (string Title, string Message)? lockedNotice;
    private const string AddedBeforeLock = "The vault was already saved on this computer when it was locked. Unlock it from the vault list.";

    private async Task<bool> EditCustomField(Guid id, EntryDetails entry, string? existing = null)
    {
        var field = existing is null ? null : entry.Fields.FirstOrDefault(item => item.Name == existing) ?? new(existing, true, null);
        var known = entry.HasTotp ? entry.CustomFields.Append("otp") : entry.CustomFields;
        var change = await PromptCustomField(field, known, () => model.Session.RevealCustomFieldAsync(id, existing!, shutdown.Token));
        if (change is null || lockRequested) return false;
        if (field is not null && field.Name == change.Name && field.Protected == change.Protected &&
            (field.Text ?? await model.Session.RevealCustomFieldAsync(id, field.Name, shutdown.Token)) == change.Text) return false;
        if (lockRequested) return false;
        // 1.1.8: replacing an existing one-time password secret needs a confirmation.
        if (field?.Name == "otp" && change.Name == "otp" &&
            await Show("Replace the one-time password?", "The new secret replaces the current one. Codes from the current secret stop " +
                "appearing in Sparta; make sure the account uses the new secret.", "Replace", close: "Cancel") != ContentDialogResult.Primary)
            return false;
        if (lockRequested) return false;
        await model.Session.EditCustomFieldAsync(id, change, shutdown.Token);
        return true;
    }

    /// <summary>A custom field form and the functions its host needs to check, read and clear it.</summary>
    private sealed record CustomFieldForm(StackPanel View, Func<string?> Validate, Func<EntryTemplateValue> Read, Action Clear,
        InfoBar Validation, Control Focus);

    // One custom field form, used inline in Edit entry and, for the entry view's TOTP shortcut, in a dialog.
    // A protected value can be generated, except in a dialog (the generator is itself a dialog).
    private CustomFieldForm BuildCustomFieldForm(EntryTemplateValue? field, string currentValue, IEnumerable<string> known,
        bool allowGenerate, Func<bool>? draftCurrent = null, List<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>? reveals = null,
        CustomFieldKind? preset = null, string? suggestedName = null)
    {
        var existing = field?.Name;
        var name = new TextBox { Header = "Field name", Text = existing ?? suggestedName ?? "", MaxLength = 128 };
        var type = new ComboBox { Header = "Field type", ItemsSource = new[] { "Text", "One-time password (TOTP)" },
            SelectedIndex = existing == "otp" || preset == CustomFieldKind.OneTimePassword ? 1 : 0 };
        var protection = new CheckBox { Content = "Protect value",
            IsChecked = preset is { } kind ? kind != CustomFieldKind.Text : field?.Protected != false };
        // 1.1.8: what protecting a value means (Product Owner text, verbatim). A button, so the keyboard and screen
        // readers reach it; the flyout repeats the text that is also its help text.
        var help = IconButton("\uE9CE", "About protected values");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(help, ProtectedValueHelp);
        help.Flyout = new Flyout { Content = new TextBlock { Text = ProtectedValueHelp, TextWrapping = TextWrapping.Wrap, MaxWidth = 360 } };
        var protectionRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, Children = { protection, help } };
        protection.VerticalAlignment = help.VerticalAlignment = VerticalAlignment.Center;
        var maximum = Math.Max(CustomValueLimit, currentValue.Length);
        var secret = new PasswordBox { Header = "Value", PasswordRevealMode = PasswordRevealMode.Hidden, Password = currentValue,
            FontFamily = SecretTypeface };
        var ordinary = new TextBox { Header = "Value" };
        // 1.1.8: the Password field's buttons for a protected text value. The shuffle puts a new value from Settings >
        // Password Settings straight into the draft and keeps the Reveal state; the gear opens the generator with all its
        // options (cancel keeps the draft). Nothing is saved until Save Changes. Not offered for a one-time password.
        var generate = IconButton("\uE8B1", "Generate new value");
        generate.Click += (_, _) =>
        {
            if (lockRequested || closing || draftCurrent?.Invoke() == false) return;
            try { secret.Password = PasswordTools.Generate(DefaultPasswordOptions()); }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or InvalidDataException)
            {
                model.Report("No value generated", "The defaults in Settings > Password Settings cannot make a password: " +
                    error.Message + " The value was not changed.", InfoBarSeverity.Warning);
            }
        };
        var generatorOptions = IconButton("\uE713", "Password generator options");
        generatorOptions.Click += async (_, _) => await Execute(async () =>
        {
            if (await PasswordPolicyScreen(editing: true) is { } generated && !lockRequested && draftCurrent?.Invoke() != false)
                secret.Password = generated;
        });
        // Reveal and Copy sit beside a protected value, as for the password. The generator options are a screen of their
        // own, so they are offered only in Edit entry (not inside a dialog).
        // 1.1.8: how to get a setup key (Product Owner text), beside the value of a one-time password.
        var totpHelp = IconButton("\uE9CE", "About setting up a one-time password");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(totpHelp, TotpSetupHelpTitle + "\n\n" + TotpSetupHelp);
        totpHelp.Flyout = new Flyout { Content = new ScrollViewer { MaxWidth = 380, MaxHeight = 420, Content = new StackPanel { Spacing = 8, Children =
        {
            new TextBlock { Text = TotpSetupHelpTitle, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap },
            new TextBlock { Text = TotpSetupHelp, TextWrapping = TextWrapping.Wrap }
        } } } };
        FrameworkElement secretRow = allowGenerate ? ProtectedValueRow(secret, "value", reveals, generate, generatorOptions, totpHelp)
            : ProtectedValueRow(secret, "value", reveals, generate, totpHelp);
        var panel = Panel();
        // 1.1.3: the strength of a protected text value (not of a one-time password secret).
        var strength = new Border { Child = EntryPasswordStrength(secret, existing ?? "Value") };
        void UpdateStrength() => strength.Visibility = protection.IsChecked == true && type.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        var validation = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        void ShowValue()
        {
            if (protection.IsChecked == true)
            {
                if (ordinary.Visibility == Visibility.Visible) secret.Password = ordinary.Text;
                ordinary.Text = "";
                ordinary.Visibility = Visibility.Collapsed;
                secretRow.Visibility = Visibility.Visible;
            }
            else
            {
                if (secretRow.Visibility == Visibility.Visible) ordinary.Text = secret.Password;
                secret.Password = "";
                secretRow.Visibility = Visibility.Collapsed;
                ordinary.Visibility = Visibility.Visible;
            }
            UpdateStrength();
        }
        ordinary.Visibility = Visibility.Collapsed;
        protection.Checked += (_, _) => ShowValue();
        protection.Unchecked += (_, _) => ShowValue();
        void UpdateType()
        {
            name.IsReadOnly = type.SelectedIndex == 1;
            if (name.IsReadOnly) name.Text = "otp";
            generate.Visibility = generatorOptions.Visibility = type.SelectedIndex == 1 ? Visibility.Collapsed : Visibility.Visible;
            totpHelp.Visibility = type.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            // A one-time password secret is always a protected value.
            if (type.SelectedIndex == 1) protection.IsChecked = true;
            protection.IsEnabled = type.SelectedIndex != 1;
            secret.Header = ordinary.Header = type.SelectedIndex == 1 ? "Secret key or otpauth:// link" : "Value";
            UpdateStrength();
        }
        type.SelectionChanged += (_, _) => UpdateType();
        UpdateType();
        ShowValue();
        foreach (var control in new FrameworkElement[] { name, type, protectionRow, secretRow, strength, ordinary, validation }) panel.Children.Add(control);
        string? Validate()
        {
            var text = name.Text.Trim();
            var message = text.Length == 0 ? "Enter a field name." :
                text is "Title" or "UserName" or "Password" or "URL" or "Notes" ? "Choose a custom field name." :
                text != existing && known.Contains(text, StringComparer.Ordinal) ? "A field already uses this name." :
                (protection.IsChecked == true ? secret.Password : ordinary.Text).Length > maximum
                    ? $"The value is too long. Sparta accepts at most {maximum:N0} characters." :
                // 1.1.2: a TOTP value is checked before saving, so a saved one-time password always shows its code.
                type.SelectedIndex == 1 ? VaultSession.OneTimePasswordProblem(protection.IsChecked == true ? secret.Password : ordinary.Text) : null;
            validation.Message = message ?? "";
            validation.IsOpen = message is not null;
            return message;
        }
        EntryTemplateValue Read()
        {
            var protect = protection.IsChecked == true;
            return new(name.Text.Trim(), protect, protect ? secret.Password : ordinary.Text) { PreviousName = existing };
        }
        void Clear()
        {
            secret.Password = "";
            ordinary.Text = "";
        }
        var focus = preset is CustomFieldKind.OneTimePassword ? (Control)secret : name;
        if (preset is not null) name.Loaded += (_, _) => name.SelectAll();
        return new(panel, Validate, Read, Clear, validation, focus);
    }

    /// <summary>The kinds of custom field a user can add.</summary>
    internal enum CustomFieldKind { Text, ProtectedText, OneTimePassword }

    // Product Owner text (1.1.8), verbatim.
    internal const string TotpSetupHelpTitle = "Setting up a one-time password";
    internal const string TotpSetupHelp =
        "When enabling two-factor authentication on a website or service, you will typically be presented with a QR code.\n\n" +
        "Look for an option such as \"Can't scan the QR code?\", \"Enter manually\", \"Show setup key\" or \"Copy secret key\".\n\n" +
        "Copy the setup key and paste it into this field. Sparta also accepts a complete otpauth:// link.\n\n" +
        "Do not enter the temporary six-digit verification code.\n\n" +
        "Sparta Vault will use the secret to generate your one-time passwords automatically.\n\n" +
        "Treat the setup key as sensitive information, just like your password.";

    internal const string ProtectedValueHelp =
        "Protect this value to display it like a password. The value is normally hidden, can be temporarily revealed, and is " +
        "marked as a protected field inside the KDBX database.\n\nAll vault fields remain encrypted when the vault is locked, " +
        "regardless of this setting.";

    private async Task<EntryTemplateValue?> PromptCustomField(EntryTemplateValue? field, IEnumerable<string> known,
        Func<Task<string>> readExisting)
    {
        var existing = field?.Name;
        var currentValue = existing is null ? "" : field!.Text ?? await readExisting();
        if (lockRequested) return null;
        var form = BuildCustomFieldForm(field, currentValue, known, allowGenerate: false);
        var isNew = existing is null;
        var dialog = new ContentDialog
        {
            XamlRoot = Shell.XamlRoot, RequestedTheme = Shell.ActualTheme, Content = form.View,
            Title = isNew ? "Add Custom Field" : "Edit Custom Field",
            PrimaryButtonText = isNew ? "Add Field" : "Save Changes", CloseButtonText = "Cancel"
        };
        DecorateDialogButtons(dialog);
        dialog.PrimaryButtonClick += (_, args) => args.Cancel = form.Validate() is not null;
        activeDialog = dialog;
        try
        {
            if (await dialog.ShowAsync() != ContentDialogResult.Primary || lockRequested) return null;
            return form.Read();
        }
        finally
        {
            activeDialog = null;
            form.Clear();
        }
    }

    private async void Remove(object sender, RoutedEventArgs args)
    {
        if (model.Detail is { } current) await Execute(() => RemoveEntry(current.Summary.Id));
    }

    private async void AddGroup(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Active is not { } active)
            return;
        var name = new TextBox { Header = "Group name", MaxLength = 150 };
        if (await Show("New group", name, "Create") != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(name.Text))
            return;
        await model.Session.CreateGroupAsync(model.Group ?? active.RootGroup, name.Text, shutdown.Token);
        await SaveAndRefresh("Group saved locally");
    });

    private async void Reveal(object sender, RoutedEventArgs args) => await Execute(RevealEntryPassword);

    private async void Copy(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail?.Summary is not { } entry) return;
        CopySecret(await model.Session.RevealPasswordAsync(entry.Id, shutdown.Token));
        ShowCopied(sender);
    });

    private async void Generate(object sender, RoutedEventArgs args) => await Execute(ShowPasswordGenerator);

    private async Task ShowPasswordGenerator()
    {
        if (await PasswordPolicyScreen() is { } result && !lockRequested) CopySecret(result);
    }

    private async void Health(object sender, RoutedEventArgs args) => await Execute(ShowSecurityAssessment);

    private async void Settings(object sender, RoutedEventArgs args) => await Execute(ApplicationSettings);

    /// <summary>The Settings screen. Apply saves and keeps the screen open; nothing changes before that.</summary>
    private async Task ApplicationSettings()
    {
        var theme = new ComboBox { Header = "Theme", ItemsSource = new[] { "System", "Light", "Dark" }, SelectedIndex = preferences.Theme };
        var timeout = new NumberBox { Header = "Inactivity lock (minutes)", Value = preferences.InactivityMinutes, Minimum = 1, Maximum = 60 };
        var clipboard = new NumberBox { Header = "Clear clipboard after (seconds)", Value = preferences.ClipboardSeconds, Minimum = 5, Maximum = 120 };
        var largeType = new NumberBox { Header = "Close large type after (seconds)", Value = LargeTypeSeconds,
            Minimum = VaultPreferences.MinimumLargeTypeSeconds, Maximum = VaultPreferences.MaximumLargeTypeSeconds };
        var work = new TextBox { Header = "Folder for new local vaults", Text = preferences.WorkingFolder ?? "" };
        var keyFolder = new TextBox { Header = "Folder for key files", Text = preferences.KeyFileFolder ?? "" };
        // 1.1 B1: where new protected WebDAV local copies go. Read-only text: a folder enters only through Browse, which verifies it.
        var copyFolder = new TextBox { Header = "Folder for protected WebDAV local copies", IsReadOnly = true,
            Text = preferences.LocalCopyFolder ?? "", PlaceholderText = "Default: Sparta's private folder in this Windows profile" };
        var copyStatus = SupportingText("");
        copyStatus.Visibility = Visibility.Collapsed;
        var browseCopy = IconAction("Browse", "\uE838");
        browseCopy.Click += async (_, _) =>
        {
            var screen = currentScreen;
            if (await PickDestinationFolder(copyFolder.Text) is not { } chosen || currentScreen != screen || lockRequested) return;
            try
            {
                copyFolder.Text = await Task.Run(() => VaultSession.PrepareLocalCopyFolder(chosen));
                copyStatus.Visibility = Visibility.Collapsed;
            }
            catch (VaultOperationException error)
            {
                copyStatus.Text = error.Message;
                copyStatus.Visibility = Visibility.Visible;
            }
        };
        var defaultCopy = IconAction("Use default", "\uE777");
        defaultCopy.Click += (_, _) => { copyFolder.Text = ""; copyStatus.Visibility = Visibility.Collapsed; };
        var remember = new CheckBox { Content = "Start in the last vault folder used", IsChecked = preferences.RememberLastVaultFolder };
        var icons = new CheckBox { Content = "Show website icons beside entries", IsChecked = preferences.WebsiteIcons };
        var debounce = new NumberBox { Header = "Check WebDAV vaults for changes every (seconds)",
            Minimum = VaultPreferences.MinimumAutoSyncSeconds, Maximum = VaultPreferences.MaximumAutoSyncSeconds,
            Value = preferences.AutoSyncSeconds, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline,
            Width = 300, HorizontalAlignment = HorizontalAlignment.Left };
        var backdrop = TitleBackdropPicker(preferences.TitleBackdrop);
        var background = HomeBackgroundPicker(preferences.HomeBackground, Shell.ActualTheme == ElementTheme.Dark);
        var onLocked = new CheckBox { Content = "Vault selection and locked screen", IsChecked = preferences.BackgroundOnLocked };
        var onOpening = new CheckBox { Content = "Vault opening screen", IsChecked = preferences.BackgroundOnOpening };
        var onWorkspace = new CheckBox { Content = "Unlocked workspace", IsChecked = preferences.BackgroundOnWorkspace };
        var onScreens = new StackPanel { Children = { new TextBlock { Text = "Display background on" }, onLocked, onOpening, onWorkspace } };
        foreach (var box in new[] { onLocked, onOpening, onWorkspace })
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(box, $"Display background on: {box.Content}");
        var policy = BuildPasswordOptionsEditor(DefaultPasswordOptions());
        // Restore defaults sits beside Close and Apply, shown only while Password Settings is the open section.
        var restoreDefaults = IconAction("Restore defaults", "\uE777");
        restoreDefaults.Visibility = Visibility.Collapsed;
        restoreDefaults.Click += (_, _) => policy.Load(new());

        Button Browse(TextBox field, string label)
        {
            var button = IconAction(label, "\uE838");
            button.Click += async (_, _) =>
            {
                var screen = currentScreen;
                if (await PickDestinationFolder(field.Text) is { } chosen && currentScreen == screen && !lockRequested)
                    field.Text = chosen;
            };
            return button;
        }

        Func<Task>? next = null;
        var retention = new NumberBox { Header = "Retention (days)", Minimum = 1, Maximum = 90, Value = preferences.LogRetentionDays };
        // Copy, export and clear stay on this screen and report in place.
        var diagnostics = DiagnosticsTools(retention);
        // The open vault's settings: listed only while a vault is unlocked.
        Action? openVaultSettings = model.IsUnlocked && profile is { } savedProfile
            ? () => { next = () => EditProfile(savedProfile); CompleteScreen(ContentDialogResult.Secondary); }
            : null;
        var panel = SettingsCategories(false, (CurrentVaultLabel, openVaultSettings),
            ("Appearance", ScreenSection("Appearance", theme,
                Subheading("Vault background"),
                SupportingText("A picture behind Sparta Vault's screens. It follows the light or dark theme. Choose Plain for a traditional look without a picture."),
                onScreens, background.View,
                Subheading("Title bar background"),
                SupportingText("Adds colour to the bar at the top of the window. Choose Plain for the standard Windows look."), backdrop.View,
                Subheading("Website icons"), icons,
                SupportingText("Shows each website's small logo next to its entry in the entry list and in the entry details, so " +
                    "entries are easier to recognize. To get a logo, Sparta contacts the website saved in the entry when you save the entry, and sends only its " +
                    "address: never your usernames, passwords or notes. The logo is saved in the vault, so it also appears on your other " +
                    "devices."))),
            ("Security", ScreenSection("Security",
                WithActions(SupportingText("Lock the vault after inactivity."), timeout),
                SupportingText(SessionLockStatus),
                WithActions(SupportingText("Clear copied secrets after the selected delay."), clipboard),
                WithActions(SupportingText("Keep a password shown in large type for this long, then hide it."), largeType),
                Subheading("Current vault"), RecycleBinSetting())),
            ("Default folders", ScreenSection("Default folders",
                SupportingText("Where Sparta suggests saving new vaults and opens the key file picker. Leave a folder blank to use Sparta's local vault folder and the picker's usual location."),
                WithActions(work, Browse(work, "Browse")), remember,
                WithActions(keyFolder, Browse(keyFolder, "Browse")),
                Subheading("Protected WebDAV local copies"),
                SupportingText("A WebDAV vault keeps an encrypted copy on this computer so it opens offline. Sparta creates its own " +
                    "private subfolder in the folder you choose, which must be on an internal drive: network shares, removable drives, " +
                    "cloud-synchronized folders and links are refused. The choice applies to WebDAV vaults connected from now on. To move " +
                    "an existing vault's copy, use Current Vault Settings > Properties."),
                WithActions(copyFolder, browseCopy, defaultCopy), copyStatus)),
            ("Synchronization", ScreenSection("Synchronization", debounce,
                SupportingText("Applies to WebDAV vaults: Sparta checks the server at this interval while the vault is unlocked, and at " +
                    "least every five minutes while the window is minimized. Local vaults, including vaults in OneDrive, Google Drive, " +
                    "Dropbox or Tresorit folders, are not polled: Sparta reads the file when you unlock it and checks it again before each " +
                    "save, so a change made by another device is reviewed instead of overwritten."),
                SupportingText("Sparta publishes optimistically: another client’s write between the final remote check and the upload could be overwritten, even when verification succeeds. Every upload is checked by read-backs, and Recovery Center keeps the copies needed to undo it."))),
            ("Password Settings", PasswordSettingsSection()),
            ("Recovery Center", RecoveryCenterSection()),
            ("Diagnostics", diagnostics));

        // 1.1.3 (Product Owner request): Recovery Center moved from the command bar into Settings, under Password Settings.
        // It is a screen of its own, so the button closes Settings and opens it.
        FrameworkElement RecoveryCenterSection()
        {
            var open = IconAction("Open Recovery Center", "\uE777", primary: true);
            open.Click += (_, _) => { next = RecoveryCenter; CompleteScreen(ContentDialogResult.Secondary); };
            return ScreenSection("Recovery Center",
                SupportingText("Review and restore earlier versions of the open vault, replace the local copy with the WebDAV " +
                    "version, or rescue a remembered WebDAV vault whose local copy cannot be opened. Nothing changes until you " +
                    "choose an action there."), open);
        }

        FrameworkElement PasswordSettingsSection()
        {
            var section = ScreenSection("Password Settings",
                SupportingText("Defaults for new passwords in entries and for Quick Generator."), policy.View);
            section.Loaded += (_, _) => restoreDefaults.Visibility = Visibility.Visible;
            section.Unloaded += (_, _) => restoreDefaults.Visibility = Visibility.Collapsed;
            return section;
        }

        string? Validate()
        {
            if (!WholeInRange(timeout.Value, 1, 60) || !WholeInRange(clipboard.Value, 5, 120) ||
                !WholeInRange(largeType.Value, VaultPreferences.MinimumLargeTypeSeconds, VaultPreferences.MaximumLargeTypeSeconds) ||
                !WholeInRange(debounce.Value, VaultPreferences.MinimumAutoSyncSeconds, VaultPreferences.MaximumAutoSyncSeconds) ||
                !WholeInRange(retention.Value, 1, 90))
                return "Use a whole number within the limits shown for each setting.";
            if (policy.Validate() is { } invalid) return "Password Settings: " + invalid;
            if (!ValidOptionalFolder(work.Text) || !ValidOptionalFolder(keyFolder.Text))
                return "Choose existing folders with Browse, or leave a folder blank to use the default.";
            // Checked again when saved: the folder must still be Sparta's own verified folder.
            if (BlankToNull(copyFolder.Text) is { } copies)
            {
                try { VaultSession.PrepareLocalCopyFolder(copies); }
                catch (VaultOperationException error) { return "Folder for protected WebDAV local copies: " + error.Message; }
            }
            return null;
        }

        string? Apply()
        {
            var options = policy.Read();
            var updated = preferences with
            {
                InactivityMinutes = (int)timeout.Value, Theme = theme.SelectedIndex, ClipboardSeconds = (int)clipboard.Value,
                LargeTypeSeconds = (int)largeType.Value,
                LogRetentionDays = (int)retention.Value,
                GeneratorPolicy = options, GeneratorLength = options.Length, WorkingFolder = BlankToNull(work.Text),
                WebsiteIcons = icons.IsChecked == true, AutoSyncSeconds = (int)debounce.Value,
                RememberLastVaultFolder = remember.IsChecked == true,
                LastVaultFolder = remember.IsChecked == true ? preferences.LastVaultFolder : null,
                KeyFileFolder = BlankToNull(keyFolder.Text), TitleBackdrop = backdrop.Read(), HomeBackground = background.Read(),
                BackgroundOnLocked = onLocked.IsChecked == true, BackgroundOnOpening = onOpening.IsChecked == true, BackgroundOnWorkspace = onWorkspace.IsChecked == true,
                LocalCopyFolder = BlankToNull(copyFolder.Text)
            };
            profileStore.SavePreferences(updated);
            preferences = updated;
            VaultSession.UseLocalCopyFolder(updated.LocalCopyFolder);
            VaultDiagnostics.Configure(updated.Logging, updated.LogRetentionDays);
            idleTimeout = TimeSpan.FromMinutes(updated.InactivityMinutes);
            Shell.RequestedTheme = (ElementTheme)updated.Theme;
            ApplyTitleBackdrop(updated.TitleBackdrop);
            ApplyHomeScene();
            ShowScene();
            return "Settings saved.";
        }

        var apply = IconAction("Apply", "\uE73E", primary: true);
        await ShowScreen("Settings", "Preferences for this Windows user.", panel, "Apply", Validate,
            primaryButton: apply, maxWidth: 900, backLabel: "Close", popup: true, applyInPlace: Apply,
            popupSize: new(920, 780), leadingActions: [restoreDefaults]);
        if (lockRequested || next is null) return;
        await next();
    }

    private const string CurrentVaultLabel = "Current vault";

    private static bool WholeInRange(double value, int min, int max) =>
        double.IsFinite(value) && value >= min && value <= max && value == Math.Truncate(value);

    private static string? BlankToNull(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool ValidOptionalFolder(string value) =>
        BlankToNull(value) is not { } folder || Path.IsPathFullyQualified(folder) && Directory.Exists(folder);

    private static string ReleaseVersion => Assembly.GetExecutingAssembly()
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+', 2)[0];

    /// <summary>The first eight characters of the source commit, or "development build" when the build recorded none.</summary>
    private static string BuildRevision => Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(attribute => attribute.Key == "SpartaVaultCommit")?.Value is { Length: >= 8 } commit
        ? commit[..8] : "development build";

    private static string AboutText() =>
        $"Sparta Vault {ReleaseVersion}\nBuild {BuildRevision}\n{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription} · x64\nWindows App SDK 2.7.0 · WinUI 3\nBouncy Castle 2.7.0";

    private void CopySecret(string secret)
    {
        if (lockRequested || closing) return;
        var token = Guid.NewGuid().ToString("N");
        var data = new DataPackage();
        data.SetText(secret);
        data.SetData(ClipboardMarker, token);
        if (!Clipboard.SetContentWithOptions(data, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false }))
            throw new InvalidOperationException("Clipboard unavailable.");
        clipboardToken = token;
        clipboardSequence = ClipboardOwnership.GetClipboardSequenceNumber();
        clipboardExpires = DateTimeOffset.UtcNow.AddSeconds(preferences.ClipboardSeconds);
        model.Report("Copied to clipboard", $"Sparta clears its clipboard content after {preferences.ClipboardSeconds} seconds.");
    }

    private async Task ClearOwnedClipboard()
    {
        if (clipboardToken is not { } token) return;
        var sequence = clipboardSequence;
        var complete = ClipboardOwnership.GetClipboardSequenceNumber() != sequence;
        try
        {
            if (!complete)
            {
                var content = Clipboard.GetContent();
                if (content.Contains(ClipboardMarker) && (await content.GetDataAsync(ClipboardMarker)) as string == token)
                    complete = ClipboardOwnership.TryClearIfCurrent(WindowNative.GetWindowHandle(this), sequence);
            }
        }
        catch (Exception error) when (error is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }

        // An older clear attempt cannot retire a newer copy. Keep ownership on transient contention.
        if (clipboardToken != token)
            return;
        if (!complete && ClipboardOwnership.GetClipboardSequenceNumber() == sequence)
        {
            clipboardExpires = DateTimeOffset.UtcNow;
            return;
        }
        clipboardToken = null;
        if (model.StatusTitle == "Copied to clipboard")
            model.Report("", "");
    }

    private async void Tick(DispatcherQueueTimer sender, object args)
    {
        var now = DateTimeOffset.UtcNow;
        security.RetryIfDue(now);
        if (clipboardToken is not null && now >= clipboardExpires) await ClearOwnedClipboard();
        if (passwordRevealExpires != default && now >= passwordRevealExpires)
        {
            passwordRevealExpires = default;
            RetirePasswordReveal();
        }
        if ((model.Active is not null || opening is not null) && !lockRequested && now - lastActivity >= idleTimeout)
        {
            watchdog?.Write("inactivity_lock_due");
            await RequestLock();
        }
    }

    private void Activity(object sender, KeyRoutedEventArgs args) => lastActivity = DateTimeOffset.UtcNow;
    private void Activity(object sender, PointerRoutedEventArgs args) => lastActivity = DateTimeOffset.UtcNow;

    private async void SearchChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (args.Reason != AutoSuggestionBoxTextChangeReason.UserInput || model.Active is null) return;
        var current = ++searchVersion;
        _ = ShowSearchSuggestions();
        await Task.Delay(130);
        if (current == searchVersion && !lockRequested && !model.IsEditingEntry) await Execute(RefreshWorkspace);
    }

    private async void EntryChanged(object sender, SelectionChangedEventArgs args)
    {
        if (model.IsEditingEntry || refreshingInPlace) return;
        RetirePasswordReveal();
        if (EntriesList.SelectedItem is not VaultEntry item)
        {
            model.SetDetails(null);
            return;
        }
        await Execute(() => model.SelectEntry(item.Id));
    }

    private async Task Execute(Func<Task> action, [System.Runtime.CompilerServices.CallerMemberName] string operation = "")
    {
        if (busy || closing) return;
        busy = true;
        model.SetBusy(true);
        try { await action(); }
        catch (VaultOperationException error)
        {
            var title = error.Code switch
            {
                "network_error" or "network_timeout" => "Offline or connection interrupted",
                "webdav_authentication_failed" => "WebDAV authentication failed",
                "webdav_access_denied" => "WebDAV access denied",
                "webdav_cached_response" => "Remote freshness could not be verified",
                "remote_changed_reconcile" => "Remote changes detected",
                "incorrect_database_credentials" => "Vault could not be unlocked",
                "invalid_data" => "Vault file could not be read",
                "opening_cancelled" => "Opening cancelled",
                _ => "Action required"
            };
            if (model.SyncStatus.StartsWith("Synchronizing", StringComparison.Ordinal))
                model.SetStatus(title + " · review local vault and recovery");
            if (model.IsUnlocked && !lockRequested)
                model.SetRemoteWritable(await model.Session.CanModifyAsync(shutdown.Token));
            model.Report(title, error.Message, error.Code == "opening_cancelled" ? InfoBarSeverity.Informational : InfoBarSeverity.Error);
        }
        catch (OperationCanceledException) { model.Report("Operation ended", "Recovery evidence is available for interrupted synchronization.", InfoBarSeverity.Warning); }
        catch (Exception error)
        {
            RecordWorkspaceFailure(operation, error);
            var message = error switch
            {
                UnauthorizedAccessException => "Windows denied access. Choose a location available to this Windows user.",
                FileNotFoundException => "The selected file could not be found. Browse to its current location.",
                IOException => "The file or settings could not be read or saved. Check the location and close other programs using it.",
                ArgumentException => "Check the required fields and the selected file or folder.",
                _ => "The action could not complete. Open Diagnostics for a redacted record."
            };
            model.Report("Action unavailable", message, InfoBarSeverity.Error);
        }
        finally
        {
            busy = false;
            model.SetBusy(false);
            FocusOpenedVault();
            LockUnshownVault();
            if (lockedHomeFocus) FocusLockedHome();
            if (lockRequested) DispatcherQueue.TryEnqueue(() => _ = RequestLock());
            else if (workspaceRefreshPending || serverChangedDraft is not null) DispatcherQueue.TryEnqueue(ResumeDeferredWorkspaceWork);
        }
    }

    private async void Closing(Microsoft.UI.Windowing.AppWindow sender, Microsoft.UI.Windowing.AppWindowClosingEventArgs args)
    {
        if (closing) return;
        args.Cancel = true;
        if (busy && !welcomeShown) { await RequestLock(); return; } // The welcome screen has no work to finish.
        try
        {
            manualSynchronization?.Cancel();
            StopAutomaticSync();
            await model.Session.DisposeAsync();
            await ClearOwnedClipboard();
            security.Dispose();
            timer.Stop();
            shutdown.Dispose();
            closing = true;
            Close();
        }
        catch { model.Report("Vault still open", "Save the vault or review its recovery state before closing.", InfoBarSeverity.Error); }
    }

    private static StackPanel Panel() => new() { Spacing = 11 };

    private async Task<ContentDialogResult> Show(string title, object content, string? primary = null, double? maxWidth = null, string? close = null)
    {
        if (lockRequested || closing)
            return ContentDialogResult.None;
        var dialog = new ContentDialog
        {
            XamlRoot = Shell.XamlRoot,
            Title = title,
            RequestedTheme = Shell.ActualTheme,
            Content = content,
            CloseButtonText = close ?? (primary is null ? "Close" : "Cancel"),
            PrimaryButtonText = primary ?? ""
        };
        if (maxWidth is { } width) dialog.Resources["ContentDialogMaxWidth"] = width;
        DecorateDialogButtons(dialog);
        activeDialog = dialog;
        try { return await dialog.ShowAsync(); }
        finally { activeDialog = null; }
    }

    private void ToggleGroups(object sender, RoutedEventArgs args)
    {
        navigationHidden = !navigationHidden;
        UpdateSidebarLayout(Shell.ActualWidth);
    }

    private void LayoutChanged(object sender, SizeChangedEventArgs args) => UpdateSidebarLayout(args.NewSize.Width);

    private void SidebarDragDelta(object sender, Microsoft.UI.Xaml.Controls.Primitives.DragDeltaEventArgs args) =>
        ResizeSidebar(args.HorizontalChange);

    private void SidebarKeyDown(object sender, KeyRoutedEventArgs args)
    {
        var amount = args.Key switch
        {
            Windows.System.VirtualKey.Left => -8,
            Windows.System.VirtualKey.Right => 8,
            _ => 0
        };
        if (amount == 0) return;
        ResizeSidebar(amount);
        args.Handled = true;
    }

    private void ResizeSidebar(double delta)
    {
        if (!SidebarGrip.IsEnabled) return;
        var maximum = Math.Min(MaximumSidebarWidth, Shell.ActualWidth - ListWidth.MinWidth - DetailWidth.MinWidth);
        if (maximum <= MinimumSidebarWidth) return;
        preferredSidebarWidth = Math.Clamp(GroupWidth.Width.Value + delta, MinimumSidebarWidth, maximum);
        UpdateSidebarLayout(Shell.ActualWidth);
    }

    private void UpdateSidebarLayout(double width)
    {
        if (GroupsPane is null || SidebarGrip is null || width <= 0) return;

        var available = width - ListWidth.MinWidth - DetailWidth.MinWidth;
        var fits = available >= MinimumSidebarWidth;
        var visible = fits && !navigationHidden;
        var maximum = Math.Clamp(available, MinimumSidebarWidth, MaximumSidebarWidth);
        var sidebarWidth = Math.Min(preferredSidebarWidth, maximum);

        if (!visible && GroupsPane.Visibility == Visibility.Visible)
        {
            if (Shell.XamlRoot is { } root && FocusManager.GetFocusedElement(root) is DependencyObject focused &&
                (IsWithin(focused, GroupsPane) || IsWithin(focused, SidebarGrip)))
            {
                if (fits) SidebarToggle.Focus(FocusState.Keyboard);
                else if (model.IsUnlocked) SearchBox.Focus(FocusState.Keyboard);
                else OpenVaultCommand.Focus(FocusState.Keyboard);
            }
        }

        GroupsPane.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        GroupWidth.Width = new GridLength(visible ? sidebarWidth : 0);
        SidebarGrip.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        SidebarGrip.IsEnabled = visible && maximum > MinimumSidebarWidth;
        SidebarToggle.IsEnabled = fits;
        SidebarToggleIcon.Glyph = visible ? "\uE89F" : "\uE8A0";
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(SidebarToggle, visible ? "Collapse sidebar" : "Expand sidebar");
        ToolTipService.SetToolTip(SidebarToggle, visible ? "Collapse sidebar" : "Expand sidebar");
    }

    private void DetailHeaderSizeChanged(object sender, SizeChangedEventArgs args)
    {
        if (DetailActions is null) return;
        var compact = args.NewSize.Width < 330;
        Grid.SetRow(DetailActions, compact ? 1 : 0);
        Grid.SetColumn(DetailActions, compact ? 0 : 2);
        Grid.SetColumnSpan(DetailActions, compact ? 3 : 1);
        DetailActions.Margin = new Thickness(0, compact ? 8 : 0, 0, 0);
    }

    private static bool IsWithin(DependencyObject? element, DependencyObject ancestor)
    {
        for (var current = element; current is not null; current = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(current))
            if (ReferenceEquals(current, ancestor)) return true;
        return false;
    }
}
