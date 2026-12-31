using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Sparta.Core;

namespace SpartaVault;

// Packaged checks of 1.2.0 WP9 (tests/Test-HelpUi120.ps1): the Help menu and its addresses, About, the delivered documents, and the
// welcome screen. No address is opened. Synthetic data and a settings file of the check's own.
public sealed partial class MainWindow
{
    /// <summary>--help-ux: the menu, its fixed addresses, About and the license texts.</summary>
    private async Task<bool> CheckHelp120(string log)
    {
        var items = HelpMenu.Items.OfType<MenuFlyoutItem>().ToArray();
        var entries = HelpLinks.Menu.Where(entry => entry is not null).Select(entry => entry!.Value).ToArray();
        var links = entries.Where(entry => entry.Address is not null).Select(entry => entry.Address!).ToArray();
        var before = openAddress;
        var opened = new List<Uri>();
        openAddress = uri => { opened.Add(uri); return Task.FromResult(true); };
        try
        {
            foreach (var link in links) await OpenHelpAddress(link);
        }
        finally { openAddress = before; }
        var menu = items.Select(item => item.Text).SequenceEqual(entries.Select(entry => entry.Label)) &&
            items.All(item => AutomationProperties.GetName(item) == item.Text && item.Icon is not null);
        // Fixed https addresses of the project, with nothing about this computer, the version or the vault.
        bool Safe(Uri uri) => uri.Scheme == "https" && uri.UserInfo.Length == 0 &&
            (uri.AbsoluteUri + "/").StartsWith(HelpLinks.Project + "/", StringComparison.Ordinal) && uri.Fragment.Length == 0 &&
            uri.Query is "" or "?template=bug_report.yml" or "?template=feature_request.yml" &&
            !uri.AbsoluteUri.Contains(ReleaseVersion, StringComparison.Ordinal) &&
            !uri.AbsoluteUri.Contains(Environment.MachineName, StringComparison.OrdinalIgnoreCase) &&
            !uri.AbsoluteUri.Contains(Environment.UserName, StringComparison.OrdinalIgnoreCase);
        var safe = opened.Count == links.Length && opened.All(Safe);

        // About: the approved lines, compact links, and the license texts behind the last one.
        var about = Execute(ShowAbout);
        await WaitFor(() => activeDialog is not null && AutomationProperties.GetName(activeDialog) == HelpLinks.About, "About");
        await Task.Delay(400);
        var texts = VisibleElements(activeDialog!).OfType<TextBlock>().Select(text => text.Text).ToArray();
        var resources = VisibleElements(activeDialog!).OfType<HyperlinkButton>().ToArray();
        var aboutShown = new[] { "SPARTA VAULT", Tagline, $"Version: {ReleaseVersion}", $"Build: {BuildRevision}", Copyright, $"License: {LicenseName}", AiTools }.All(texts.Contains) &&
            !texts.Any(text => text.Contains("https://", StringComparison.Ordinal)) &&
            resources.Length == 8 && resources.Where(link => link.NavigateUri is not null).All(link => Safe(link.NavigateUri)) &&
            VisibleElements(activeDialog!).OfType<Button>().Count(button => AutomationProperties.GetName(button) == "Copy version and build") == 1;
        InvokeLink(resources.Single(link => AutomationProperties.GetName(link) == HelpLinks.Licenses));
        await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<ListView>().Any(list => list.Items.Count > 0), "license text");
        var choice = VisibleElements(ScreenHost).OfType<ComboBox>().Single();
        var text = VisibleElements(ScreenHost).OfType<ListView>().Single();
        var own = string.Concat(text.Items.OfType<string>()).Contains("GNU GENERAL PUBLIC LICENSE", StringComparison.Ordinal);
        var files = LicenseFiles();
        async Task<string> Read(int index)
        {
            text.ItemsSource = null;
            choice.SelectedIndex = -1;
            choice.SelectedIndex = index;
            await WaitFor(() => text.Items.Count > 0, "document text");
            return string.Join('\n', text.Items.OfType<string>());
        }
        var longest = Array.FindIndex(files, file => Path.GetFileName(file).StartsWith("Microsoft.WindowsAppSDK.Runtime", StringComparison.Ordinal) && file.EndsWith("NOTICE.txt", StringComparison.OrdinalIgnoreCase));
        var complete = longest > 0 && (await Read(longest)).Length > 300_000;
        // The project's documents, readable: their words are there, their Markdown marks are not.
        var documents = OwnDocuments.Length <= files.Length;
        foreach (var (file, words) in new[] { (LegalDocument, "WITHOUT WARRANTY OF ANY KIND"), (PrivacyDocument, "WebDAV"), (AiDocument, "OpenAI ChatGPT"), ("THIRD-PARTY-NOTICES.md", "Bouncy Castle") })
        {
            var shown = await Read(Array.FindIndex(files, item => Path.GetFileName(item) == file));
            documents &= shown.Contains(words, StringComparison.Ordinal) && !shown.Contains("**", StringComparison.Ordinal) && !shown.Contains("](", StringComparison.Ordinal);
        }
        InvokeScreenButton("Close");
        await about;
        await File.AppendAllTextAsync(log, $"v120_help_menu={menu} help_addresses={safe} about={aboutShown} license_own={own} license_long_notice={complete} documents={documents} files={files.Length}\n");
        return menu && safe && aboutShown && own && complete && documents;
    }

    private static void InvokeLink(HyperlinkButton link) =>
        ((Microsoft.UI.Xaml.Automation.Provider.IInvokeProvider)new Microsoft.UI.Xaml.Automation.Peers.HyperlinkButtonAutomationPeer(link)
            .GetPattern(Microsoft.UI.Xaml.Automation.Peers.PatternInterface.Invoke)).Invoke();

    private bool WelcomeOpen => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == WelcomeTitle;

    /// <summary>--welcome-ux: when the welcome screen appears, what closes it, and that it never starts anything.</summary>
    private async Task<int> CheckWelcome120(string folder, string log)
    {
        var failed = 0;
        void Record(string name, bool passed, string detail = "")
        {
            if (!passed) failed++;
            File.AppendAllText(log, $"v120_welcome_{name}={passed} {detail}".TrimEnd() + Environment.NewLine);
        }
        async Task<Task> Start(Func<Task> action)
        {
            var run = Execute(action);
            await WaitFor(() => WelcomeOpen || run.IsCompleted, "welcome screen");
            Shell.UpdateLayout();
            return run;
        }
        var store = profileStore;
        ProfileStore NewStore(string name) => new(Path.Combine(folder, name));
        void Fresh(string name)
        {
            profileStore = NewStore(name);
            preferences = preferences with { WelcomeSeen = null };
            home = null;
            RefreshHome();
            FocusLockedHome();
        }
        bool Nothing() => currentScreen is null && activeDialog is null && opening is null && !busy && !model.IsUnlocked;

        // A new user: the content, one action, and the key focus on it.
        Fresh("first.json");
        var run = await Start(ShowWelcomeOnce);
        var texts = VisibleElements(ScreenHost).OfType<TextBlock>().Select(text => text.Text).ToArray();
        var buttons = VisibleElements(ScreenHost).OfType<Button>().Select(button => AutomationProperties.GetName(button)).ToArray();
        var links = VisibleElements(ScreenHost).OfType<HyperlinkButton>().Select(link => AutomationProperties.GetName(link)).ToArray();
        Record("content", texts.Contains($"{WelcomeTitle} {ReleaseVersion}") && texts.Contains(Tagline) && texts.Contains(AiStatement) && texts.Contains("Keep your vault secure") &&
            texts.Any(text => text.Contains("does not look for updates", StringComparison.Ordinal)) && !texts.Any(text => text.Contains("OpenAI", StringComparison.Ordinal)));
        Record("links", links.SequenceEqual(["Learn more", "Open the project page", "User Manual", "What's New", "FAQ", "Legal Notice", "Privacy Policy"]), string.Join("|", links));
        Record("one_action", buttons.SequenceEqual(["Continue"]) && AutomationProperties.GetName(FocusManager.GetFocusedElement(Shell.XamlRoot) as DependencyObject ?? Shell) == "Continue", string.Join("|", buttons));
        Record("only_when_locked", LockedHome.Visibility == Visibility.Collapsed && CommandStrip.Visibility == Visibility.Collapsed && !model.IsUnlocked);

        // A document is read here and leads back to the welcome screen.
        InvokeLink(VisibleElements(ScreenHost).OfType<HyperlinkButton>().Single(link => AutomationProperties.GetName(link) == "Legal Notice"));
        await WaitFor(() => currentScreen is not null && !WelcomeOpen && VisibleElements(ScreenHost).OfType<ListView>().Any(list => list.Items.Count > 0), "Legal Notice");
        var legal = VisibleElements(ScreenHost).OfType<ListView>().Single().Items.OfType<string>().Any(row => row.Contains("WITHOUT WARRANTY OF ANY KIND", StringComparison.Ordinal));
        InvokeScreenButton("Close");
        await WaitFor(() => WelcomeOpen, "welcome screen again");
        Record("document_offline", legal && profileStore.Preferences().WelcomeSeen is null);

        // Inactivity: nothing is open, so nothing happens.
        lastActivity = DateTimeOffset.UtcNow - idleTimeout - TimeSpan.FromMinutes(1);
        Tick(timer, new());
        await Task.Delay(200);
        Record("inactivity", WelcomeOpen && !lockRequested);
        lastActivity = DateTimeOffset.UtcNow;

        // Continue is remembered, and the next start shows nothing.
        InvokeScreenButton("Continue");
        await run;
        Record("continue", Nothing() && NewStore("first.json").Preferences().WelcomeSeen == ReleaseVersion);
        run = await Start(ShowWelcomeOnce);
        await run;
        Record("once", Nothing() && model.StatusTitle.Length == 0);

        // Held and repeated Enter on Continue, with no vault remembered (the focus goes to a button) and with one.
        for (var round = 0; round < 2; round++)
        {
            Fresh($"enter{round}.json");
            VaultProfile? vault = null;
            if (round == 1)
            {
                var path = Path.Combine(folder, "welcome.kdbx");
                await using (var session = new VaultSession())
                {
                    await session.CreateAsync(path, "Synthetic welcome", OpeningPassword, settings: Sparta.Kdbx.KdbxSettings.Default with { Rounds = 10 });
                    await session.SaveAsync();
                }
                vault = profileStore.Save(new(Guid.NewGuid(), "Synthetic welcome", path, null, null));
                home = null;
                RefreshHome();
                FocusLockedHome();
            }
            run = await Start(ShowWelcomeOnce);
            await PressEnter120();
            await run;
            var closed = !WelcomeOpen;
            for (var press = 0; press < 5; press++) await PressEnter120(repeated: true, wait: 40);
            await PressEnter120(wait: 40); // A second press at once, as in a double press.
            await Task.Delay(300);
            Record(round == 0 ? "held_enter_no_vault" : "held_enter", closed && Nothing());
            if (vault is null) continue;
            await Task.Delay(700);
            for (var press = 0; press < 3; press++) await PressEnter120(repeated: true, wait: 40);
            Record("held_long", Nothing());
            await PressEnter120();
            await WaitFor(() => currentScreen is not null, "a new key press works");
            Record("new_key_press", AutomationProperties.GetName(ScreenHost) == UnlockVaultTitle);
            CompleteScreen(ContentDialogResult.None);
            await WaitFor(() => !busy, "unlock screen closed");
        }

        // Escape does the same as Continue. A Windows lock closes the screen without counting it as seen.
        Fresh("escape.json");
        run = await Start(ShowWelcomeOnce);
        CompleteScreen(ContentDialogResult.Primary);
        await run;
        Record("escape", Nothing() && profileStore.Preferences().WelcomeSeen == ReleaseVersion);
        Fresh("lock.json");
        run = await Start(ShowWelcomeOnce);
        var external = externalLockDuringCheck;
        PostMessage(WinRT.Interop.WindowNative.GetWindowHandle(this), 0x02B1, 7, 0);
        await run;
        await WaitFor(() => !busy && !lockRequested, "locked");
        await Task.Delay(200);
        Record("windows_lock", Nothing() && !welcomeShown && external is null && externalLockDuringCheck == "session_lock" && profileStore.Preferences().WelcomeSeen is null && LockedHome.Visibility == Visibility.Visible);
        externalLockDuringCheck = external; // This lock was asked for by the check itself.

        // Settings that cannot be written, or cannot be read: the program goes on, and the file keeps its bytes.
        foreach (var (name, content) in new[] { ("readonly", (string?)null), ("damaged", "{ not settings") })
        {
            Fresh(name + ".json");
            if (content is null) profileStore.SavePreferences(new());
            else await File.WriteAllTextAsync(profileStore.FilePath, content);
            var bytes = await File.ReadAllBytesAsync(profileStore.FilePath);
            using (content is null ? new FileStream(profileStore.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read) : null)
            {
                run = await Start(ShowWelcomeOnce);
                var shown = WelcomeOpen;
                InvokeScreenButton("Continue");
                await run;
                Record("settings_" + name, shown && Nothing() && model.StatusTitle.Length == 0 && Convert.ToHexString(bytes) == Convert.ToHexString(await File.ReadAllBytesAsync(profileStore.FilePath)));
            }
        }

        // A corrected version shows the screen once too. Another build of the same version, and the next start, show nothing.
        Fresh("patch.json");
        preferences = preferences with { WelcomeSeen = "1.2" };
        run = await Start(ShowWelcomeOnce);
        var maintenance = WelcomeOpen;
        CompleteScreen(ContentDialogResult.Primary);
        await run;
        var remembered = Nothing() && profileStore.Preferences().WelcomeSeen == ReleaseVersion;
        run = await Start(ShowWelcomeOnce);
        await run;
        Record("maintenance_release", maintenance && remembered && Nothing());
        model.Report("", "");

        // High contrast: no picture behind the text. The other themes are in the pictures.
        highContrastForCheck = true;
        ApplyHomeScene();
        run = await Start(ShowWelcome);
        Record("high_contrast", WelcomeOpen && HomeScene.Children.Count == 0);
        CompleteScreen(ContentDialogResult.Primary);
        await run;
        highContrastForCheck = null;
        ApplyHomeScene();

        // Never over an open vault.
        var stored = profileStore.Save(new(Guid.NewGuid(), "Synthetic welcome", Path.Combine(folder, "welcome.kdbx"), null, null));
        await Execute(() => OpenSavedProfile(stored, OpeningPassword, null, true));
        var unlocked = model.IsUnlocked;
        await Execute(ShowWelcome);
        Record("not_over_open_vault", unlocked && model.IsUnlocked && currentScreen is null);
        profileStore = store;
        Record("complete", failed == 0, $"failed={failed}");
        return failed == 0 ? 0 : 1;
    }

    /// <summary>--welcome-close: the window is closed while the welcome screen is open. The process must end by itself; the script waits for that.</summary>
    private async Task<int> CheckWelcomeClosing120(string log)
    {
        var run = Execute(ShowWelcomeOnce);
        await WaitFor(() => WelcomeOpen, "welcome screen");
        await File.AppendAllTextAsync(log, "v120_welcome_closing=started\n");
        PostMessage(WinRT.Interop.WindowNative.GetWindowHandle(this), 0x0010, 0, 0); // WM_CLOSE
        await run;
        await Task.Delay(20_000);
        await File.AppendAllTextAsync(log, "v120_welcome_closing=False\n");
        return 1;
    }

    /// <summary>--notice-screens folder: pictures of About, the Help menu, the documents and the welcome screen for the review.</summary>
    private async Task<int> MakeNoticeScreens120(string target, string log)
    {
        Directory.CreateDirectory(target);
        await ResizeWorkspaceForCheck(1180);
        var taken = 0;
        async Task Picture(string name)
        {
            Shell.UpdateLayout();
            await Task.Delay(700);
            await CaptureWorkspace(Path.Combine(target, name + ".png"));
            taken++;
        }
        foreach (var (theme, name) in new[] { (ElementTheme.Light, "light"), (ElementTheme.Dark, "dark"), (ElementTheme.Light, "high-contrast-layout") })
        {
            Shell.RequestedTheme = theme;
            highContrastForCheck = name.StartsWith("high", StringComparison.Ordinal) ? true : null;
            ApplyHomeScene();
            preferences = preferences with { WelcomeSeen = null };
            var run = Execute(ShowWelcomeOnce);
            await WaitFor(() => WelcomeOpen, "welcome screen");
            await Picture("welcome-" + name);
            CompleteScreen(ContentDialogResult.Primary);
            await run;
            run = Execute(ShowAbout);
            await WaitFor(() => activeDialog is not null, "About");
            await Picture("about-" + name);
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(button => ControlText(button) == "Close"));
            await run;
        }
        highContrastForCheck = null;
        foreach (var (theme, name) in new[] { (ElementTheme.Light, "light"), (ElementTheme.Dark, "dark") })
        {
            Shell.RequestedTheme = theme;
            ApplyHomeScene();
            var run = Execute(() => ShowLicenses());
            await WaitFor(() => currentScreen is not null, "documents");
            VisibleElements(ScreenHost).OfType<ComboBox>().Single().SelectedIndex = 1;
            await Picture("documents-" + name);
            CompleteScreen(ContentDialogResult.None);
            await run;
            // The Help entries on a menu of their own: a menu inside another cannot be opened by the check.
            var menu = new MenuFlyout();
            foreach (var item in HelpMenu.Items.ToArray()) { HelpMenu.Items.Remove(item); menu.Items.Add(item); }
            menu.ShowAt(HelpCommand);
            await Task.Delay(700);
            if (VisualTreeHelper.GetOpenPopupsForXamlRoot(Shell.XamlRoot).Select(popup => popup.Child).OfType<MenuFlyoutPresenter>().FirstOrDefault() is { } shown)
            {
                await CaptureElement120(shown, Path.Combine(target, "help-menu-" + name + ".png"));
                taken++;
            }
            menu.Hide();
            await Task.Delay(300);
            foreach (var item in menu.Items.ToArray()) { menu.Items.Remove(item); HelpMenu.Items.Add(item); }
        }
        await File.AppendAllTextAsync(log, $"v120_notice_screens={taken}\n");
        return taken == 10 ? 0 : 1;
    }

    private static async Task CaptureElement120(UIElement element, string path)
    {
        var bitmap = new Microsoft.UI.Xaml.Media.Imaging.RenderTargetBitmap();
        await bitmap.RenderAsync(element);
        var pixels = System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions.ToArray(await bitmap.GetPixelsAsync());
        using var stream = new Windows.Storage.Streams.InMemoryRandomAccessStream();
        var encoder = await Windows.Graphics.Imaging.BitmapEncoder.CreateAsync(Windows.Graphics.Imaging.BitmapEncoder.PngEncoderId, stream);
        encoder.SetPixelData(Windows.Graphics.Imaging.BitmapPixelFormat.Bgra8, Windows.Graphics.Imaging.BitmapAlphaMode.Premultiplied, (uint)bitmap.PixelWidth, (uint)bitmap.PixelHeight, 96, 96, pixels);
        await encoder.FlushAsync();
        stream.Seek(0);
        await using var file = File.Create(path);
        await stream.AsStreamForRead().CopyToAsync(file);
    }
}
