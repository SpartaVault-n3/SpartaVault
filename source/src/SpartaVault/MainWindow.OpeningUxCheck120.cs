using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.2.0 WP1 (tests/Test-OpeningUi120.ps1, --opening-ux): the opening panel, every error, cancel, a second
// request, and a lock while opening. Synthetic vaults with a slowed key derivation, so that each interruption falls inside it.
public sealed partial class MainWindow
{
    private async Task<int> CheckOpeningUx120(string folder, string log)
    {
        var failed = 0;
        void Record(string name, bool passed, string detail = "")
        {
            if (!passed) failed++;
            File.AppendAllText(log, $"v120_opening_{name}={passed} {detail}".TrimEnd() + Environment.NewLine);
        }
        var slow = Sparta.Kdbx.KdbxSettings.Default with { Rounds = 12 };
        async Task<VaultProfile> Fixture(string name)
        {
            var path = Path.Combine(folder, name + ".kdbx");
            await using var session = new VaultSession();
            await session.CreateAsync(path, name, OpeningPassword, settings: slow);
            await session.SaveAsync();
            return profileStore.Save(new(Guid.NewGuid(), name, path, null, null));
        }
        var first = await Fixture("Synthetic first");
        var second = await Fixture("Synthetic second");
        var announced = openingAnnouncements = [];
        bool Panel120() => OpeningPanel.Visibility == Visibility.Visible;
        PasswordBox Password() => VisibleElements(ScreenHost).OfType<PasswordBox>().First();
        InfoBar? Error() => VisibleElements(ScreenHost).OfType<InfoBar>().FirstOrDefault(bar => bar.IsOpen && bar.Severity == InfoBarSeverity.Error);
        async Task<Task> Screen(VaultProfile vault, bool localOnly = false, bool readOnly = false)
        {
            var run = Execute(() => UnlockProfile(vault, localOnly: localOnly, readOnly: readOnly));
            await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), "unlock screen");
            return run;
        }
        void Unlock(string password = OpeningPassword) { Password().Password = password; InvokeScreenButton("Unlock"); }
        async Task Lock120() { await RequestLock(); await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked"); }

        // The panel is on screen at once: measured to the second frame drawn after the request.
        var opening = await Screen(first);
        var frames = 0;
        double shown = 0;
        var clock = new Stopwatch();
        void Rendered(object? sender, object args) { if (Panel120() && ++frames == 2) shown = clock.Elapsed.TotalMilliseconds; }
        CompositionTarget.Rendering += Rendered;
        clock.Start();
        Unlock();
        await WaitFor(() => frames >= 2, "opening panel drawn");
        CompositionTarget.Rendering -= Rendered;
        Record("indicator", shown < 200 && OpeningStage.Text == "Opening your vault…" && !opening.IsCompleted, $"shown_ms={shown:0}");
        Record("focus_cancel", ReferenceEquals(FocusManager.GetFocusedElement(Shell.XamlRoot), OpeningCancel));
        // A second request: the button again, the application's own guard, and the opening helper itself.
        var refused = "";
        try { await Opening(_ => Task.FromResult(0), shutdown.Token); } catch (VaultOperationException error) { refused = error.Code; }
        await Execute(() => UnlockProfile(second));
        Record("duplicate_blocked", refused == "opening_in_progress" && Panel120() && !opening.IsCompleted);
        await opening;
        Record("opened", model.IsUnlocked && !Panel120() && model.Active?.Path == first.VaultPath);
        Record("focus_after", FocusManager.GetFocusedElement(Shell.XamlRoot) is DependencyObject focus && (IsWithin(focus, Workspace) || ReferenceEquals(focus, NewEntryCommand)));
        Record("announced", announced.SequenceEqual(["Opening your vault…", "Vault open."]), string.Join("|", announced));
        await Lock120();

        // Wrong password: the screen stays, says so, and the keyboard is back in the password box.
        opening = await Screen(first);
        Unlock("wrong synthetic password");
        await WaitFor(() => Error() is not null, "wrong password message");
        var focused = FocusManager.GetFocusedElement(Shell.XamlRoot) as DependencyObject;
        Record("wrong_password", !Panel120() && !model.IsUnlocked && Error()!.Message.Contains("Check the master password and key file", StringComparison.Ordinal) &&
            IsWithin(focused, Password()));

        // Cancel, then the same screen again.
        announced.Clear();
        Unlock();
        await WaitFor(Panel120, "opening panel");
        await Task.Delay(60);
        InvokeControl(OpeningCancel);
        var cancelling = OpeningStage.Text == "Cancelling…" && Panel120() && !OpeningCancel.IsEnabled;
        await WaitFor(() => !Panel120() && Error() is not null, "cancelled message");
        Record("cancel", cancelling && !model.IsUnlocked && Error()!.Message.StartsWith("Opening was cancelled", StringComparison.Ordinal) && announced.Contains("Cancelling…"));
        Unlock();
        await opening;
        Record("open_after_cancel", model.IsUnlocked && model.Active?.Path == first.VaultPath);

        // Switching: the first vault's opening is cancelled, the second opens, and nothing of the first arrives later.
        await Lock120();
        var direct = Execute(() => OpenSavedProfile(first, OpeningPassword, null, true));
        await WaitFor(Panel120, "opening panel");
        CancelOpening();
        await direct;
        var told = model.StatusTitle == "Opening cancelled" && !model.IsUnlocked;
        await Execute(() => OpenSavedProfile(second, OpeningPassword, null, true));
        await Task.Delay(300);
        Record("switch", told && model.Active?.Path == second.VaultPath && VaultIdentity.Text == second.Name);
        await Lock120();

        // Damaged file: named as damage, without a path.
        var damaged = Path.Combine(folder, "damaged.kdbx");
        var bytes = await File.ReadAllBytesAsync(first.VaultPath);
        await File.WriteAllBytesAsync(damaged, bytes[..^24]);
        await Execute(() => OpenLocalVault(damaged, null, OpeningPassword, null, true));
        Record("damaged", !model.IsUnlocked && !Panel120() && model.StatusTitle == "Vault file could not be read" &&
            model.StatusMessage.Contains("damaged or incomplete", StringComparison.Ordinal) && !model.StatusMessage.Contains(folder, StringComparison.OrdinalIgnoreCase));

        // Read-only and local copy only use the same panel.
        foreach (var (localOnly, readOnly) in new[] { (false, true), (true, false) })
        {
            opening = await Screen(first, localOnly, readOnly);
            Unlock();
            var panel = Panel120();
            await opening;
            Record(readOnly ? "read_only" : "local_only", panel && model.IsUnlocked && model.Session.Restrictions == new SessionRestrictions(readOnly, localOnly));
            await Lock120();
        }

        // Every kind of lock while opening ends locked, and stays so after the late result.
        var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
        foreach (var (name, lockNow) in new (string, Action)[]
        {
            ("lock_manual", () => _ = RequestLock()),
            ("lock_windows", () => PostMessage(handle, 0x02B1, 7, 0)),
            ("lock_suspend", () => PostMessage(handle, 0x0218, 4, 0)),
            ("lock_idle", () => { lastActivity = DateTimeOffset.UtcNow - idleTimeout - TimeSpan.FromSeconds(1); Tick(timer, new()); })
        })
        {
            var external = externalLockDuringCheck;
            opening = await Screen(first);
            Unlock();
            await WaitFor(Panel120, "opening panel");
            await Task.Delay(60);
            var inside = !opening.IsCompleted;
            lockNow();
            await opening;
            await WaitFor(() => !busy && !lockRequested, name);
            await Task.Delay(250);
            var core = false;
            try { await model.Session.GroupsAsync(); core = true; }
            catch (Exception error) when (error is VaultOperationException or InvalidOperationException) { }
            Record(name, inside && !core && !model.IsUnlocked && !Panel120() && currentScreen is null && VaultIdentity.Text == "Vault locked" && model.Entries.Count == 0);
            // This lock was asked for by the check itself.
            externalLockDuringCheck = external;
            lastActivity = DateTimeOffset.UtcNow;
        }

        await CheckInstalledCopies120(first, second, Record);

        // No name, path or password in the log lines written while opening.
        var diagnostics = VaultDiagnostics.ExportCurrentSession();
        Record("no_private_logs", new[] { "Synthetic first", "Synthetic second", OpeningPassword, folder, "damaged.kdbx" }.All(text =>
            !diagnostics.Contains(text, StringComparison.OrdinalIgnoreCase) && !diagnostics.Contains(text.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase)));
        openingAnnouncements = null;
        Record("complete", failed == 0, $"failed={failed}");
        return failed == 0 ? 0 : 1;
    }

    // The pictures for the visual review (--opening-screens <folder>): a real opening of a synthetic vault on each background, with a
    // key derivation slow enough to be photographed. Only the application's own content is drawn, never the desktop. The Windows Hello
    // state is shown without asking Windows. Settings are changed in memory only.
    private async Task<int> MakeOpeningScreens120(string target, string folder, string log)
    {
        Directory.CreateDirectory(target);
        var path = Path.Combine(folder, "Pictures.kdbx");
        await using (var session = new VaultSession())
        {
            await session.CreateAsync(path, "Synthetic pictures", OpeningPassword, settings: Sparta.Kdbx.KdbxSettings.Default with { Rounds = 30, Parallelism = 1 });
            await session.SaveAsync();
        }
        var profile = profileStore.Save(new(Guid.NewGuid(), "Synthetic pictures", path, null, null));
        var taken = 0;
        async Task Look(string background, ElementTheme theme, int width = 1180)
        {
            await ResizeWorkspaceForCheck(width);
            Shell.RequestedTheme = theme;
            preferences = preferences with { HomeBackground = Array.IndexOf(HomeBackgroundNames, background) };
            ApplyHomeScene();
            await Task.Delay(150);
        }
        async Task Picture(string name)
        {
            Shell.UpdateLayout();
            await Task.Delay(450);
            if (OpeningPanel.Visibility != Visibility.Visible) throw new InvalidOperationException("The opening ended before its picture: " + name);
            await CaptureWorkspace(Path.Combine(target, name + ".png"));
            taken++;
        }
        async Task Open(string name, bool cancel = false)
        {
            var run = Execute(() => OpenSavedProfile(profile, OpeningPassword, null, true));
            await WaitFor(() => OpeningPanel.Visibility == Visibility.Visible, "opening screen");
            if (cancel)
            {
                await Task.Delay(100); // Inside the key derivation, which cannot be interrupted.
                CancelOpening();
            }
            await Picture(name);
            CancelOpening();
            await run;
        }
        await Look("Aegean", ElementTheme.Light);
        await CaptureWorkspace(Path.Combine(target, "00-locked-screen-aegean-light.png"));
        await Open("01-opening-aegean-light");
        await Look("Aegean", ElementTheme.Dark);
        await Open("02-opening-aegean-dark");
        await Look("Dusk", ElementTheme.Light);
        await Open("03-opening-dusk-light");
        await Look("Aurora", ElementTheme.Dark);
        await Open("04-opening-aurora-dark");
        await Look("Plain", ElementTheme.Light);
        await Open("05-opening-plain-light");
        await Look("Plain", ElementTheme.Dark);
        await Open("06-opening-plain-dark");
        await Look("Aegean", ElementTheme.Light);
        await Open("07-cancelling", cancel: true);
        await Look("Aegean", ElementTheme.Dark);
        var hello = Execute(async () => await Opening(async stop => { await Task.Delay(Timeout.Infinite, stop); return 0; }, shutdown.Token, HelloMessage));
        await WaitFor(() => OpeningPanel.Visibility == Visibility.Visible, "Windows Hello state");
        await Picture("08-waiting-for-windows-hello");
        CancelOpening();
        await hello;
        await Look("Aegean", ElementTheme.Light, 720);
        AppWindow.Resize(new((int)(720 * Shell.XamlRoot.RasterizationScale), (int)(520 * Shell.XamlRoot.RasterizationScale)));
        await Open("09-small-window");
        // Every other background, so that none is left unseen.
        await Look("Plain", ElementTheme.Light);
        foreach (var theme in new[] { ElementTheme.Light, ElementTheme.Dark })
            foreach (var background in HomeBackgroundNames)
            {
                await Look(background, theme);
                ShowOpeningPanel(OpeningMessage);
                await Picture($"all-{theme}-{background}".ToLowerInvariant());
                HideOpeningPanel();
            }
        await File.AppendAllTextAsync(log, $"v120_opening_screens={taken == 9 + 2 * HomeBackgroundNames.Length} pictures={taken}\n");
        await File.AppendAllTextAsync(log, "v120_opening_complete=True\n");
        return 0;
    }

    // After the independent review: the window and Core say the same when a cancel or lock meets a copy being installed.
    private async Task CheckInstalledCopies120(VaultProfile first, VaultProfile second, Action<string, bool, string> record)
    {
        async Task<string> Core() { try { return (await model.Session.PropertiesAsync()).Name; } catch (VaultOperationException) { return ""; } }

        // Adding a WebDAV vault while another vault is open. Cancelled before the copy is installed: the open vault stays, in both.
        await Execute(() => OpenSavedProfile(first, OpeningPassword, null, true));
        var before = openingTransport;
        using var server = new OpeningFixture(await File.ReadAllBytesAsync(second.VaultPath));
        openingTransport = server;
        try
        {
            var profiles = profileStore.List().Count;
            var adding = Execute(OpenRemote);
            await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<TextBox>().Any(box => (string?)box.Header == "WebDAV folder URL"), "Open from WebDAV");
            TextBox Box(string header) => VisibleElements(ScreenHost).OfType<TextBox>().Single(box => (string?)box.Header == header);
            Box("WebDAV folder URL").Text = "https://example.test/vaults";
            Box("Vault file").Text = "Synthetic added.kdbx";
            Box("WebDAV username").Text = "test";
            VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = "synthetic WebDAV password";
            InvokeScreenButton("Download");
            await WaitFor(() => VisibleElements(ScreenHost).OfType<CheckBox>().Any(box => ControlText(box)?.StartsWith("Store the WebDAV password", StringComparison.Ordinal) == true), "copy options");
            InvokeScreenButton("Continue");
            await WaitFor(() => VisibleElements(ScreenHost).OfType<PasswordBox>().Any(box => (string?)box.Header == "Master password"), "master password");
            void Unlock() { VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = OpeningPassword; InvokeScreenButton("Unlock"); }
            Unlock();
            await WaitFor(() => OpeningPanel.Visibility == Visibility.Visible, "opening panel");
            CancelOpening();
            await WaitFor(() => OpeningPanel.Visibility == Visibility.Collapsed, "cancelled");
            record("webdav_cancel_keeps_open_vault", await Core() == "Synthetic first" && model.IsUnlocked && model.Active?.Path == first.VaultPath &&
                profileStore.List().Count == profiles, "");
            // The same screen again adds it, and the window follows Core.
            Unlock();
            await adding;
            var added = profileStore.List().SingleOrDefault(item => item.Endpoint is not null);
            record("webdav_added", await Core() == "Synthetic second" && model.IsUnlocked && added is not null && model.Active?.Path == added.VaultPath, "");
            await RequestLock();
            await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked");
            if (added is not null) profileStore.Remove(added.Id);
        }
        finally { openingTransport = before; }

        // A recovery that was already installed when the cancel or the lock came: reported as done, never as cancelled.
        var late = false;
        await Execute(async () =>
        {
            (var recovered, late) = await Recovering(async stop =>
            {
                var opened = await model.Session.OpenAsync(first.VaultPath, OpeningPassword);
                CancelOpening();
                return opened;
            }, shutdown.Token, "Recovery completed");
            await ShowOpenedVault(recovered, first, refreshOnOpen: false);
            ReportLateCancel("Recovery completed");
        });
        record("recovery_late_cancel", late && await Core() == "Synthetic first" && model.StatusTitle == "Recovery completed" &&
            model.StatusMessage.Contains("already installed", StringComparison.Ordinal), "");
        await Execute(async () => await Recovering(async stop =>
        {
            var opened = await model.Session.OpenAsync(first.VaultPath, OpeningPassword);
            _ = RequestLock();
            return opened;
        }, shutdown.Token, "Recovery completed"));
        await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked after a recovery");
        record("recovery_late_lock", await Core() == "" && model.StatusTitle == "Recovery completed" && model.StatusMessage.Contains("Unlock the vault", StringComparison.Ordinal), "");
    }
}
