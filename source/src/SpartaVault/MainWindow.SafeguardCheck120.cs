using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.2.0 WP1 (tests/Test-VaultScreensUi120.ps1 -Safeguards, --safeguards-ux). Two questions of the approval: can the default
// key get past authentication, session options or a cancel; and is anything of a previous vault on screen while another one is opened,
// cancelled or locked. The window is read at every frame. Synthetic vaults only.
public sealed partial class MainWindow
{
    private async Task<int> CheckSafeguards120(string folder, string log)
    {
        var failed = 0;
        void Record(string name, bool passed, string detail = "")
        {
            if (!passed) failed++;
            File.AppendAllText(log, $"v120_safeguards_{name}={passed} {detail}".TrimEnd() + Environment.NewLine);
        }
        // The profile names differ from the contents: only contents carry the marks.
        async Task<VaultProfile> Fixture(string name, string mark)
        {
            var path = Path.Combine(folder, name + ".kdbx");
            await using var session = new VaultSession();
            var created = await session.CreateAsync(path, name, OpeningPassword, settings: Sparta.Kdbx.KdbxSettings.Default with { Rounds = 10 });
            var group = await session.CreateGroupAsync(created.RootGroup, mark + "-group");
            foreach (var number in new[] { 1, 2, 3 })
                await session.UpdateEntryAsync(new(null, group, $"{mark}-title-{number}", $"{mark}-user", $"https://{mark}.example.test", $"{mark}-notes", $"{mark}-secret", $"{mark}-tag"));
            await session.SaveAsync();
            return profileStore.Save(new(Guid.NewGuid(), name, path, null, null));
        }
        const string markA = "alphamark", markB = "betamark";
        var a = await Fixture("Synthetic first", markA);
        var b = await Fixture("Synthetic second", markB);
        var panelOpaque = OpeningPanel.Background is SolidColorBrush { Color.A: 255, Opacity: 1 } && OpeningPanel.Opacity == 1;
        bool Panel() => OpeningPanel.Visibility == Visibility.Visible;

        IEnumerable<string> Texts(DependencyObject root, bool hiddenToo)
        {
            if (!hiddenToo && root is UIElement element && (element.Visibility == Visibility.Collapsed || element.Opacity == 0)) yield break;
            yield return AutomationProperties.GetName(root) ?? "";
            if (root is TextBlock block) yield return block.Text;
            if (root is TextBox box) yield return box.Text;
            if (root is PasswordBox secret) yield return secret.Password;
            for (var child = 0; child < VisualTreeHelper.GetChildrenCount(root); child++)
                foreach (var text in Texts(VisualTreeHelper.GetChild(root, child), hiddenToo)) yield return text;
        }
        // Which hidden controls still hold a text, for the log: types and the kind of text only.
        string Left(string mark)
        {
            var found = new SortedSet<string>(StringComparer.Ordinal);
            void Look(DependencyObject root, string path)
            {
                var name = (root as FrameworkElement)?.Name;
                var here = string.IsNullOrEmpty(name) ? path : name;
                foreach (var text in new[] { AutomationProperties.GetName(root), (root as TextBlock)?.Text, (root as TextBox)?.Text, (root as PasswordBox)?.Password })
                    if (text?.Contains(mark, StringComparison.OrdinalIgnoreCase) == true) found.Add($"{here}/{root.GetType().Name}:{text[(text.IndexOf(mark, StringComparison.OrdinalIgnoreCase) + mark.Length)..].Split('-', ' ', '.', ',').FirstOrDefault(part => part.Length > 0)}");
                for (var child = 0; child < VisualTreeHelper.GetChildrenCount(root); child++) Look(VisualTreeHelper.GetChild(root, child), here);
            }
            Look(Shell, "");
            return string.Join(" ", found);
        }
        bool Shows(string mark, bool hiddenToo = false) => Texts(Shell, hiddenToo).Any(text => text.Contains(mark, StringComparison.OrdinalIgnoreCase));
        // Everything below the opaque opening screen is covered; while it is shown only the screen itself and the title bar count.
        bool OnScreen(string mark) => Panel() ? new DependencyObject[] { TitleStrip, OpeningPanel }.Any(part => Texts(part, false).Any(text => text.Contains(mark, StringComparison.OrdinalIgnoreCase))) : Shows(mark);

        var frames = new List<(bool Panel, bool A, bool B)>();
        void Frame(object? sender, object args) => frames.Add((Panel(), OnScreen(markA), OnScreen(markB)));
        async Task<(int Old, int Total)> Watch(Func<Task> action, Func<(bool Panel, bool A, bool B), bool> old, bool afterPanel)
        {
            frames.Clear();
            CompositionTarget.Rendering += Frame;
            // Whether a frame falls between two steps is chance. So the window is also read at the moment the opening screen closes or the
            // workspace appears.
            void Changed(DependencyObject sender, DependencyProperty property) => Frame(null, new());
            var watched = new FrameworkElement[] { OpeningPanel, Workspace, SearchStrip }
                .Select(part => (part, token: part.RegisterPropertyChangedCallback(UIElement.VisibilityProperty, Changed))).ToArray();
            try { await action(); await Task.Delay(300); }
            finally
            {
                CompositionTarget.Rendering -= Frame;
                foreach (var (part, token) in watched) part.UnregisterPropertyChangedCallback(UIElement.VisibilityProperty, token);
            }
            var from = afterPanel ? frames.FindLastIndex(frame => frame.Panel) + 1 : 0;
            return (frames.Skip(from).Count(old), frames.Count - from);
        }
        PasswordBox Password() => VisibleElements(ScreenHost).OfType<PasswordBox>().First();
        Task UnlockScreen() => WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == UnlockVaultTitle &&
            VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), UnlockVaultTitle);
        InfoBar? Error() => VisibleElements(ScreenHost).OfType<InfoBar>().FirstOrDefault(bar => bar.IsOpen && bar.Severity == InfoBarSeverity.Error);
        async Task Lock120() { await RequestLock(); await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked"); }
        async Task<bool> CoreLocked()
        {
            try { await model.Session.GroupsAsync(); return false; }
            catch (Exception error) when (error is VaultOperationException or InvalidOperationException) { return true; }
        }
        async Task OpenA()
        {
            await Execute(() => OpenSavedProfile(a, OpeningPassword, null, true));
            await model.SelectEntry(model.Entries.First().Id);
            Shell.UpdateLayout();
        }
        async Task Home() { home = null; RefreshHome(); FocusLockedHome(); await Task.Delay(50); }

        // 1. The default key and authentication.
        Record("panel_opaque", panelOpaque);
        profileStore.NoteOpened(a.Id);
        await Home();
        await PressEnter120(repeated: true);
        Record("held_key_opens_nothing", currentScreen is null && !busy && !model.IsUnlocked);
        await PressEnter120();
        await UnlockScreen();
        Record("asks_for_credentials", !model.IsUnlocked && await CoreLocked() && Password().Password.Length == 0);
        await PressEnter120();
        Record("empty_password_refused", !model.IsUnlocked && !Panel() && Error() is not null && await CoreLocked());
        Password().Password = "wrong synthetic password";
        Password().Focus(FocusState.Programmatic);
        await PressEnter120();
        await WaitFor(() => !Panel() && Error() is not null, "wrong password");
        Record("wrong_password_refused", !model.IsUnlocked && await CoreLocked());

        // 2. The default key while a vault opens is Cancel; again while cancelling does nothing.
        Password().Password = OpeningPassword;
        Password().Focus(FocusState.Programmatic);
        await PressEnter120(wait: 60);
        await WaitFor(Panel, "opening");
        await PressEnter120(wait: 60);
        var cancelling = OpeningStage.Text == CancellingMessage || !Panel();
        await PressEnter120(wait: 0);
        await WaitFor(() => !Panel() && Error() is not null, "cancelled");
        Record("enter_while_opening_cancels", cancelling && !model.IsUnlocked && await CoreLocked() && Error()!.Message.StartsWith("Opening was cancelled", StringComparison.Ordinal));
        CompleteScreen(ContentDialogResult.None);
        await WaitFor(() => !busy, "back");
        var hello = Execute(async () => await Opening(async stop => { await Task.Delay(Timeout.Infinite, stop); return 0; }, shutdown.Token, HelloMessage));
        await WaitFor(Panel, "Windows Hello state");
        await PressEnter120();
        await hello;
        Record("enter_while_hello_waits_cancels", !Panel() && !model.IsUnlocked && await CoreLocked());

        // 3. The options stay through a refused and a cancelled attempt, until a vault opens with them.
        openOptions[a.Id] = new(ReadOnly: true, LocalOnly: false);
        await Home();
        await PressEnter120();
        await UnlockScreen();
        Password().Password = "wrong synthetic password";
        InvokeScreenButton("Unlock");
        await WaitFor(() => !Panel() && Error() is not null, "wrong password");
        CompleteScreen(ContentDialogResult.None);
        await WaitFor(() => !busy, "back");
        await Home();
        await PressEnter120();
        await UnlockScreen();
        Password().Password = OpeningPassword;
        InvokeScreenButton("Unlock");
        await WaitFor(() => !busy && model.IsUnlocked, "open");
        Record("options_survive_failure", model.Session.Restrictions == new SessionRestrictions(true, false));
        await Lock120();

        // 4. Nothing of the first vault once the second one is open: through Open Vault, and without a screen in between (as Windows Hello does).
        await OpenA();
        var shownBefore = Shows(markA);
        var screen = await Watch(async () =>
        {
            var switching = Execute(OpenVaultScreen);
            await WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == OpenVaultTitle, OpenVaultTitle);
            var list = VisibleElements(ScreenHost).OfType<ListView>().Single();
            list.SelectedItem = list.Items.OfType<ListViewItem>().Single(item => ((VaultProfile)item.Tag).Id == b.Id);
            InvokeScreenButton("Open Vault");
            await UnlockScreen();
            Password().Password = OpeningPassword;
            InvokeScreenButton("Unlock");
            await switching;
        }, frame => frame.A, afterPanel: true);
        Record("switch_shows_no_old_content", shownBefore && screen.Total > 0 && screen.Old == 0 && model.Active?.Path == b.VaultPath && Shows(markB) && !Shows(markA, hiddenToo: true), $"old_frames={screen.Old} of {screen.Total}");
        await Lock120();
        await OpenA();
        CopySecret("Synthetic copied text"); // Clearing it takes a moment, in which the window could still show the first vault.
        var direct = await Watch(() => Execute(() => OpenSavedProfile(b, OpeningPassword, null, true)), frame => frame.A, afterPanel: true);
        Record("direct_switch_shows_no_old_content", direct.Total > 0 && direct.Old == 0 && model.Active?.Path == b.VaultPath && !Shows(markA, hiddenToo: true), $"old_frames={direct.Old} of {direct.Total}");
        await Lock120();

        // An error after Core opened the second vault and before the window shows it: locked, with the reason, never the first vault's window.
        await OpenA();
        var broken = await Watch(async () =>
        {
            await Execute(async () =>
            {
                await Opening(stop => model.Session.OpenProfileAsync(profileStore, b, managedKeys, OpeningPassword, null, true, false, stop), shutdown.Token);
                throw new IOException("Synthetic settings error");
            });
            await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked after an error");
        }, frame => frame.A || frame.B, afterPanel: true);
        Record("error_after_opening_locks", broken.Total > 0 && broken.Old == 0 && await CoreLocked() && LockedHome.Visibility == Visibility.Visible &&
            model.StatusTitle == "Action unavailable" && !Shows(markA, hiddenToo: true) && !Shows(markB, hiddenToo: true), $"frames={broken.Old} of {broken.Total}");

        // Rows that are used again show their own entry: every row against the list it belongs to, after searches in both directions.
        await OpenA();
        var rowsRight = true;
        foreach (var query in new[] { markA + "-title-2", "", "nothing like this", "", markA + "-title-3", "" })
        {
            SearchBox.Text = query;
            await RefreshWorkspace();
            await Task.Delay(120);
            Shell.UpdateLayout();
            foreach (var entry in model.Entries)
                rowsRight &= EntriesList.ContainerFromItem(entry) is DependencyObject row && Texts(row, false).Contains(entry.Title) && Texts(row, false).Contains(entry.Secondary);
            rowsRight &= model.Entries.Count == (query.Length == 0 ? 3 : query.StartsWith("nothing", StringComparison.Ordinal) ? 0 : 1);
        }
        Record("rows_show_their_entry", rowsRight);
        await Lock120();

        // 5. A cancelled switch leaves the first vault, and nothing of the second is ever shown.
        await OpenA();
        var cancelled = await Watch(async () =>
        {
            var switching = Execute(() => OpenSavedProfile(b, OpeningPassword, null, true));
            await WaitFor(Panel, "opening");
            await Task.Delay(60);
            CancelOpening();
            await switching;
        }, frame => frame.B, afterPanel: false);
        Record("cancelled_switch_shows_no_new_content", cancelled.Total > 0 && cancelled.Old == 0 && model.Active?.Path == a.VaultPath && !Shows(markB, hiddenToo: true), $"new_frames={cancelled.Old} of {cancelled.Total}");

        // 6. A lock during a switch, and an ordinary lock: nothing of either vault, not even in hidden controls.
        var locked = await Watch(async () =>
        {
            var switching = Execute(() => OpenSavedProfile(b, OpeningPassword, null, true));
            await WaitFor(Panel, "opening");
            await Task.Delay(60);
            _ = RequestLock();
            await switching;
            await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked");
        }, frame => frame.A || frame.B, afterPanel: true);
        Record("lock_during_switch", locked.Total > 0 && locked.Old == 0 && await CoreLocked() && !Shows(markA, hiddenToo: true) && !Shows(markB, hiddenToo: true), $"frames={locked.Old} of {locked.Total} {Left(markA)}");
        await OpenA();
        SearchBox.Text = markA;
        await RefreshWorkspace();
        await Lock120();
        await Task.Delay(100);
        Record("lock", await CoreLocked() && !Shows(markA, hiddenToo: true) && model.Detail is null && model.Entries.Count == 0 && model.Groups.Count == 0, Left(markA));
        Record("complete", failed == 0, $"failed={failed}");
        return failed == 0 ? 0 : 1;
    }
}
