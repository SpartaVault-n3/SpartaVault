using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.2.0 WP1 (tests/Test-VaultScreensUi120.ps1): the default action of the vault list (--vaults-ux) and the vault
// background on the three places it can be shown, and the pictures for the visual review (--vault-screens <folder>).
// Synthetic vaults and an isolated settings file only.
public sealed partial class MainWindow
{
    private async Task<int> CheckVaultScreens120(string folder, string log)
    {
        var failed = 0;
        void Record(string name, bool passed, string detail = "")
        {
            if (!passed) failed++;
            File.AppendAllText(log, $"v120_vaults_{name}={passed} {detail}".TrimEnd() + Environment.NewLine);
        }
        DependencyObject? Focused() => FocusManager.GetFocusedElement(Shell.XamlRoot) as DependencyObject;
        static bool Accent(Button button) => ReferenceEquals(button.Style, SpartaStyle("SpartaPrimaryAction"));
        async Task Lock120()
        {
            await RequestLock();
            await WaitFor(() => !busy && !lockRequested && !model.IsUnlocked, "locked");
            Shell.UpdateLayout();
        }
        async Task Unlock120()
        {
            await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), "unlock screen");
            VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = OpeningPassword;
            InvokeScreenButton("Unlock");
            await WaitFor(() => !busy && model.IsUnlocked, "vault open");
        }

        // No remembered vaults: Add Existing Vault is the default, and Open Vault waits for a vault.
        home = null;
        RefreshHome();
        FocusLockedHome();
        Shell.UpdateLayout();
        Record("empty_default", home!.List.Items.Count == 0 && Accent(home.Add) && !Accent(home.Open) && home.Add.IsEnabled && !home.Open.IsEnabled &&
            ReferenceEquals(Focused(), home.Add));
        await PressEnter120();
        await WaitFor(() => currentScreen is not null || !busy, "Enter");
        Record("empty_enter", currentScreen is not null && AutomationProperties.GetName(ScreenHost) == "Add Existing Vault");
        CompleteScreen(ContentDialogResult.None);
        await WaitFor(() => !busy, "back");

        async Task<VaultProfile> Fixture(string name)
        {
            var path = Path.Combine(folder, name + ".kdbx");
            await using var session = new VaultSession();
            var created = await session.CreateAsync(path, name, OpeningPassword);
            foreach (var title in new[] { "Synthetic one", "Synthetic two" })
                await session.UpdateEntryAsync(new(null, created.RootGroup, title, "demo", "https://example.test", "Synthetic notes", "synthetic"));
            await session.SaveAsync();
            return profileStore.Save(new(Guid.NewGuid(), name, path, null, null));
        }
        var first = await Fixture("Synthetic A");
        var second = await Fixture("Synthetic B");
        RefreshHome();
        Shell.UpdateLayout();
        Record("remembered_default", Accent(home!.Open) && !Accent(home.Add) && home.Open.IsEnabled && home.Selected?.Id == first.Id);
        home.List.SelectedItem = null;
        Record("no_selection", !home.Open.IsEnabled);

        // The vault opened last is selected after a lock, and in the next run of the application (a new settings reader).
        await Execute(() => OpenSavedProfile(second, OpeningPassword, null, true));
        await Lock120();
        Record("last_opened_after_lock", home!.Selected?.Id == second.Id && IsWithin(Focused(), home.List));
        home = null;
        profileStore = new ProfileStore(profileStore.FilePath);
        RefreshHome();
        FocusLockedHome();
        Shell.UpdateLayout();
        Record("last_opened_next_start", home!.Selected?.Id == second.Id && IsWithin(Focused(), home.List));

        // Enter opens the selected vault, with the options ticked in its menu.
        openOptions[second.Id] = new(ReadOnly: true, LocalOnly: false);
        await PressEnter120();
        await Unlock120();
        Record("enter_opens_read_only", model.Active?.Path == second.VaultPath && model.Session.Restrictions == new SessionRestrictions(true, false));
        await Lock120();
        openOptions[second.Id] = new(ReadOnly: false, LocalOnly: true);
        await PressEnter120();
        await Unlock120();
        Record("enter_opens_local_only", model.Active?.Path == second.VaultPath && model.Session.Restrictions == new SessionRestrictions(false, true));

        // The same over an open vault. The open vault is the one opened last.
        var over = Execute(OpenVaultScreen);
        await WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == OpenVaultTitle, OpenVaultTitle);
        Shell.UpdateLayout();
        ListView List() => VisibleElements(ScreenHost).OfType<ListView>().Single();
        Button Named(string name) => VisibleElements(ScreenHost).OfType<Button>().Single(button => AutomationProperties.GetName(button) == name);
        Record("over_open_vault_default", Accent(Named("Open Vault")) && !Accent(Named("Add Existing Vault")) && IsWithin(Focused(), List()) &&
            List().SelectedItem is ListViewItem { Tag: VaultProfile current } && current.Id == second.Id);
        Record("background_choosing", HomeScene.Visibility == Visibility.Visible && SceneVeil.Visibility == Visibility.Visible);
        openOptions[first.Id] = new(ReadOnly: true, LocalOnly: false);
        var other = List().Items.OfType<ListViewItem>().Single(item => ((VaultProfile)item.Tag).Id == first.Id);
        List().SelectedItem = other;
        other.Focus(FocusState.Programmatic);
        await PressEnter120();
        await WaitFor(() => AutomationProperties.GetName(ScreenHost) == UnlockVaultTitle, UnlockVaultTitle);
        await Unlock120();
        await over;
        Record("over_open_vault_enter", model.Active?.Path == first.VaultPath && model.Session.Restrictions == new SessionRestrictions(true, false));

        // The background: one drawing, kept through searches, selection and refreshes.
        var original = preferences;
        var drawing = HomeScene.Children.FirstOrDefault();
        SearchBox.Text = "two";
        await RefreshWorkspace();
        await model.SelectEntry(model.Entries.First().Id);
        SearchBox.Text = "";
        await RefreshWorkspace();
        Record("background_not_redrawn", drawing is not null && ReferenceEquals(drawing, HomeScene.Children.FirstOrDefault()) && HomeScene.Visibility == Visibility.Visible);
        await Lock120();
        async Task<(bool Locked, bool Opening, bool Workspace)> Shown(VaultPreferences wanted, bool contrast = false)
        {
            preferences = wanted;
            highContrastForCheck = contrast ? true : null;
            ApplyHomeScene();
            ShowScene();
            var locked = HomeScene.Visibility == Visibility.Visible && HomeScene.Children.Count > 0;
            var veiled = SceneVeil.Visibility == Visibility.Visible;
            var opening = OpeningScene.Children.Count > 0;
            await Execute(() => OpenSavedProfile(second, OpeningPassword, null, true));
            var workspace = HomeScene.Visibility == Visibility.Visible && HomeScene.Children.Count > 0;
            // The veil and the denser panes are there exactly when the picture is.
            if (veiled || workspace != (SceneVeil.Visibility == Visibility.Visible) || workspace != EntriesPane.Background is not null ||
                workspace != EditorSurface.Background is not null) Record("background_surfaces", false);
            await Lock120();
            return (locked, opening, workspace);
        }
        var all = original with { HomeBackground = 1, BackgroundOnLocked = true, BackgroundOnOpening = true, BackgroundOnWorkspace = true };
        Record("background_everywhere", await Shown(all) == (true, true, true));
        Record("background_locked_off", await Shown(all with { BackgroundOnLocked = false }) == (false, true, true));
        Record("background_opening_off", await Shown(all with { BackgroundOnOpening = false }) == (true, false, true));
        Record("background_workspace_off", await Shown(all with { BackgroundOnWorkspace = false }) == (true, true, false));
        Record("background_plain", await Shown(all with { HomeBackground = 0 }) == (false, false, false));
        Record("background_high_contrast", await Shown(all, contrast: true) == (false, false, false));

        // Settings > Appearance reads and saves the three choices, in the local settings file only.
        preferences = original;
        highContrastForCheck = null;
        ApplyHomeScene();
        var settings = Execute(ApplicationSettings);
        await WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == "Settings", "Settings");
        Shell.UpdateLayout();
        CheckBox Box(string label) => VisibleElements(ScreenHost).OfType<CheckBox>().Single(box => (string?)box.Content == label);
        string[] labels = ["Vault selection and locked screen", "Vault opening screen", "Unlocked workspace"];
        var allOn = labels.All(label => Box(label).IsChecked == true);
        var pickers = VisibleElements(ScreenHost).OfType<GridView>().Select(view => AutomationProperties.GetName(view)).ToArray();
        Box(labels[2]).IsChecked = false;
        InvokeScreenButton("Apply");
        await WaitFor(() => !profileStore.Preferences().BackgroundOnWorkspace, "settings saved");
        var saved = profileStore.Preferences();
        Record("settings", allOn && pickers.SequenceEqual(["Vault background", "Title bar background"]) && saved.BackgroundOnLocked && saved.BackgroundOnOpening &&
            saved.HomeBackground == original.HomeBackground && saved.TitleBackdrop == original.TitleBackdrop, string.Join("|", pickers));
        CompleteScreen(ContentDialogResult.None);
        await settings;
        Record("complete", failed == 0, $"failed={failed}");
        return failed == 0 ? 0 : 1;
    }

    /// <summary>A real Enter key press for this window's own keyboard focus. It is posted to this process only, so no other window can receive it.</summary>
    private async Task PressEnter120(bool repeated = false, int wait = 250)
    {
        if (wait > 100) await Task.Delay(100);
        var target = WinRT.Interop.WindowNative.GetWindowHandle(this);
        EnumChildWindows(target, (child, _) =>
        {
            var name = new char[128];
            if (!new string(name, 0, GetClassName(child, name, name.Length)).StartsWith("InputSite", StringComparison.Ordinal)) return true;
            target = child;
            return false;
        }, 0);
        PostMessage(target, 0x0100, 0x0D, repeated ? 0x401C0001 : 0x001C0001); // Bit 30: the key was already down.
        PostMessage(target, 0x0101, 0x0D, unchecked((nint)0xC01C0001));
        await Task.Delay(wait);
    }

    private delegate bool ChildWindowCallback(nint window, nint parameter);
    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool EnumChildWindows(nint parent, ChildWindowCallback callback, nint parameter);
    [DllImport("user32.dll", EntryPoint = "GetClassNameW", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetClassName(nint window, [Out] char[] name, int length);

    private async Task<int> MakeVaultScreens120(string target, string folder, string log)
    {
        Directory.CreateDirectory(target);
        async Task<VaultProfile> Fixture(string name, bool entries)
        {
            var path = Path.Combine(folder, name + ".kdbx");
            await using var session = new VaultSession();
            var created = await session.CreateAsync(path, name, OpeningPassword);
            if (entries)
            {
                var ids = new Dictionary<string, Guid>();
                foreach (var group in new[] { "Banking", "Shopping", "Travel", "Work" }) ids[group] = await session.CreateGroupAsync(created.RootGroup, group);
                foreach (var (group, title, tags) in new[] { ("Banking", "Example Bank", "money"), ("Banking", "Example Card", "money"), ("Shopping", "Example Shop", "Favorite;family"),
                    ("Shopping", "Example Books", ""), ("Travel", "Example Air", "family;trips"), ("Travel", "Example Rail", "trips"), ("Work", "Example Mail", "Favorite") })
                    await session.UpdateEntryAsync(new(null, ids[group], title, "alex@example.com", "https://www.example.com", "Order number and delivery notes can go here.",
                        "T4!nebula-Falcon-82", tags));
            }
            await session.SaveAsync();
            return profileStore.Save(new(Guid.NewGuid(), name, path, null, null));
        }
        var taken = 0;
        async Task Picture(string name)
        {
            Shell.UpdateLayout();
            await Task.Delay(300);
            await CaptureWorkspace(Path.Combine(target, name + ".png"));
            taken++;
        }
        async Task Look(string background, ElementTheme theme)
        {
            Shell.RequestedTheme = theme;
            preferences = preferences with { HomeBackground = Array.IndexOf(HomeBackgroundNames, background) };
            ApplyHomeScene();
            await Task.Delay(60);
        }
        async Task Screen(Func<Task> action, string title, string name)
        {
            var run = Execute(action);
            await WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == title, title);
            await Task.Delay(500); // The appearing animation.
            await Picture(name);
            CompleteScreen(ContentDialogResult.None);
            await run;
        }
        ElementTheme[] themes = [ElementTheme.Light, ElementTheme.Dark];
        static string Name(ElementTheme theme) => theme == ElementTheme.Light ? "light" : "dark";
        await ResizeWorkspaceForCheck(1180);
        home = null;
        RefreshHome();
        FocusLockedHome();
        await Look("Aegean", ElementTheme.Light);
        await Picture("locked-no-vaults-light");
        var holiday = await Fixture("Holiday home", entries: false);
        var main = await Fixture("Home", entries: true);
        profileStore.NoteOpened(main.Id);
        home = null;
        RefreshHome();
        FocusLockedHome();
        foreach (var theme in themes)
        {
            await Look("Aegean", theme);
            await Picture($"locked-{Name(theme)}");
            await Screen(OpenVaultScreen, UnlockVaultTitle, $"unlock-{Name(theme)}");
        }
        await Execute(() => OpenSavedProfile(main, OpeningPassword, null, true));
        var shop = model.Entries.First(entry => entry.Title == "Example Shop");
        foreach (var theme in themes)
        {
            var name = Name(theme);
            await Look("Aegean", theme);
            await model.SelectEntry(shop.Id);
            EntriesList.SelectedItem = model.Entries.First(entry => entry.Id == shop.Id);
            await Picture($"workspace-{name}");
            model.Report("Changes pending", "The server could not be reached. Your changes are saved on this computer.", InfoBarSeverity.Warning);
            await Picture($"workspace-message-{name}");
            model.Report("", "");
            await Execute(() => BeginEntryEditor(model.Detail));
            await Picture($"workspace-editor-{name}");
            EndEntryEditor();
            SearchBox.Text = "trips";
            await RefreshWorkspace();
            await Task.Delay(400);
            await Picture($"workspace-search-{name}");
            SearchBox.Text = "";
            await RefreshWorkspace();
            await Task.Delay(400);
            await Screen(OpenVaultScreen, OpenVaultTitle, $"open-vault-over-open-vault-{name}");
            await Screen(ApplicationSettings, "Settings", $"settings-{name}");
            foreach (var background in HomeBackgroundNames)
            {
                await Look(background, theme);
                await Picture($"all-{name}-{background}".ToLowerInvariant());
            }
        }
        await RequestLock();
        await File.AppendAllTextAsync(log, $"v120_vaults_screens={taken == 5 + 2 * (6 + HomeBackgroundNames.Length)} pictures={taken}\nv120_vaults_complete=True\n");
        return 0;
    }
}
