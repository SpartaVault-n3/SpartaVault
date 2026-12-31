using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: the remembered-vault list. One list serves the locked home screen and Open Vault over an open vault, with
// Add Existing Vault and Open Vault below it. 1.1.9: each vault's menu also holds its two session options, ticked like Sort.
public sealed partial class MainWindow
{
    /// <summary>The remembered-vault list with its buttons, and what it last showed.</summary>
    private sealed record VaultChooser(StackPanel Panel, ListView List, Button Open, Button Add,
        (VaultProfile Profile, string Status)[] Shown, Action ShowOptions)
    {
        internal VaultProfile? Selected => (List.SelectedItem as ListViewItem)?.Tag as VaultProfile;
    }

    private VaultChooser? home;

    /// <summary>The session options ticked for the next opening, by vault. They are never saved, always shown on the vault's row, and
    /// cleared once a vault opens.</summary>
    private readonly Dictionary<Guid, SessionRestrictions> openOptions = [];

    private SessionRestrictions OpenOptions(VaultProfile vault) => openOptions.GetValueOrDefault(vault.Id, SessionRestrictions.None);

    /// <summary>The locked home screen's list. It is rebuilt only when what it shows changed, so a background refresh never moves
    /// the focus; the selection is kept.</summary>
    private void RefreshHome()
    {
        IReadOnlyList<VaultProfile> saved;
        try { saved = SavedVaults(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            saved = [];
            model.Report("Remembered vaults unavailable", "Choose an encrypted database through Add Existing Vault.");
        }
        if (home?.Shown.SequenceEqual(ShownVaults(saved)) == true)
        {
            home.ShowOptions();
            return;
        }
        var before = home;
        var focused = Shell.XamlRoot is { } root && FocusManager.GetFocusedElement(root) is DependencyObject element &&
            VisualAncestors(element).Contains(HomeContent);
        home = BuildVaultChooser(saved, before?.Selected?.Id ?? LastOpenedVault(), HomeAction, OpenHomeVault);
        HomeContent.Content = home.Panel;
        if (focused) FocusHome();
    }

    /// <summary>1.2.0: the vault the list selects first: the one opened last.</summary>
    private Guid? LastOpenedVault()
    {
        try { return profileStore.LastOpenedVault(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { return null; }
    }

    /// <summary>1.2.0: remembers which vault was opened last. The locked screen's list then starts from it. A settings file that
    /// cannot be written now never affects the opening.</summary>
    private void NoteOpenedVault(VaultProfile vault)
    {
        home = null;
        try { profileStore.NoteOpened(vault.Id); }
        catch { } // Only the list's starting selection is lost.
    }

    private VaultProfile[] SavedVaults() => profileStore.List().OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();

    // Whole profiles are compared, so the menus never act on settings that have changed since.
    private (VaultProfile, string)[] ShownVaults(IEnumerable<VaultProfile> saved) =>
        saved.Select(item => (item, RememberedVaultStatus(item))).ToArray();

    /// <summary>The line below a vault's name: its storage and synchronization status, then the options ticked for its next opening.</summary>
    private string RowStatus(VaultProfile vault)
    {
        var options = OpenOptions(vault);
        return string.Join(" · ", new[] { RememberedVaultStatus(vault), options.ReadOnly ? "Opens read-only" : null,
            options.LocalOnly ? "Local copy only" : null }.OfType<string>());
    }

    /// <summary>1.2.0: the locked screen starts at its default action, so Enter opens the selected vault (or adds the first one).</summary>
    private void FocusLockedHome()
    {
        lockedHomeFocus = false;
        if (model.IsUnlocked || currentScreen is not null || activeDialog is not null || lockRequested || home is null) return;
        LockedHome.UpdateLayout(); // A list that was just built or shown cannot take the focus before it is laid out.
        FocusHome();
    }

    private bool lockedHomeFocus;

    private void FocusHome() => (home!.List.Items.Count > 0 ? (Control)home.List : home.Add).Focus(FocusState.Programmatic);

    /// <summary>Unlocks a vault with the options ticked in its menu. A cancelled or failed unlock keeps them, so a retry never opens
    /// with more access than was asked for.</summary>
    private async Task<bool> UnlockWithOptions(VaultProfile vault)
    {
        var options = OpenOptions(vault);
        if (!await UnlockProfile(vault, localOnly: options.LocalOnly, readOnly: options.ReadOnly)) return false;
        openOptions.Clear();
        return true;
    }

    private async void HomeAction(Func<Task> action) => await Execute(async () =>
    {
        await action();
        if (!model.IsUnlocked) RefreshHome();
    });

    private async void OpenHomeVault() => await Execute(OpenSelectedHomeVault);

    private async Task OpenSelectedHomeVault()
    {
        if (home?.Selected is { } selected)
            await UnlockWithOptions(selected);
    }

    /// <param name="run">Runs a vault's action or Add Existing Vault.</param>
    /// <param name="open">Opens the selected vault with the options (double-click, Enter and the button).</param>
    private VaultChooser BuildVaultChooser(IReadOnlyList<VaultProfile> saved, Guid? focus, Action<Func<Task>> run, Action open)
    {
        var panel = Panel();
        var list = new ListView { SelectionMode = ListViewSelectionMode.Single, MaxHeight = 330 };
        AutomationProperties.SetName(list, "Remembered vaults");
        // 1.2.0: one default action. With remembered vaults it is Open Vault, for the selected one; without any it is Add Existing Vault.
        var openSelected = ScreenAction("Open Vault", primary: saved.Count > 0);
        openSelected.Click += (_, _) => open();
        var add = IconAction("Add Existing Vault", "\uE8DA", primary: saved.Count == 0);
        add.Click += (_, _) => run(AddExistingVault);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 0),
            Children = { add, openSelected } };
        panel.SizeChanged += (_, args) => buttons.Orientation = args.NewSize.Width < 380 ? Orientation.Vertical : Orientation.Horizontal;
        // Enter anywhere on the list's panel is the default action; a focused button keeps its own Enter.
        panel.KeyDown += (_, args) =>
        {
            if (args.Key != Windows.System.VirtualKey.Enter || args.OriginalSource is Button) return;
            args.Handled = true;
            if (args.KeyStatus.WasKeyDown) return; // A key still held from elsewhere, for example from Lock, never starts an opening.
            if (list.SelectedItem is ListViewItem) open();
            else if (saved.Count == 0) run(AddExistingVault);
        };
        Action showOptions = () => { };
        foreach (var item in saved)
        {
            var container = new ListViewItem { Tag = item, MinHeight = 60, HorizontalContentAlignment = HorizontalAlignment.Stretch };
            var row = new Grid { ColumnSpacing = 14 };
            foreach (var width in new[] { GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto })
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = width });
            row.Children.Add(new Border { Style = SpartaStyle("SpartaVaultTile"),
                Child = new FontIcon { Glyph = item.Endpoint is null ? "\uE8B7" : "\uE753", FontSize = 17, Style = SpartaStyle("SpartaAccentIcon") } });
            var status = SupportingText("");
            var text = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new TextBlock { Text = item.Name, Style = SpartaStyle("SpartaSectionTitle"), TextWrapping = TextWrapping.NoWrap,
                    TextTrimming = TextTrimming.CharacterEllipsis },
                status
            } };
            Grid.SetColumn(text, 1);
            row.Children.Add(text);
            var more = IconButton("\uE712", $"Actions for {item.Name}");
            more.VerticalAlignment = VerticalAlignment.Center;
            more.DoubleTapped += (_, args) => args.Handled = true;
            Grid.SetColumn(more, 2);
            row.Children.Add(more);
            container.Content = row;
            // One menu serves right-click and the button, so its ticks always agree.
            var (menu, showTicks) = VaultMenu(item, run, ShowStatus, () => list.SelectedItem = container);
            more.Flyout = container.ContextFlyout = menu;
            ShowStatus();
            showOptions += ShowStatus;
            showOptions += showTicks;

            void ShowStatus()
            {
                status.Text = RowStatus(item);
                AutomationProperties.SetName(container, $"{item.Name}, {status.Text}");
            }
            container.DoubleTapped += (_, _) =>
            {
                list.SelectedItem = container;
                open();
            };
            container.KeyDown += (_, args) =>
            {
                if (args.Key != Windows.System.VirtualKey.Enter || args.OriginalSource is Button) return;
                args.Handled = true;
                if (args.KeyStatus.WasKeyDown) return;
                list.SelectedItem = container;
                open();
            };
            list.Items.Add(container);
        }

        if (saved.Count > 0)
        {
            list.SelectedItem = list.Items.OfType<ListViewItem>().FirstOrDefault(entry => (entry.Tag as VaultProfile)?.Id == focus) ?? list.Items[0];
            list.SelectionChanged += (_, _) => openSelected.IsEnabled = list.SelectedItem is ListViewItem;
            foreach (var part in new FrameworkElement[] { SectionHeading("Remembered vaults"), list, buttons }) panel.Children.Add(part);
            KeepListInView(panel, list);
        }
        else
        {
            openSelected.IsEnabled = false;
            foreach (var part in new FrameworkElement[] { SectionHeading("No remembered vaults"),
                SupportingText("Add an existing vault, or create one with New Vault in the command bar."), buttons }) panel.Children.Add(part);
        }
        return new VaultChooser(panel, list, openSelected, add, ShownVaults(saved), showOptions);
    }

    /// <summary>A vault's menu: the two options for its next opening, ticked or not like the Sort menu, then its actions.</summary>
    /// <param name="run">Runs an action.</param>
    /// <param name="changed">Called after an option changes, to show it on the row.</param>
    /// <param name="opening">Called before the menu opens, to select the vault it belongs to.</param>
    /// <returns>The menu, and an action that ticks its options as they are now.</returns>
    private (MenuFlyout Menu, Action ShowTicks) VaultMenu(VaultProfile vault, Action<Func<Task>> run, Action changed, Action opening)
    {
        var menu = new MenuFlyout();
        var readOnly = Option("Open read-only", ReadOnlyOptionText, value => OpenOptions(vault) with { ReadOnly = value });
        var localOnly = Option("Open local copy only", vault.Endpoint is null ? LocalCopyUnavailableText : LocalCopyOptionText,
            value => OpenOptions(vault) with { LocalOnly = value });
        menu.Items.Add(new MenuFlyoutSeparator());
        Add("Vault settings", () => EditProfile(vault));
        Add("Vault information", () => OpenVaultInformation(vault));
        Add("Remove from list", () => ConfirmRemoveVault(vault));
        Synchronize();
        menu.Opening += (_, _) =>
        {
            opening();
            Synchronize();
        };
        return (menu, Synchronize);

        ToggleMenuFlyoutItem Option(string label, string help, Func<bool, SessionRestrictions> change)
        {
            var item = new ToggleMenuFlyoutItem { Text = label };
            AutomationProperties.SetHelpText(item, help);
            ToolTipService.SetToolTip(item, help);
            item.Click += (_, _) =>
            {
                openOptions[vault.Id] = change(item.IsChecked);
                changed();
            };
            menu.Items.Add(item);
            return item;
        }

        void Add(string label, Func<Task> action)
        {
            var command = new MenuFlyoutItem { Text = label, Icon = new FontIcon { Glyph = ActionGlyph(label, false) } };
            command.Click += (_, _) => run(action);
            menu.Items.Add(command);
        }

        void Synchronize()
        {
            var options = OpenOptions(vault);
            readOnly.IsChecked = options.ReadOnly;
            localOnly.IsChecked = options.LocalOnly;
            // A vault without a WebDAV server is always its local file. An option that is already ticked can still be cleared.
            localOnly.IsEnabled = vault.Endpoint is not null || options.LocalOnly;
        }
    }

    private static TextBlock SectionHeading(string title)
    {
        var heading = new TextBlock { Text = title, Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level2);
        return heading;
    }

    /// <summary>A long list scrolls by itself: it gets the height the rest of the screen leaves, so the buttons stay in
    /// view. The screen scrolls only when the window is too small for two vaults.</summary>
    private void KeepListInView(FrameworkElement panel, ListView list)
    {
        ScrollViewer? screen = null;
        long maximum = 0;
        void Fit()
        {
            if (screen?.Content is not FrameworkElement content) return;
            var room = ReferenceEquals(screen, LockedHome) ? screen.ActualHeight : screen.MaxHeight;
            if (!double.IsFinite(room) || room <= 0 || list.DesiredSize.Height <= 0) return;
            var others = content.DesiredSize.Height + screen.Padding.Top + screen.Padding.Bottom - list.DesiredSize.Height;
            var height = Math.Floor(Math.Max(MinimumVaultListHeight, room - others));
            if (Math.Abs(list.MaxHeight - height) >= 1) list.MaxHeight = height;
        }
        void Resized(object sender, SizeChangedEventArgs args) => Fit();
        panel.Loaded += (_, _) =>
        {
            if (screen is not null) return;
            screen = VisualAncestors(panel).OfType<ScrollViewer>().FirstOrDefault();
            if (screen is null) return;
            screen.SizeChanged += Resized;
            maximum = screen.RegisterPropertyChangedCallback(FrameworkElement.MaxHeightProperty, (_, _) => Fit());
            Fit();
            if (list.SelectedItem is { } selected) list.ScrollIntoView(selected);
        };
        panel.Unloaded += (_, _) =>
        {
            if (screen is null) return;
            screen.SizeChanged -= Resized;
            screen.UnregisterPropertyChangedCallback(FrameworkElement.MaxHeightProperty, maximum);
            screen = null;
        };
        panel.SizeChanged += Resized;
    }

    private const double MinimumVaultListHeight = 128;

    private void ResizeHome(object sender, SizeChangedEventArgs args)
    {
        HomeIllustration.Visibility = args.NewSize.Width < 760 ? Visibility.Collapsed : Visibility.Visible;
        PlaceHomeScene(HomeScene.ActualWidth, HomeScene.ActualHeight);
    }

    private static IEnumerable<DependencyObject> VisualAncestors(DependencyObject? element)
    {
        while (element is not null)
        {
            yield return element;
            element = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(element);
        }
    }
}
