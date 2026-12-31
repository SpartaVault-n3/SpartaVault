using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;

namespace SpartaVault;

// MainWindow, part: the shared screen framework (ShowScreen, sections, icon-and-text buttons, dialogs).
public sealed partial class MainWindow
{
    private TaskCompletionSource<ContentDialogResult>? currentScreen;

    private static Style SpartaStyle(string name) => (Style)Application.Current.Resources[name];

    private static TextBlock SupportingText(string text) => new()
        { Text = text, Style = SpartaStyle("SpartaSupportingText") };

    /// <summary>An icon-and-label button; its accessible name is the label.</summary>
    private static Button IconAction(string label, string glyph, bool primary = false)
    {
        var button = new Button { Content = ActionContent(glyph, label), Style = SpartaStyle(primary ? "SpartaPrimaryAction" : "SpartaSecondaryAction") };
        AutomationProperties.SetName(button, label);
        return button;
    }

    private static StackPanel ActionContent(string glyph, string label) => new()
    {
        Orientation = Orientation.Horizontal, Spacing = 8,
        Children = { new FontIcon { Glyph = glyph, FontSize = 16 }, new TextBlock { Text = label } }
    };

    // UX-095-16: every action button shows an icon beside its label, and one action looks the same everywhere: screens,
    // pop-ups and dialogs. Labels name their glyph here; a label not listed takes the glyph of its first word, then a
    // check mark (primary) or an arrow.
    private static readonly Dictionary<string, string> ActionGlyphs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Cancel"] = "\uE711", ["Close"] = "\uE711", ["Not now"] = "\uE711", ["Use no key file"] = "\uE711",
        ["Back"] = "\uE72B", ["Previous"] = "\uE72B", ["Next"] = "\uE72A", ["Continue"] = "\uE72A",
        ["OK"] = "\uE73E", ["Apply"] = "\uE73E", ["Keep as is"] = "\uE73E", ["Use Password"] = "\uE73E", ["Apply all decisions"] = "\uE73E",
        ["Save Changes"] = "\uE74E", ["Save settings"] = "\uE74E", ["Save name"] = "\uE74E", ["Save as"] = "\uE74E",
        ["Add Field"] = "\uE710", ["Create"] = "\uE710", ["Remember vault"] = "\uE734", ["Remind me next time"] = "\uE823",
        ["Unlock"] = "\uE785", ["Unlock selected copy"] = "\uE785", ["Open Vault"] = "\uE8E5", ["Open folder"] = "\uE838",
        ["Choose vault folder"] = "\uE838", ["Choose folder"] = "\uE838", ["Choose destination"] = "\uE838",
        ["Choose key file"] = "\uE8D7", ["Change key file"] = "\uE8D7", ["Generate key file"] = "\uE8D7",
        ["Change password"] = "\uE8D7", ["Change master password"] = "\uE8D7",
        ["Recovery options"] = "\uE777", ["Review Recovery Options"] = "\uE777", ["Inspect or export encrypted recovery"] = "\uE777",
        ["Copy"] = "\uE8C8", ["Reveal"] = "\uE7B3", ["Retry comparison"] = "\uE72C", ["Keep local"] = "\uE7F8", ["Keep remote"] = "\uE753",
        ["Continue locally"] = "\uE7F8", ["Download"] = "\uE896", ["Upload"] = "\uE898", ["Synchronize"] = "\uE895", ["Merge locally"] = "\uE895",
        ["Import"] = "\uE8B5", ["Move"] = "\uE8DE", ["Rename"] = "\uE8AC", ["Select replacement"] = "\uE8AB",
        ["Review selected entry"] = "\uE8A7", ["One-time code"] = "\uE916", ["Edit TOTP field"] = "\uE70F",
        ["Edit entry"] = "\uE70F", ["Unarchive"] = "\uE7A7", ["Rename vault"] = "\uE8AC", ["Vault settings"] = "\uE713", ["Vault information"] = "\uE946"
    };

    private static readonly Dictionary<string, string> FirstWordGlyphs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Remove"] = "\uE74D", ["Delete"] = "\uE74D", ["Clear"] = "\uE74D", ["Restore"] = "\uE777", ["Copy"] = "\uE8C8",
        ["Choose"] = "\uE8E5", ["Select"] = "\uE8E5", ["Open"] = "\uE8E5", ["Download"] = "\uE896", ["Upload"] = "\uE898",
        ["Export"] = "\uEDE1", ["Move"] = "\uE8DE", ["Save"] = "\uE74E", ["Create"] = "\uE710", ["Use"] = "\uE73E"
    };

    private static string ActionGlyph(string label, bool primary) =>
        ActionGlyphs.TryGetValue(label, out var glyph) ? glyph :
        FirstWordGlyphs.TryGetValue(label.Split(' ')[0], out glyph) ? glyph : primary ? "\uE73E" : "\uE72A";

    /// <summary>The label a button, check box or choice shows, whether its content is text or an icon-and-text row.</summary>
    internal static string? ControlText(ContentControl control) => control.Content switch
    {
        string text => text,
        Panel panel => panel.Children.OfType<TextBlock>().FirstOrDefault()?.Text,
        _ => AutomationProperties.GetName(control) is { Length: > 0 } name ? name : null
    };

    /// <summary>Gives a content dialog's own buttons the same icon-and-text look as every other action.</summary>
    private static void DecorateDialogButtons(ContentDialog dialog)
    {
        dialog.Opened += (_, _) =>
        {
            foreach (var button in Descendants(dialog).OfType<Button>())
            {
                if (button.Name is not ("PrimaryButton" or "SecondaryButton" or "CloseButton") || button.Content is not string { Length: > 0 } label)
                    continue;
                AutomationProperties.SetName(button, label);
                button.Content = ActionContent(ActionGlyph(label, button.Name == "PrimaryButton"), label);
            }
        };

        static IEnumerable<DependencyObject> Descendants(DependencyObject root)
        {
            for (var index = 0; index < Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChildrenCount(root); index++)
            {
                var child = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChild(root, index);
                yield return child;
                foreach (var nested in Descendants(child)) yield return nested;
            }
        }
    }

    private static TextBlock Subheading(string text) => new()
        { Text = text, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Margin = new Thickness(0, 6, 0, 0) };

    private static StackPanel ActionRow(params FrameworkElement[] buttons)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var button in buttons) row.Children.Add(button);
        return row;
    }

    private static Button ScreenAction(string label, bool primary = false) => IconAction(label, ActionGlyph(label, primary), primary);


    private static Grid WithActions(FrameworkElement field, params FrameworkElement[] buttons)
    {
        var row = new Grid { ColumnSpacing = 8 };
        row.ColumnDefinitions.Add(new());
        row.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Bottom };
        foreach (var button in buttons) actions.Children.Add(button);
        Grid.SetColumn(actions, 1);
        row.Children.Add(field);
        row.Children.Add(actions);
        return row;
    }

    private static Grid SettingsCategories(bool tabs, params (string Label, FrameworkElement Section)[] sections) =>
        SettingsCategories(tabs, null, sections);

    private static Grid SettingsCategories(bool tabs, (string Label, Action? Invoke)? shortcut,
        params (string Label, FrameworkElement Section)[] sections)
    {
        var grid = new Grid { ColumnSpacing = 18, RowSpacing = 12 };
        var choices = new ListView { SelectionMode = ListViewSelectionMode.Single };
        foreach (var (label, _) in sections) choices.Items.Add(new ListViewItem { Content = label });
        // A shortcut without an action (Current vault while no vault is unlocked) is left out: a disabled list item does not
        // look disabled in this list style.
        if (shortcut is { Invoke: not null } link)
            choices.Items.Add(new ListViewItem { Content = link.Label });
        AutomationProperties.SetName(choices, "Settings categories");
        var content = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new());
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.Children.Add(choices);
        grid.Children.Add(content);
        choices.SelectionChanged += (_, _) =>
        {
            var index = choices.SelectedIndex;
            if (index == sections.Length) shortcut?.Invoke?.Invoke();
            else if (index >= 0) content.Content = sections[index].Section;
        };
        choices.SelectedIndex = 0;
        void Reflow(bool compact)
        {
            choices.ItemsPanel = compact ? (ItemsPanelTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
                "<ItemsPanelTemplate xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\"><ItemsWrapGrid Orientation=\"Horizontal\" ItemWidth=\"146\" MaximumRowsOrColumns=\"4\"/></ItemsPanelTemplate>") : null;
            Grid.SetColumnSpan(choices, compact ? 2 : 1);
            Grid.SetRow(content, compact ? 1 : 0);
            Grid.SetColumn(content, compact ? 0 : 1);
            Grid.SetColumnSpan(content, compact ? 2 : 1);
        }
        Reflow(tabs);
        var horizontal = tabs;
        grid.SizeChanged += (_, args) =>
        {
            var compact = tabs || args.NewSize.Width < 590;
            if (horizontal == compact) return;
            horizontal = compact;
            Reflow(compact);
        };
        return grid;
    }

    private static Border ScreenSection(string title, params FrameworkElement[] controls)
    {
        var contents = new StackPanel { Spacing = 10 };
        var heading = new TextBlock { Text = title, Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level2);
        contents.Children.Add(heading);
        foreach (var control in controls) contents.Children.Add(control);
        return new Border { Style = SpartaStyle("SpartaCard"), Child = contents };
    }

    private void CompleteScreen(ContentDialogResult result) => currentScreen?.TrySetResult(result);

    /// <summary>
    /// Shows a screen or pop-up inside the window and returns when it closes. It is used instead of system dialogs so
    /// that locking can close every screen (CompleteScreen). While a submission runs, its button is disabled; its error
    /// is shown in the screen, which stays open.
    /// </summary>
    /// <param name="oneAction">1.2.0: the body has its own heading, and the primary action is the only one; Escape does the same.</param>
    private async Task<ContentDialogResult> ShowScreen(string title, string description, FrameworkElement body,
        string? primary = null, Func<string?>? validate = null, Control? initialFocus = null, string backLabel = "Back",
        Button? primaryButton = null, Func<CancellationToken, Task<string?>>? validateAsync = null, double maxWidth = 760,
        bool fillBody = false, FrameworkElement[]? stepActions = null, bool popup = false, Func<string?>? applyInPlace = null,
        Windows.Foundation.Size? popupSize = null, FrameworkElement[]? leadingActions = null, bool oneAction = false)
    {
        // A sized pop-up keeps one size whatever the section shows (clamped to the window); the user can resize it with the
        // corner grip, and the size is kept for the rest of the session.
        var sized = popup && popupSize is not null;
        var sizeKey = title;
        if (lockRequested || closing || currentScreen is not null) return ContentDialogResult.None;
        var prior = FocusManager.GetFocusedElement(Shell.XamlRoot) as Control;
        var layout = new Grid { MaxWidth = maxWidth, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Top,
            Padding = popup ? new Thickness(24, 18, 24, 16) : new Thickness(20, 12, 20, 12) };
        for (var row = 0; row < 3; row++) layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        if (sized)
        {
            layout.RowDefinitions[1].Height = new GridLength(1, GridUnitType.Star);
            layout.VerticalAlignment = VerticalAlignment.Stretch;
        }

        var header = new StackPanel { Spacing = 6, Margin = new Thickness(0, 0, 8, 14) };
        var heading = new TextBlock { Text = title, Style = SpartaStyle("SpartaScreenTitle") };
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        header.Children.Add(heading);
        if (!string.IsNullOrEmpty(description)) header.Children.Add(SupportingText(description));
        if (oneAction) (header.Margin, heading.Visibility) = (new Thickness(0), Visibility.Collapsed);
        layout.Children.Add(header);
        var scroll = new ScrollViewer { Content = body, Padding = new Thickness(0, 0, 8, 10),
            HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollMode = fillBody ? ScrollMode.Disabled : ScrollMode.Enabled,
            VerticalScrollBarVisibility = fillBody ? ScrollBarVisibility.Disabled : ScrollBarVisibility.Auto };
        Grid.SetRow(scroll, 1);
        layout.Children.Add(scroll);

        Grid? frame = null;
        Border? card = null;
        using var screenCancellation = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        Task<string?>? submission = null;
        var footer = new StackPanel { Spacing = 6 };
        var feedback = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        footer.Children.Add(feedback);
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        var back = ScreenAction(backLabel);
        back.Click += (_, _) => CompleteScreen(ContentDialogResult.None);
        foreach (var leading in leadingActions ?? []) actions.Children.Add(leading);
        if (!oneAction) actions.Children.Add(back);
        foreach (var step in stepActions ?? []) actions.Children.Add(step);
        if (primary is not null)
        {
            var confirm = primaryButton ?? ScreenAction(primary, primary: true);
            confirm.Click += async (_, _) =>
            {
                if (submission is not null) return;
                var error = validate?.Invoke();
                if (error is null && validateAsync is not null)
                {
                    confirm.IsEnabled = scroll.IsEnabled = false;
                    feedback.IsOpen = false; // An error shown again is announced again.
                    try
                    {
                        submission = validateAsync(screenCancellation.Token);
                        error = await submission;
                    }
                    catch (OperationCanceledException) when (screenCancellation.IsCancellationRequested) { return; }
                    catch (Sparta.Core.VaultOperationException failure) { error = failure.Message; }
                    catch (Exception failure)
                    {
                        RecordWorkspaceFailure(nameof(ShowScreen), failure);
                        error = "The action could not complete. Check the selected files and retry.";
                    }
                    finally
                    {
                        submission = null;
                        confirm.IsEnabled = scroll.IsEnabled = true;
                    }
                }
                if (screenCancellation.IsCancellationRequested || lockRequested) return;
                if (error is null && applyInPlace is not null)
                {
                    // Apply keeps the screen open and reports the result in place.
                    string? done;
                    try { done = applyInPlace(); }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or ArgumentException or
                        Sparta.Core.VaultOperationException)
                    {
                        RecordWorkspaceFailure(nameof(ShowScreen), failure);
                        done = null;
                        error = "The settings could not be saved. Check local storage and retry.";
                    }
                    if (error is null)
                    {
                        feedback.Severity = InfoBarSeverity.Success;
                        feedback.Message = done ?? "Saved.";
                        feedback.IsOpen = true;
                        Reflow();
                        return;
                    }
                }
                if (error is null) CompleteScreen(ContentDialogResult.Primary);
                else
                {
                    feedback.Severity = InfoBarSeverity.Error;
                    feedback.Message = error;
                    feedback.IsOpen = true;
                    Reflow();
                    initialFocus?.Focus(FocusState.Programmatic);
                }
            };
            actions.Children.Add(confirm);
        }
        if (oneAction) actions.HorizontalAlignment = HorizontalAlignment.Center;
        footer.Children.Add(actions);
        Grid.SetRow(footer, 2);
        layout.Children.Add(footer);

        void Reflow()
        {
            if (sized && card is not null && frame is not null)
            {
                var wanted = popupSizes.TryGetValue(sizeKey, out var kept) ? kept : popupSize!.Value;
                var roomWidth = (frame.ActualWidth > 0 ? frame.ActualWidth : Shell.ActualWidth) - 2 * PopupMargin;
                var roomHeight = (frame.ActualHeight > 0 ? frame.ActualHeight : Shell.ActualHeight - TitleStrip.ActualHeight) - 2 * PopupMargin;
                card.Width = Math.Max(Math.Min(MinimumPopupWidth, roomWidth), Math.Min(wanted.Width, roomWidth));
                card.Height = Math.Max(Math.Min(MinimumPopupHeight, roomHeight), Math.Min(wanted.Height, roomHeight));
                scroll.MaxHeight = double.PositiveInfinity;
                return;
            }
            var headingHeight = Math.Max(44, header.ActualHeight) + header.Margin.Bottom;
            var actionHeight = Math.Max(feedback.IsOpen ? 94 : 36, footer.ActualHeight);
            scroll.MaxHeight = Math.Max(80, Shell.ActualHeight - TitleStrip.ActualHeight - headingHeight - actionHeight - 26 -
                (popup ? layout.Padding.Top + layout.Padding.Bottom + 2 * PopupMargin : 0));
            if (fillBody) body.Height = Math.Max(64, scroll.MaxHeight - 10);
        }
        void ShellResized(object sender, SizeChangedEventArgs args) => Reflow();

        var escape = new KeyboardAccelerator { Key = Windows.System.VirtualKey.Escape };
        escape.Invoked += (_, args) => { CompleteScreen(oneAction ? ContentDialogResult.Primary : ContentDialogResult.None); args.Handled = true; };
        layout.KeyboardAccelerators.Add(escape);
        var completion = new TaskCompletionSource<ContentDialogResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        currentScreen = completion;
        try
        {
            RetirePasswordReveal();
            if (!popup) SetWorkspaceVisible(false);
            AutomationProperties.SetName(ScreenHost, title);
            if (popup)
            {
                (frame, card) = PopupFrame(layout, sized ? ResizeGrip : null);
                ScreenHost.Content = frame;
            }
            else ScreenHost.Content = layout;
            ScreenHost.Visibility = Visibility.Visible;
            ShowScene();
            Shell.SizeChanged += ShellResized;
            Reflow();
            layout.UpdateLayout();
            Reflow();
            (initialFocus ?? back).Focus(FocusState.Programmatic);
            return await completion.Task;
        }
        finally
        {
            screenCancellation.Cancel();
            if (submission is { } pending)
            {
                try { await pending; }
                catch (Exception) { } // The submission handler owns error presentation.
            }
            Shell.SizeChanged -= ShellResized;
            currentScreen = null;
            ScreenHost.Visibility = Visibility.Collapsed;
            ScreenHost.Content = null;
            SetWorkspaceVisible(true);
            if (!lockRequested) prior?.Focus(FocusState.Programmatic);
        }
    }

    private const double PopupMargin = 28, MinimumPopupWidth = 560, MinimumPopupHeight = 420;
    private readonly Dictionary<string, Windows.Foundation.Size> popupSizes = [];

    /// <summary>A modal card over the dimmed workspace: the backdrop takes pointer input and focus cycles inside the card.</summary>
    private static (Grid Frame, Border Card) PopupFrame(FrameworkElement layout, Func<Border, FrameworkElement>? grip = null)
    {
        var card = new Border
        {
            MaxWidth = grip is null ? layout.MaxWidth : double.PositiveInfinity, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(PopupMargin), Style = SpartaStyle("SpartaPopupCard"),
            TabFocusNavigation = Microsoft.UI.Xaml.Input.KeyboardNavigationMode.Cycle,
            Translation = new System.Numerics.Vector3(0, 0, 32), Shadow = new Microsoft.UI.Xaml.Media.ThemeShadow()
        };
        layout.MaxWidth = double.PositiveInfinity;
        card.Child = grip is null ? layout : new Grid { Children = { layout, grip(card) } };
        return (new Grid { Style = SpartaStyle("SpartaPopupBackdrop"), Children = { card } }, card);
    }

    /// <summary>
    /// The corner grip of a sized pop-up. The card stays centred, so it grows by twice the pointer movement to keep the
    /// corner under the pointer. The size is remembered for this session under the screen's key.
    /// </summary>
    private FrameworkElement ResizeGrip(Border card)
    {
        var grip = new PopupGrip();
        var dragging = false;
        Windows.Foundation.Point start = default;
        Windows.Foundation.Size startSize = default;
        string? key = null;
        grip.PointerPressed += (_, args) =>
        {
            key = AutomationProperties.GetName(ScreenHost);
            start = args.GetCurrentPoint(ScreenHost).Position;
            startSize = new(card.ActualWidth, card.ActualHeight);
            dragging = grip.CapturePointer(args.Pointer);
            args.Handled = true;
        };
        grip.PointerMoved += (_, args) =>
        {
            if (!dragging || key is null) return;
            var point = args.GetCurrentPoint(ScreenHost).Position;
            popupSizes[key] = new(Math.Max(MinimumPopupWidth, startSize.Width + 2 * (point.X - start.X)),
                Math.Max(MinimumPopupHeight, startSize.Height + 2 * (point.Y - start.Y)));
            card.Width = Math.Min(popupSizes[key].Width, ScreenHost.ActualWidth - 2 * PopupMargin);
            card.Height = Math.Min(popupSizes[key].Height, ScreenHost.ActualHeight - 2 * PopupMargin);
            args.Handled = true;
        };
        void Stop() { dragging = false; }
        grip.PointerReleased += (_, args) => { Stop(); grip.ReleasePointerCapture(args.Pointer); };
        grip.PointerCaptureLost += (_, _) => Stop();
        return grip;
    }

    private void SetWorkspaceVisible(bool visible)
    {
        var state = visible ? Visibility.Visible : Visibility.Collapsed;
        var unlocked = visible && model.IsUnlocked && !ShowsPreviousVault ? Visibility.Visible : Visibility.Collapsed;
        CommandStrip.Visibility = NoticeLayer.Visibility = state;
        SearchStrip.Visibility = Workspace.Visibility = WorkspaceFooter.Visibility = unlocked;
        LockedHome.Visibility = visible && !model.IsUnlocked ? Visibility.Visible : Visibility.Collapsed;
        // 1.1.2 P2: with the workspace shown, the notice band is reserved and the notice is drawn over it (see MainWindow.xaml).
        var reserved = unlocked == Visibility.Visible;
        NoticeBand.Height = reserved ? NoticeBandHeight : 0;
        Grid.SetRowSpan(NoticeLayer, reserved ? 2 : 1);
        ShowScene();
    }

    // One InfoBar line (48) plus the backdrop's margins (6 above, 2 below).
    internal const double NoticeBandHeight = 56;
}

/// <summary>The resize grip drawn in a sized pop-up's lower-right corner, with the diagonal resize cursor.</summary>
internal sealed partial class PopupGrip : Grid
{
    public PopupGrip()
    {
        Width = Height = 18;
        HorizontalAlignment = HorizontalAlignment.Right;
        VerticalAlignment = VerticalAlignment.Bottom;
        Margin = new Thickness(0, 0, 3, 3);
        Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent);
        ProtectedCursor = Microsoft.UI.Input.InputSystemCursor.Create(Microsoft.UI.Input.InputSystemCursorShape.SizeNorthwestSoutheast);
        AutomationProperties.SetAccessibilityView(this, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        ToolTipService.SetToolTip(this, "Drag to resize");
        // Six dots in a triangle, the usual Windows size grip.
        foreach (var (column, row) in new[] { (2, 0), (1, 1), (2, 1), (0, 2), (1, 2), (2, 2) })
            Children.Add(new Microsoft.UI.Xaml.Shapes.Rectangle
            {
                Width = 2, Height = 2, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(4 + column * 4, 4 + row * 4, 0, 0),
                Style = (Style)Application.Current.Resources["SpartaGripDot"]
            });
    }
}
