using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Sparta.Core;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace SpartaVault;

// MainWindow, part: detail pane actions (copy, reveal, website, attachments, entry history).
public sealed partial class MainWindow
{
    private async void CopyUsername(object sender, RoutedEventArgs args) => await CopyText(model.UserName, sender);

    private async void CopyWebsite(object sender, RoutedEventArgs args) => await CopyText(model.Website, sender);

    private Task CopyText(string text, object sender) => Execute(() =>
    {
        if (lockRequested || text.Length == 0) return Task.CompletedTask;
        CopySecret(text);
        ShowCopied(sender);
        return Task.CompletedTask;
    });

    private readonly ConditionalWeakTable<Button, StrongBox<int>> copiedButtons = new();

    // After a successful copy, a copy icon button shows a check mark for two seconds, then the copy icon again.
    // Screen readers hear "Copied". A second copy restarts the two seconds.
    private void ShowCopied(object sender)
    {
        if (sender is not Button { Content: string } button || lockRequested || closing) return;
        var state = copiedButtons.GetOrCreateValue(button);
        var generation = ++state.Value;
        button.Content = "\uE73E";
        FrameworkElementAutomationPeer.FromElement(button)?.RaiseNotificationEvent(AutomationNotificationKind.ActionCompleted,
            AutomationNotificationProcessing.ImportantMostRecent, "Copied", "SpartaCopied");
        _ = Restore();

        async Task Restore()
        {
            await Task.Delay(TimeSpan.FromSeconds(2));
            if (state.Value == generation) button.Content = "\uE8C8";
        }
    }

    private async void OpenWebsite(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (Uri.TryCreate(model.Website, UriKind.Absolute, out var uri) &&
            (uri.Scheme == "https" || uri.Scheme == "http") && uri.UserInfo.Length == 0 &&
            await Windows.System.Launcher.LaunchUriAsync(uri)) return;
        model.Report("Website unavailable", "Open a valid HTTP or HTTPS address without embedded credentials.", InfoBarSeverity.Warning);
    });

    private async void FavoriteEntry(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry) return;
        await model.Session.ToggleFavoriteAsync(item.Summary.Id, shutdown.Token);
        await SaveAndRefresh("Favorite updated");
    });

    private async void DuplicateEntry(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry) return;
        var duplicate = await model.Session.DuplicateEntryAsync(item.Summary.Id, shutdown.Token);
        await SaveAndRefresh("Entry duplicated");
        if (model.Entries.FirstOrDefault(entry => entry.Id == duplicate) is { } entry)
        {
            EntriesList.SelectedItem = entry;
            await model.SelectEntry(entry.Id);
        }
    });

    private async void RestoreEntry(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanRestoreEntry) return;
        await model.Session.RestoreFromRecycleAsync(item.Summary.Id, false, shutdown.Token);
        await SaveAndRefresh("Entry restored");
    });

    private async void EditTotp(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is { HasTotp: true } item && model.CanEditEntry &&
            await EditCustomField(item.Summary.Id, item, "otp")) await SaveAndRefresh("TOTP field saved");
    });

    // Custom fields are added, edited and removed only in Edit entry; the entry view offers Copy and Reveal.
    private async void CopyCustomValue(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (((FrameworkElement)sender).DataContext is not EntryTemplateValue field || model.Detail is not { } detail) return;
        var value = await model.Session.RevealCustomFieldAsync(detail.Summary.Id, field.Name, shutdown.Token);
        if (lockRequested || model.Detail != detail) return;
        CopySecret(value);
        ShowCopied(sender);
    });

    private async void RevealCustomValue(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (((FrameworkElement)sender).DataContext is not EntryTemplateValue field || model.Detail is not { } detail) return;
        // Row layout (MainWindow.xaml): Grid { StackPanel { labels, TextBox }, StackPanel { icon buttons } }.
        if (sender is not Button button || button.Parent is not StackPanel { Parent: Grid row } ||
            row.Children.OfType<StackPanel>().First().Children.OfType<TextBox>().SingleOrDefault() is not { } text) return;
        if (Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == "Hide protected field")
        {
            hideInlineCustomValue?.Invoke();
            return;
        }
        var value = await model.Session.RevealCustomFieldAsync(detail.Summary.Id, field.Name, shutdown.Token);
        if (lockRequested || model.Detail != detail) return;
        hideInlineCustomValue?.Invoke();
        text.Text = value;
        Relabel(button, "\uED1A", "Hide protected field");
        inlineCustomDetail = detail;
        hideInlineCustomValue = () =>
        {
            text.Text = "••••••••";
            Relabel(button, "\uE7B3", "Reveal protected field");
            hideInlineCustomValue = null;
            inlineCustomDetail = null;
        };
        ArmPasswordReveal();
    });

    private void AttachmentSelectionChanged(object sender, SelectionChangedEventArgs args) => UpdateAttachmentActions();

    private void UpdateAttachmentActions()
    {
        if (RenameSelectedAttachment is null || AttachmentsList is null) return;
        var selected = model.HasEntry ? SelectedAttachment() : null;
        SaveSelectedAttachment.IsEnabled = selected is not null;
        ViewSelectedAttachment.IsEnabled = selected is { Type: not "File", Bytes: <= 4 * 1024 * 1024 };
        RenameSelectedAttachment.IsEnabled = ReplaceSelectedAttachment.IsEnabled = RemoveSelectedAttachment.IsEnabled =
            selected is not null && model.CanEditEntry;
    }

    private AttachmentInfo? SelectedAttachment() => AttachmentsList.SelectedItem as AttachmentInfo ??
        (model.Attachments.Count == 1 ? model.Attachments[0] : null);

    private async void AddAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry || await PickFile("*") is not { } source) return;
        await model.Session.ImportAttachmentAsync(item.Summary.Id, source, shutdown.Token);
        await SaveAndRefresh("Attachment added");
    });

    private async void ViewAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || SelectedAttachment() is not { } selected) return;
        var bytes = await model.Session.PreviewAttachmentAsync(item.Summary.Id, selected.Name, shutdown.Token);
        try
        {
            switch (Path.GetExtension(selected.Name).ToLowerInvariant())
            {
                case ".txt" or ".csv" or ".json" or ".md" or ".log":
                    var text = new TextBlock { TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = false };
                    try
                    {
                        text.Text = new UTF8Encoding(false, true).GetString(bytes);
                        await Show(selected.Name, new ScrollViewer { MaxHeight = 470, Content = text });
                    }
                    catch (DecoderFallbackException)
                    {
                        model.Report("Preview unavailable", "This attachment is not UTF-8 text. Use Save as to keep an explicit copy.", InfoBarSeverity.Warning);
                    }
                    finally { text.Text = ""; }
                    break;
                case ".png" or ".jpg" or ".jpeg":
                    using (var stream = new InMemoryRandomAccessStream())
                    {
                        using (var writer = new DataWriter(stream))
                        {
                            writer.WriteBytes(bytes);
                            await writer.StoreAsync();
                            writer.DetachStream();
                        }
                        stream.Seek(0);
                        var decoder = await BitmapDecoder.CreateAsync(stream);
                        if (decoder.PixelWidth > 4096 || decoder.PixelHeight > 4096)
                        {
                            model.Report("Preview unavailable", "Image exceeds the preview dimension limit.", InfoBarSeverity.Warning);
                            return;
                        }
                        stream.Seek(0);
                        var image = new BitmapImage();
                        await image.SetSourceAsync(stream);
                        var preview = new Image { Source = image, MaxHeight = 460 };
                        try { await Show(selected.Name, preview); }
                        finally { preview.Source = null; }
                    }
                    break;
                default:
                    model.Report("Preview unavailable", "Preview supports UTF-8 text, PNG and JPEG. Save as creates a decrypted file outside the vault.", InfoBarSeverity.Warning);
                    break;
            }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    });

    private async void SaveAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || SelectedAttachment() is not { } selected) return;
        if (await Show("Export decrypted attachment", "The file will be readable outside the vault. Choose a destination you trust.", "Choose destination")
            != ContentDialogResult.Primary || await PickDestinationFolder() is not { } folder)
            return;
        var name = selected.Name;
        while (!lockRequested)
        {
            var path = SafeFileName(name) ? Path.Combine(folder, name) : null;
            if (path is not null && !File.Exists(path) && !Directory.Exists(path))
            {
                try
                {
                    await model.Session.ExportAttachmentAsync(item.Summary.Id, selected.Name, path, shutdown.Token);
                    model.Report("Attachment exported", "The selected output is a decrypted file.", InfoBarSeverity.Success);
                    return;
                }
                catch (VaultOperationException) when (File.Exists(path) || Directory.Exists(path)) { }
            }
            var replacement = new TextBox { Header = "New filename", Text = path is null ? "" : name, MaxLength = 180 };
            if (await Show("Choose another filename", replacement, "Save as") != ContentDialogResult.Primary) return;
            name = replacement.Text.Trim();
        }
    });

    private async void RenameAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry || SelectedAttachment() is not { } selected) return;
        var name = new TextBox { Header = "Attachment name", Text = selected.Name, MaxLength = 180 };
        if (await Show("Rename attachment", name, "Rename") != ContentDialogResult.Primary) return;
        await model.Session.RenameAttachmentAsync(item.Summary.Id, selected.Name, name.Text, shutdown.Token);
        await SaveAndRefresh("Attachment renamed");
    });

    private async void ReplaceAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry || SelectedAttachment() is not { } selected ||
            await Show("Replace attachment", "The existing contents may remain in encrypted entry history.", "Select replacement")
                != ContentDialogResult.Primary || await PickFile("*") is not { } source) return;
        await model.Session.ReplaceAttachmentAsync(item.Summary.Id, selected.Name, source, shutdown.Token);
        await SaveAndRefresh("Attachment replaced");
    });

    private async void RemoveAttachment(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanEditEntry || SelectedAttachment() is not { } selected ||
            await Show("Remove attachment", "Remove this attachment from the current entry?", "Remove")
                != ContentDialogResult.Primary) return;
        await model.Session.RemoveAttachmentAsync(item.Summary.Id, selected.Name, shutdown.Token);
        await SaveAndRefresh("Attachment removed");
    });

    private async void History(object sender, RoutedEventArgs args) => await Execute(ShowEntryHistory);

    private static readonly SolidColorBrush ChangedAccent = new(Windows.UI.Color.FromArgb(255, 0xE8, 0xA3, 0x17));
    private static readonly SolidColorBrush ChangedTint = new(Windows.UI.Color.FromArgb(0x38, 0xE8, 0xA3, 0x17));

    /// <summary>
    /// Compares earlier revisions of the selected entry with the current one and can restore one. Protected values stay
    /// hidden until revealed.
    /// </summary>
    private async Task ShowEntryHistory()
    {
        if (model.Detail is not { } item) return;
        // Newest revision first; each keeps its history index for comparison and restore.
        var versions = (await model.Session.RevisionDetailsAsync(item.Summary.Id, shutdown.Token))
            .OrderByDescending(version => version.Index).ToArray();
        if (versions.Length == 0)
        {
            await Show("Entry history", "This entry has no previous revisions.");
            return;
        }
        // The review keeps one size whatever revision is selected: fixed panel and list heights, scrolling inside.
        var reviewHeight = Math.Clamp(Shell.ActualHeight - 260, 280, 560);
        var selection = new ListView
        {
            SelectionMode = ListViewSelectionMode.Single, Height = reviewHeight - 28
        };
        // Two lines per revision so the full date and time is always readable.
        foreach (var version in versions)
        {
            var stamp = version.Time?.ToLocalTime().ToString("G") ?? "Unknown time";
            var row = new ListViewItem
            {
                Padding = new Thickness(10, 6, 10, 6),
                Content = new StackPanel { Spacing = 2, Children =
                {
                    new TextBlock { Text = $"Revision {version.Index + 1}", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
                    new TextBlock { Text = stamp, FontSize = 12, TextWrapping = TextWrapping.Wrap }
                } }
            };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(row, $"Revision {version.Index + 1}, {stamp}");
            selection.Items.Add(row);
        }
        selection.SelectedIndex = 0;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(selection, "Saved entry revisions");
        var panel = new Grid { ColumnSpacing = 16, Width = 790, Height = reviewHeight };
        panel.ColumnDefinitions.Add(new() { Width = new GridLength(210) });
        panel.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        var comparing = Panel();
        var changes = SupportingText("");
        panel.Children.Add(new StackPanel { Spacing = 8, Children =
            { SupportingText(versions.Length == 1 ? "1 retained revision · newest first" : $"{versions.Length} retained revisions · newest first"), selection } });
        var details = new Grid { RowSpacing = 6 };
        details.RowDefinitions.Add(new() { Height = GridLength.Auto });
        details.RowDefinitions.Add(new() { Height = GridLength.Auto });
        details.RowDefinitions.Add(new() { Height = new GridLength(1, GridUnitType.Star) });
        // The comparison is a table: one header row (Field, the selected version, Current), then one row per field.
        comparing.Spacing = 0;
        var versionHeading = new TextBlock { FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
        var header = TableRow(new TextBlock { Text = "Field", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold }, versionHeading,
            new TextBlock { Text = "Current", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        header.Style = SpartaStyle("SpartaTableHeader");
        var scroller = new ScrollViewer { Content = comparing, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 12, 0) };
        header.Margin = new Thickness(0, 0, 12, 0);
        Grid.SetRow(header, 1);
        Grid.SetRow(scroller, 2);
        details.Children.Add(changes);
        details.Children.Add(header);
        details.Children.Add(scroller);

        static Border TableRow(FrameworkElement field, FrameworkElement previous, FrameworkElement current)
        {
            var row = new Grid { ColumnSpacing = 12 };
            row.ColumnDefinitions.Add(new() { Width = new GridLength(120) });
            row.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(previous, 1);
            Grid.SetColumn(current, 2);
            row.Children.Add(field);
            row.Children.Add(previous);
            row.Children.Add(current);
            return new Border { Child = row, Padding = new Thickness(10, 8, 10, 8), Style = SpartaStyle("SpartaTableRow") };
        }
        Grid.SetColumn(details, 1);
        panel.Children.Add(details);
        var conceal = new List<Action>();
        var showing = true;
        var generation = 0;

        void Clear()
        {
            foreach (var hide in conceal) hide();
        }

        async Task Display()
        {
            Clear();
            conceal.Clear();
            comparing.Children.Clear();
            var sample = ++generation;
            if (selection.SelectedIndex is < 0) return;
            var revision = versions[selection.SelectedIndex];
            changes.Text = revision.ChangedFields.Count == 0 ? "This version matches the current entry." :
                "Highlighted rows differ from the current entry: " + string.Join(", ", revision.ChangedFields.Select(Label)) + ".";
            versionHeading.Text = $"Revision {revision.Index + 1}";
            var values = await model.Session.CompareRevisionAsync(item.Summary.Id, revision.Index, shutdown.Token);
            if (!showing || sample != generation || lockRequested) return;
            // Every field is listed so the selected version reads as a whole; changed fields come first and are highlighted.
            foreach (var field in values.Where(value => value.Previous is not null || value.Current is not null ||
                    value.PreviousProtected || value.CurrentProtected)
                .OrderBy(value => revision.ChangedFields.Contains(value.Name) ? 0 : 1))
            {
                var changed = revision.ChangedFields.Contains(field.Name);
                var previous = Side(field.Name, field.Previous, field.PreviousProtected, historical: true);
                var current = Side(field.Name, field.Current, field.CurrentProtected, historical: false);
                var name = new StackPanel { Spacing = 4, Children =
                    { new TextBlock { Text = Label(field.Name), FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap } } };
                if (changed) name.Children.Add(new Border
                {
                    Background = ChangedAccent, CornerRadius = new CornerRadius(4), HorizontalAlignment = HorizontalAlignment.Left,
                    Padding = new Thickness(6, 1, 6, 1),
                    Child = new TextBlock { Text = "Changed", FontSize = 12, Foreground = new SolidColorBrush(Microsoft.UI.Colors.Black) }
                });
                var row = TableRow(name, previous, current);
                // A changed row is tinted amber with an amber bar on its left edge; the tint reads in both themes.
                if (changed)
                {
                    row.Background = ChangedTint;
                    row.BorderBrush = ChangedAccent;
                    row.BorderThickness = new Thickness(3, 0, 0, 1);
                }
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(row, changed ? $"{Label(field.Name)}, changed" : Label(field.Name));
                comparing.Children.Add(row);
            }

            static string Label(string name) => name switch { "URL" => "Website", "UserName" => "Username", _ => name };

            FrameworkElement Side(string name, string? value, bool masked, bool historical)
            {
                var side = new StackPanel { Spacing = 6 };
                var text = new TextBlock { Text = masked ? "••••••••" : string.IsNullOrWhiteSpace(value) ? "—" : value,
                    TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = !masked };
                if (!masked && string.IsNullOrWhiteSpace(value)) text.Style = SpartaStyle("SpartaSupportingText");
                side.Children.Add(text);
                if (!masked) return side;
                // Icon actions as for the password elsewhere: Reveal, Copy and Large type.
                var controls = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, HorizontalAlignment = HorizontalAlignment.Left };
                var label = Label(name);
                var reveal = IconButton("\uE7B3", $"Reveal {label}");
                var copy = IconButton("\uE8C8", $"Copy {label}");
                var large = IconButton("\uE8E9", $"Show {label} in large type");
                var numbered = new ContentControl();
                var mode = 0;
                var revisionView = 0;
                void Hide()
                {
                    revisionView++;
                    mode = 0;
                    text.Inlines.Clear();
                    text.Text = "••••••••";
                    text.Visibility = Visibility.Visible;
                    numbered.Content = null;
                    Relabel(reveal, "\uE7B3", $"Reveal {label}");
                    Relabel(large, "\uE8E9", $"Show {label} in large type");
                }
                conceal.Add(Hide);
                async Task Use(int next)
                {
                    if (mode == next) { Hide(); return; }
                    var view = ++revisionView;
                    try
                    {
                        var secret = await model.Session.RevealRevisionValueAsync(item.Summary.Id, revision.Index, name,
                            historical, shutdown.Token);
                        if (view != revisionView || !showing || sample != generation || lockRequested) return;
                        if (next == 3) { CopySecret(secret); return; }
                        Clear();
                        mode = next;
                        if (mode == 1)
                        {
                            RenderSecret(text, secret);
                            Relabel(reveal, "\uED1A", $"Hide {label}");
                        }
                        else
                        {
                            text.Visibility = Visibility.Collapsed;
                            numbered.Content = BuildLargeTypeCells(secret);
                            Relabel(large, "\uED1A", "Hide large type");
                        }
                        ArmPasswordReveal(mode == 2 ? LargeTypeSeconds : RevealSeconds);
                    }
                    catch (VaultOperationException error) { model.Report("Revision unavailable", error.Message); }
                }
                reveal.Click += async (_, _) => await Use(1);
                large.Click += async (_, _) => await Use(2);
                copy.Click += async (_, _) => await Use(3);
                controls.Children.Add(reveal);
                controls.Children.Add(copy);
                controls.Children.Add(large);
                side.Children.Add(controls);
                side.Children.Add(numbered);
                return side;
            }
        }

        selection.SelectionChanged += async (_, _) =>
        {
            try { await Display(); }
            catch (VaultOperationException error) { changes.Text = error.Message; }
        };
        ContentDialogResult result;
        try
        {
            hideHistoryValues = Clear;
            await Display();
            result = await Show("Entry History", panel, model.CanEditEntry ? "Restore this version" : null, maxWidth: 850, close: "Close");
        }
        finally
        {
            showing = false;
            Clear();
            comparing.Children.Clear();
            hideHistoryValues = null;
        }
        if (result != ContentDialogResult.Primary || selection.SelectedIndex < 0) return;
        var chosen = versions[selection.SelectedIndex];
        var when = chosen.Time?.ToLocalTime().ToString("G") ?? "an unknown time";
        if (await Show("Restore this version?",
                $"Are you sure you wish to restore the version from {when}? The current version stays in entry history.",
                "Restore version") != ContentDialogResult.Primary) return;
        await model.Session.RestoreRevisionAsync(item.Summary.Id, versions[selection.SelectedIndex].Index, shutdown.Token);
        await SaveAndRefresh("Entry revision restored");
    }
}
