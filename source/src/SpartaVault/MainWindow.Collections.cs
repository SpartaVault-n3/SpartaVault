using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.6): Archive, the Recycle Bin view and tag search. Archive and the recycle bin use only standard
// KDBX groups and fields (Core VaultCollections); tags are the entry's standard KDBX Tags text.
public sealed partial class MainWindow
{
    private int recycleGeneration;

    private async void ArchiveEntry(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is not { } item || !model.CanArchiveEntry) return;
        await model.Session.ArchiveEntryAsync(item.Summary.Id, shutdown.Token);
        await SaveAndRefresh("Entry archived");
        if (model.Entries.All(entry => entry.Id != item.Summary.Id)) model.SetDetails(null);
        model.Report("Entry archived", $"“{Untitled(item.Summary.Title)}” is in Archive. It no longer appears in All entries or search; " +
            "open Archive to find it, and choose Unarchive to move it back.");
    });

    private async void UnarchiveEntry(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail is { } item && model.CanUnarchiveEntry) await Unarchive(item.Summary.Id, item.Summary.Title);
    });

    /// <summary>More actions and the entry's right-click menu (1.1.8): back to the former group, or one the user chooses.</summary>
    private async Task Unarchive(Guid id, string title)
    {
        try { await model.Session.UnarchiveEntryAsync(id, shutdown.Token); }
        catch (VaultOperationException error) when (error.Code == "unarchive_destination_required")
        {
            // The former group is gone, recycled or archived: the user chooses an active group (the root is not assumed).
            var groups = await model.Session.GroupsAsync(shutdown.Token);
            bool InsideArchive(VaultGroup group)
            {
                for (var current = group; current is not null; current = groups.FirstOrDefault(parent => parent.Id == current.ParentId))
                    if (current.IsArchive) return true;
                return false;
            }
            var targets = groups.Where(group => !group.InRecycleBin && !group.IsRecycleBin && !InsideArchive(group)).ToArray();
            var choice = new ComboBox { Header = "Move the entry to", ItemsSource = targets, DisplayMemberPath = "Name", SelectedIndex = 0,
                MinWidth = 280 };
            var body = new StackPanel { Spacing = 10, Children =
            {
                SupportingText($"The group “{Untitled(title)}” was archived from no longer exists, or is in the archive or the " +
                    "recycle bin. Choose an active group for it."),
                choice
            } };
            if (await Show("Unarchive entry", body, "Unarchive") != ContentDialogResult.Primary || lockRequested ||
                choice.SelectedItem is not VaultGroup destination) return;
            await model.Session.UnarchiveEntryAsync(id, shutdown.Token, destination.Id);
        }
        await SaveAndRefresh("Entry unarchived");
        if (model.Detail?.Summary.Id == id && model.Entries.All(entry => entry.Id != id)) model.SetDetails(null);
        var group = (await model.Session.DetailsAsync(id, shutdown.Token)).Summary.GroupId;
        model.Report("Entry unarchived", $"“{Untitled(title)}” is back in " +
            $"{model.Groups.FirstOrDefault(entry => entry.Id == group)?.Name ?? "its group"}.");
    }

    private int archiveGeneration;

    /// <summary>The sidebar's Archive summary (1.1.8), recomputed on each refresh like the Recycle bin's.</summary>
    private async Task RefreshArchiveSummary()
    {
        var run = ++archiveGeneration;
        if (!model.IsUnlocked)
        {
            ArchiveSummary.Text = "";
            AutomationProperties.SetName(ArchiveButton, "Archive");
            return;
        }
        int count;
        try { count = (await model.Session.SearchAsync(cancellationToken: shutdown.Token, archived: true)).Count; }
        catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException or
            InvalidOperationException) { return; }
        if (run != archiveGeneration || !model.IsUnlocked) return;
        ArchiveSummary.Text = ArchiveCount(count);
        AutomationProperties.SetName(ArchiveButton, $"Archive, {ArchiveSummary.Text}");
    }

    private static string ArchiveCount(int count) => count switch { 0 => "Empty", 1 => "1 entry", _ => $"{count:N0} entries" };

    // Security > Archive: the entry list shows the archived entries.
    private async void ShowArchive(object sender, RoutedEventArgs args)
    {
        if (!model.CanNavigate) return;
        await Execute(async () =>
        {
            CollectionList.SelectedIndex = -1;
            GroupsList.SelectedNode = null;
            model.Collection = "archive";
            model.Group = null;
            await RefreshWorkspace();
        });
    }

    private static string Untitled(string title) => title.Length == 0 ? "Untitled entry" : title;

    /// <summary>The sidebar's Recycle bin summary, recomputed on each refresh like Password health.</summary>
    private async Task RefreshRecycleSummary()
    {
        var run = ++recycleGeneration;
        if (!model.IsUnlocked)
        {
            RecycleBinSummary.Text = "";
            AutomationProperties.SetName(RecycleBinButton, "Recycle bin");
            return;
        }
        IReadOnlyList<RecycledItem> items;
        bool enabled;
        try
        {
            items = await model.Session.RecycleBinAsync(shutdown.Token);
            enabled = await model.Session.RecycleBinEnabledAsync(shutdown.Token);
        }
        catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException or
            InvalidOperationException) { return; }
        if (run != recycleGeneration || !model.IsUnlocked) return;
        RecycleBinSummary.Text = !enabled && items.Count == 0 ? "Off · deletes are permanent" : RecycleCount(items.Count);
        AutomationProperties.SetName(RecycleBinButton, $"Recycle bin, {RecycleBinSummary.Text}");
    }

    private static string RecycleCount(int count) => count switch { 0 => "Empty", 1 => "1 item", _ => $"{count:N0} items" };

    private async void RecycleBin(object sender, RoutedEventArgs args) => await Execute(ShowRecycleBin);

    private async Task ShowRecycleBin()
    {
        var items = await model.Session.RecycleBinAsync(shutdown.Token);
        var enabled = await model.Session.RecycleBinEnabledAsync(shutdown.Token);
        Guid? target = null;
        var heading = new TextBlock { Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level2);
        var table = new StackPanel();
        AutomationProperties.SetName(table, "Items in the recycle bin");
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var empty = IconAction("Empty recycle bin", "\uE74D");
        var confirm = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Visibility = Visibility.Collapsed };
        empty.Click += (_, _) => AskEmpty();

        void Render()
        {
            heading.Text = items.Count switch { 0 => "The recycle bin is empty", 1 => "1 item in the recycle bin", _ => $"{items.Count:N0} items in the recycle bin" };
            empty.IsEnabled = items.Count != 0 && model.CanEditVault;
            table.Children.Clear();
            if (items.Count == 0)
            {
                table.Children.Add(SupportingText(enabled ? "Deleted entries and groups appear here until you delete them permanently."
                    : "Nothing here. The recycle bin is off for this vault."));
                return;
            }
            var header = RecycleRow(Header("Item"), Header("Deleted"), Header("Actions"));
            header.Style = SpartaStyle("SpartaTableHeader");
            table.Children.Add(header);
            foreach (var item in items) table.Children.Add(Row(item));
        }

        static TextBlock Header(string text) => new() { Text = text, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold };

        Border Row(RecycledItem item)
        {
            var name = item.Title.Length == 0 ? item.IsGroup ? "Untitled group" : "Untitled entry" : item.Title;
            var label = new StackPanel { Spacing = 1, VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children =
                {
                    new FontIcon { Glyph = item.IsGroup ? "\uE8B7" : "\uE8A5", FontSize = 14 },
                    new TextBlock { Text = name, TextTrimming = TextTrimming.CharacterEllipsis }
                } }
            } };
            if (item.Detail.Length != 0)
                label.Children.Add(new TextBlock { Text = item.Detail, Style = SpartaStyle("SpartaSupportingText"),
                    TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis });
            var deleted = SupportingText(item.Deleted is { } time ? time.ToLocalTime().ToString("d MMM yyyy, HH:mm") : "Unknown");
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
            if (!item.IsGroup)
            {
                var open = IconButton("\uE8A7", $"View {name}");
                open.Click += (_, _) => { target = item.Id; CompleteScreen(ContentDialogResult.Secondary); };
                actions.Children.Add(open);
            }
            var restore = IconButton("\uE777", $"Restore {name}");
            restore.IsEnabled = model.CanEditVault;
            restore.Click += async (_, _) => await Change(restore, async () =>
            {
                await model.Session.RestoreFromRecycleAsync(item.Id, item.IsGroup, shutdown.Token);
                await SaveAndRefresh(item.IsGroup ? "Group restored" : "Entry restored");
                return $"“{name}” is restored to its former group.";
            });
            var purge = IconButton("\uE74D", $"Delete {name} permanently");
            purge.IsEnabled = model.CanEditVault;
            var line = RecycleRow(label, deleted, actions);
            purge.Click += (_, _) =>
            {
                // Confirmation in place: the row's actions become the question.
                actions.Children.Clear();
                var yes = new Button { Content = "Delete permanently", Style = SpartaStyle("SpartaPrimaryAction") };
                var no = new Button { Content = "Cancel" };
                no.Click += (_, _) => Render();
                yes.Click += async (_, _) => await Change(yes, async () =>
                {
                    var removed = await model.Session.PurgeRecycledAsync(item.Id, item.IsGroup, shutdown.Token);
                    await SaveAndRefresh("Deleted permanently");
                    return item.IsGroup ? $"“{name}” and {(removed == 1 ? "1 entry" : $"{removed:N0} entries")} were deleted permanently."
                        : $"“{name}” was deleted permanently.";
                });
                actions.Children.Add(new TextBlock { Text = item.IsGroup ? "Delete the group and its contents?" : "This cannot be undone.",
                    VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
                actions.Children.Add(yes);
                actions.Children.Add(no);
                no.Focus(FocusState.Programmatic);
            };
            actions.Children.Add(restore);
            actions.Children.Add(purge);
            AutomationProperties.SetName(line, $"{(item.IsGroup ? "Group" : "Entry")} {name}, {item.Detail}");
            return line;
        }

        void AskEmpty()
        {
            confirm.Children.Clear();
            var yes = new Button { Content = "Delete everything permanently", Style = SpartaStyle("SpartaPrimaryAction") };
            var no = new Button { Content = "Cancel" };
            no.Click += (_, _) => { confirm.Visibility = Visibility.Collapsed; empty.Visibility = Visibility.Visible; };
            yes.Click += async (_, _) => await Change(yes, async () =>
            {
                var removed = await model.Session.PurgeRecycledAsync(null, false, shutdown.Token);
                await SaveAndRefresh("Recycle bin emptied");
                confirm.Visibility = Visibility.Collapsed;
                empty.Visibility = Visibility.Visible;
                return removed == 1 ? "The recycle bin is empty. 1 entry was deleted permanently." :
                    $"The recycle bin is empty. {removed:N0} entries were deleted permanently.";
            });
            confirm.Children.Add(new TextBlock { Text = $"Permanently delete all {RecycleCount(items.Count).ToLowerInvariant()}? This cannot be undone.",
                VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap });
            confirm.Children.Add(yes);
            confirm.Children.Add(no);
            empty.Visibility = Visibility.Collapsed;
            confirm.Visibility = Visibility.Visible;
            no.Focus(FocusState.Programmatic);
        }

        async Task Change(Button source, Func<Task<string>> action)
        {
            if (lockRequested || !model.CanEditVault) return;
            source.IsEnabled = false;
            try
            {
                status.Text = await action();
                if (lockRequested) return;
                items = await model.Session.RecycleBinAsync(shutdown.Token);
            }
            catch (Exception failure) when (failure is VaultOperationException or InvalidOperationException or IOException)
            {
                RecordWorkspaceFailure(nameof(ShowRecycleBin), failure);
                status.Text = "The recycle bin could not be changed. " + failure.Message;
                source.IsEnabled = true;
            }
            status.Visibility = Visibility.Visible;
            Render();
        }

        Render();
        var about = enabled
            ? "Deleting an entry or group moves it here, in the vault's standard KDBX recycle bin, so other KeePass apps see the same " +
              "bin. Restore puts an item back in the group it was deleted from. Deleting it here is permanent, on every synchronized device."
            : "The recycle bin is off for this vault: deleting an entry removes it permanently. Turn it on in Settings > Security.";
        var body = new StackPanel { Spacing = 14, Children =
        {
            new Border { Style = SpartaStyle("SpartaCard"), Child = SupportingText(about) },
            new Border { Style = SpartaStyle("SpartaCard"), Child = new StackPanel { Spacing = 10, Children =
            {
                new Grid { ColumnDefinitions = { new() { Width = new GridLength(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } },
                    Children = { heading, WithColumn(empty, 1) } },
                confirm, table, status
            } } }
        } };
        await ShowScreen("Recycle Bin", model.VaultName, body, backLabel: "Close", popup: true, popupSize: new(900, 700));
        await RefreshRecycleSummary();
        if (target is { } id && !lockRequested) await GoToEntry(id);
    }

    private static T WithColumn<T>(T element, int column) where T : FrameworkElement
    {
        Grid.SetColumn(element, column);
        return element;
    }

    private static Border RecycleRow(FrameworkElement item, FrameworkElement deleted, FrameworkElement actions)
    {
        var grid = new Grid { ColumnSpacing = 12, Padding = new Thickness(12, 8, 8, 8), MinHeight = 48 };
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto, MinWidth = 120 });
        foreach (var (cell, column) in new[] { (item, 0), (deleted, 1), (actions, 2) })
        {
            cell.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(cell, column);
            grid.Children.Add(cell);
        }
        return new Border { Style = SpartaStyle("SpartaTableRow"), Child = grid };
    }

    /// <summary>Settings > Security: the open vault's recycle bin (the standard KDBX setting, saved in the vault).</summary>
    private FrameworkElement RecycleBinSetting()
    {
        if (!model.IsUnlocked)
            return SupportingText("Recycle bin: unlock a vault to choose whether deleted entries go to its recycle bin.");
        var toggle = new ToggleSwitch { Header = "Recycle bin for this vault", OnContent = "On: deleted entries can be restored",
            OffContent = "Off: deleting removes entries permanently", IsEnabled = false };
        var note = SupportingText("Saved in the vault, so it applies on every device and in other KeePass apps. Turning it off does " +
            "not empty the recycle bin.");
        var result = SupportingText("");
        result.Visibility = Visibility.Collapsed;
        var loading = true;
        _ = Load();
        async Task Load()
        {
            try
            {
                toggle.IsOn = await model.Session.RecycleBinEnabledAsync(shutdown.Token);
                toggle.IsEnabled = model.CanEditVault;
            }
            catch (VaultOperationException) { }
            loading = false;
        }
        toggle.Toggled += async (_, _) =>
        {
            if (loading || lockRequested || !model.CanEditVault) return;
            toggle.IsEnabled = false;
            try
            {
                await model.Session.SetRecycleBinEnabledAsync(toggle.IsOn, shutdown.Token);
                await SaveAndRefresh(toggle.IsOn ? "Recycle bin turned on" : "Recycle bin turned off");
                await RefreshRecycleSummary();
                result.Text = toggle.IsOn ? "Saved. Deleted entries go to the recycle bin." :
                    "Saved. Deleting an entry now removes it permanently, after a confirmation.";
            }
            catch (Exception failure) when (failure is VaultOperationException or InvalidOperationException or IOException)
            {
                RecordWorkspaceFailure(nameof(RecycleBinSetting), failure);
                result.Text = "The setting could not be saved. " + failure.Message;
            }
            result.Visibility = Visibility.Visible;
            toggle.IsEnabled = model.CanEditVault;
        };
        return new StackPanel { Spacing = 6, Children = { toggle, note, result } };
    }

    // Tag search ---------------------------------------------------------------------------------------------------

    private int suggestionVersion;

    private async Task ShowSearchSuggestions()
    {
        var version = ++suggestionVersion;
        if (!model.IsUnlocked) return;
        var text = SearchBox.Text;
        var typing = SearchQuery.TypingTag(text);
        var plain = typing is null ? text.Trim() : "";
        if (typing is null && plain.Length < 2)
        {
            SearchBox.ItemsSource = null;
            return;
        }
        IReadOnlyList<(string Tag, int Count)> tags;
        try { tags = await model.Session.TagsAsync(shutdown.Token); }
        catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException) { return; }
        if (version != suggestionVersion || SearchBox.Text != text) return;
        var partial = typing?.Partial ?? plain;
        var matches = tags.Where(item => !model.TagFilters.Contains(item.Tag, StringComparer.OrdinalIgnoreCase) &&
                (partial.Length == 0 || item.Tag.Contains(partial, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(item => item.Tag.StartsWith(partial, StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(item => item.Count).ThenBy(item => item.Tag, StringComparer.CurrentCultureIgnoreCase)
            .Take(typing is null ? 3 : 10)
            .Select(item => new TagEditor.Suggestion(item.Tag, typing is null
                ? $"Filter by tag “{item.Tag}”  ·  {item.Count}" : $"{SearchQuery.Format(item.Tag)}  ·  {item.Count}")).ToArray();
        SearchBox.ItemsSource = matches.Length == 0 ? null : matches;
        SearchBox.IsSuggestionListOpen = matches.Length != 0;
    }

    private async void SearchFocused(object sender, RoutedEventArgs args)
    {
        if (SearchQuery.TypingTag(SearchBox.Text) is not null) await ShowSearchSuggestions();
    }

    // Enter turns complete #tag words into chips; a chosen suggestion adds its tag and removes what was typed for it.
    private async void SearchSubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        if (!model.CanNavigate) return;
        if (args.ChosenSuggestion is TagEditor.Suggestion chosen)
        {
            SearchBox.Text = SearchQuery.TypingTag(SearchBox.Text) is { } typing ? typing.Before : "";
            AddTagFilter(chosen.Tag);
        }
        else
        {
            var parsed = SearchQuery.Parse(SearchBox.Text);
            if (parsed.Tags.Count == 0) return;
            SearchBox.Text = parsed.Text;
            foreach (var tag in parsed.Tags) AddTagFilter(tag);
        }
        SearchBox.ItemsSource = null;
        ++searchVersion;
        await Execute(RefreshWorkspace);
    }

    private void AddTagFilter(string tag)
    {
        if (!model.TagFilters.Contains(tag, StringComparer.OrdinalIgnoreCase)) model.TagFilters.Add(tag);
    }

    private async void RemoveTagFilter(object sender, RoutedEventArgs args)
    {
        if (sender is not FrameworkElement { Tag: string tag } || !model.CanNavigate) return;
        model.TagFilters.Remove(tag);
        await Execute(RefreshWorkspace);
    }

    // The entry view's tag chips: every entry with this tag, across the vault (archived ones are in Archive).
    private async void FilterByTag(object sender, RoutedEventArgs args)
    {
        if (sender is not FrameworkElement { Tag: string tag } || !model.CanNavigate) return;
        await Execute(async () =>
        {
            var shown = model.Detail?.Summary.Id;
            model.TagFilters.Clear();
            model.TagFilters.Add(tag);
            if (model.Detail?.Summary.Archived != true)
            {
                model.Collection = "all";
                model.Group = null;
                CollectionList.SelectedIndex = 0;
                GroupsList.SelectedNode = null;
            }
            SearchBox.Text = "";
            await RefreshWorkspace();
            if (shown is Guid id && model.Entries.FirstOrDefault(entry => entry.Id == id) is { } entry) EntriesList.SelectedItem = entry;
        });
    }
}
