using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace SpartaVault;

// MainWindow, part: groups, collections, search, sorting and saving after edits.
public sealed partial class MainWindow
{
    private VaultPreferences preferences = new();
    private const double MinimumSidebarWidth = 160;
    private const double MaximumSidebarWidth = 360;
    private double preferredSidebarWidth = 212;
    private bool navigationHidden;

    private IReadOnlyList<VaultGroup> renderedGroups = [];

    private void FocusSearch(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args) =>
        args.Handled = FocusVaultSearch();

    private bool FocusVaultSearch() => model.CanNavigate && SearchBox.Focus(FocusState.Keyboard);

    private void OpenShortcut(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (model.IsIdle) Open(this, new RoutedEventArgs());
        args.Handled = true;
    }

    private void NewEntryShortcut(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (model.CanSaveVault)
            AddEntry(this, new RoutedEventArgs());
        args.Handled = true;
    }

    private void NoticeClosed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        if (args.Reason == InfoBarCloseReason.CloseButton)
            model.Report("", "");
    }

    private async Task RefreshWorkspace()
    {
        if (model.IsUnlocked) model.SetRemoteWritable(await model.Session.CanModifyAsync(shutdown.Token));
        await model.Refresh(SearchBox.Text);
        if (currentScreen is null)
        {
            if (!model.IsUnlocked) RefreshHome();
            SetWorkspaceVisible(true);
        }
        RefreshNavigation();
        if (model.Detail is { } detail)
            EntriesList.SelectedItem = model.Entries.FirstOrDefault(entry => entry.Id == detail.Summary.Id);
        await RefreshHealthSummary();
        await RefreshArchiveSummary();
        await RefreshRecycleSummary();
    }

    private int healthGeneration;

    /// <summary>The sidebar's Password health summary: how many entries the local checks flag, recomputed on each refresh.</summary>
    private async Task RefreshHealthSummary()
    {
        var run = ++healthGeneration;
        if (!model.IsUnlocked)
        {
            HealthSummary.Text = "";
            HealthIcon.Style = SpartaStyle("SpartaHealthNeutral");
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(HealthButton, "Password health");
            return;
        }
        IReadOnlyList<PasswordHealth> issues;
        try { issues = await model.Session.HealthAsync(shutdown.Token); }
        catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException or
            InvalidOperationException) { return; }
        if (run != healthGeneration || !model.IsUnlocked) return;
        var entries = issues.Where(issue => !issue.Reviewed).Select(issue => issue.Entry).Distinct().Count();
        HealthSummary.Text = entries switch { 0 => "No issues found", 1 => "1 entry to review", _ => $"{entries} entries to review" };
        HealthIcon.Style = SpartaStyle(entries == 0 ? "SpartaHealthGood" : "SpartaHealthAttention");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(HealthButton, $"Password health, {HealthSummary.Text}");
    }

    private void RefreshNavigation()
    {
        // 1.1.6: the recycle bin has its own view (Security > Recycle bin), so the tree lists only active groups.
        var active = model.Groups.Where(group => !group.IsRecycleBin && !group.InRecycleBin).ToArray();
        if (renderedGroups.SequenceEqual(active))
            return;
        var expanded = GroupsList.RootNodes.SelectMany(Flatten)
            .Where(node => node.IsExpanded).Select(node => ((VaultGroup)node.Content).Id).ToHashSet();
        GroupsList.RootNodes.Clear();
        renderedGroups = active;
        var nodes = renderedGroups.ToDictionary(group => group.Id, group => new TreeViewNode
        {
            Content = group, IsExpanded = group.ParentId is null || expanded.Contains(group.Id)
        });
        foreach (var group in renderedGroups)
        {
            var node = nodes[group.Id];
            if (group.ParentId is Guid parent && nodes.TryGetValue(parent, out var parentNode))
                parentNode.Children.Add(node);
            else GroupsList.RootNodes.Add(node);
        }
        GroupsList.SelectedNode = model.Group is Guid selected ? nodes.GetValueOrDefault(selected) : null;
    }

    private static IEnumerable<TreeViewNode> Flatten(TreeViewNode node)
    {
        yield return node;
        foreach (var child in node.Children)
            foreach (var descendant in Flatten(child))
                yield return descendant;
    }

    private async void SelectCollection(object sender, SelectionChangedEventArgs args)
    {
        if (!model.CanNavigate || busy || CollectionList.SelectedItem is not ListViewItem { Tag: string collection }) return;
        await Execute(async () =>
        {
            model.Collection = collection;
            model.Group = null;
            GroupsList.SelectedNode = null;
            await RefreshWorkspace();
        });
    }

    private async void TreeGroupInvoked(TreeView sender, TreeViewItemInvokedEventArgs args)
    {
        var group = args.InvokedItem as VaultGroup ?? (args.InvokedItem as TreeViewNode)?.Content as VaultGroup;
        if (group is null || !model.CanNavigate) return;
        await Execute(async () =>
        {
            CollectionList.SelectedIndex = -1;
            model.Collection = "all";
            model.Group = group.Id;
            await RefreshWorkspace();
        });
    }

    private void BuildSortMenu(object sender, object args)
    {
        if (sender is not MenuFlyout menu) return;
        menu.Items.Clear();
        var criteria = new[] { "Title", "Username", "Date Created", "Date Modified", "Recently Used", "Frequently Used" };
        foreach (var value in Enum.GetValues<EntrySort>())
            Add(criteria[(int)value], model.Sort == value, value, model.SortDescending);
        menu.Items.Add(new MenuFlyoutSeparator());
        var alphabetic = model.Sort is EntrySort.Title or EntrySort.Username;
        Add(alphabetic ? "A to Z" : model.Sort == EntrySort.FrequentlyUsed ? "Least used first" : "Oldest first",
            !model.SortDescending, model.Sort, false);
        Add(alphabetic ? "Z to A" : model.Sort == EntrySort.FrequentlyUsed ? "Most used first" : "Newest first",
            model.SortDescending, model.Sort, true);

        void Add(string label, bool check, EntrySort criterion, bool descending)
        {
            var item = new ToggleMenuFlyoutItem { Text = label, IsChecked = check };
            item.Click += async (_, _) => await Execute(async () =>
            {
                var updated = preferences with { Sort = criterion, SortDescending = descending };
                profileStore.SavePreferences(updated);
                preferences = updated;
                model.Sort = criterion;
                model.SortDescending = descending;
                await RefreshWorkspace();
            });
            menu.Items.Add(item);
        }
    }

    private string VaultWorkingFolder =>
        preferences.RememberLastVaultFolder && preferences.LastVaultFolder is { } last && Directory.Exists(last) ? last :
        preferences.WorkingFolder is { } configured && Directory.Exists(configured) ? configured : VaultSession.DefaultVaultDirectory;

    private void RememberVaultFolder(string? folder)
    {
        if (!preferences.RememberLastVaultFolder || folder is null || folder == preferences.LastVaultFolder) return;
        var next = preferences with { LastVaultFolder = folder };
        try
        {
            profileStore.SavePreferences(next);
            preferences = next;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            model.Report("Folder preference unavailable", "The vault operation completed. The last folder could not be saved.");
        }
    }

    private async Task<string?> PickDestinationFolder(string? suggested = null)
    {
        var picker = new Microsoft.Windows.Storage.Pickers.FolderPicker(AppWindow.Id);
        if (suggested is not null) picker.SuggestedFolder = suggested;
        return (await picker.PickSingleFolderAsync())?.Path;
    }

    private async Task SaveAndRefresh(string message)
    {
        model.SetStatus("Saving…");
        LocalSaveReceipt save;
        try { save = await model.Session.CommitChangesAsync(message.ToLowerInvariant().Replace(' ', '_'), shutdown.Token); }
        catch
        {
            var editable = await model.Session.CanModifyAsync(shutdown.Token);
            model.SetRemoteWritable(editable);
            model.SetStatus(editable ? "Local Save failed" : "Local Save failed · Review Recovery Options");
            throw;
        }
        model.SetStatus("Saved locally");
        QueueAutomaticSync(trigger: "save", save: save);
        await UpdateProfileStatus(saved: true, verified: false, model.SyncStatus);
        await RefreshWorkspace();
        model.Report("", "");
    }

    private Task UpdateProfileStatus(bool saved, bool verified, string status, bool synchronized = false)
    {
        if (profile is not { } stored) return Task.CompletedTask;
        var now = DateTimeOffset.UtcNow;
        var matchingScope = stored.Endpoint == endpoint && stored.WebDavUser == sessionWebDavUser;
        try { profile = profileStore.Save(stored with
        {
            LastSaved = saved ? now : stored.LastSaved,
            LastSync = synchronized && matchingScope ? now : stored.LastSync,
            LastVerified = verified && matchingScope ? now : stored.LastVerified,
            LastStatus = matchingScope ? status : stored.LastStatus
        }); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            model.Report("Profile status unavailable", "The vault operation completed. Windows could not update the saved profile status.");
        }
        return Task.CompletedTask;
    }
}
