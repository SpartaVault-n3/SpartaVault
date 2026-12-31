using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.8): the group context menu. One native menu opens from a right-click on a group, the keyboard
// (context menu key or Shift+F10) and the ⋯ button beside Groups. It offers only the actions Core would accept for that
// group (GroupDetails); every change is made as a whole in Core and then saved with the ordinary verified local save.
public sealed partial class MainWindow
{
    private void GroupContextRequested(UIElement sender, ContextRequestedEventArgs args)
    {
        var item = args.OriginalSource as DependencyObject;
        while (item is not null and not TreeViewItem) item = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(item);
        if (item is not TreeViewItem container || GroupsList.NodeFromContainer(container)?.Content is not VaultGroup group) return;
        args.Handled = true;
        var position = args.TryGetPosition(container, out var point) ? point : (Windows.Foundation.Point?)null;
        _ = ShowGroupMenu(group.Id, container, position);
    }

    private async void GroupActions(object sender, RoutedEventArgs args)
    {
        if (model.Group is Guid selected && sender is FrameworkElement button)
            await ShowGroupMenu(selected, button, null);
    }

    internal MenuFlyout? LastGroupMenu { get; private set; }

    private async Task ShowGroupMenu(Guid id, FrameworkElement target, Windows.Foundation.Point? position)
    {
        if (!model.CanNavigate || busy) return;
        GroupDetails details;
        try { details = await model.Session.GroupDetailsAsync(id, shutdown.Token); }
        catch (Exception failure) when (failure is VaultOperationException or OperationCanceledException or ObjectDisposedException) { return; }
        var menu = BuildGroupMenu(details);
        LastGroupMenu = menu;
        if (position is { } at) menu.ShowAt(target, new FlyoutShowOptions { Position = at });
        else menu.ShowAt(target);
    }

    private MenuFlyout BuildGroupMenu(GroupDetails group)
    {
        var menu = new MenuFlyout();
        AutomationProperties.SetName(menu, $"Actions for group {group.Name}");
        if (group.InRecycleBin && !group.IsRecycleBin)
        {
            Add("Restore group", "\uE777", model.CanEditVault, () => Restore(group));
            Add("Delete permanently", "\uE74D", model.CanEditVault && group.Empty, () => DeleteRecycled(group));
            return menu;
        }
        Add("New subgroup", "\uE8F4", group.CanAddSubgroup, () => NewSubgroup(group));
        Add("Rename group", "\uE8AC", group.CanRename, () => RenameGroup(group));
        Add("Group properties", "\uE946", true, () => GroupProperties(group));
        menu.Items.Add(new MenuFlyoutSeparator());
        Add("Move group to…", "\uE8DE", group.CanMove, () => MoveGroup(group));
        Add("Move contents to…", "\uE8B7", group.CanMoveContents && !group.Empty, () => MoveContents(group));
        menu.Items.Add(new MenuFlyoutSeparator());
        Add("Export to new vault…", "\uEDE1", group.CanExport, () => ExportGroupToVault(group));
        Add("Import vault here…", "\uE8B5", group.CanImportVault && model.CanEditVault, () => ImportVaultHere(group));
        menu.Items.Add(new MenuFlyoutSeparator());
        Add("Delete group and contents", "\uE74D", group.CanDelete, () => DeleteGroup(group));
        if (group.Restriction.Length > 0)
        {
            menu.Items.Add(new MenuFlyoutSeparator());
            var note = new MenuFlyoutItem { Text = group.Restriction, IsEnabled = false, Icon = new FontIcon { Glyph = "\uE946" } };
            menu.Items.Add(note);
        }
        return menu;

        void Add(string label, string glyph, bool enabled, Func<Task> action)
        {
            var item = new MenuFlyoutItem { Text = label, Icon = new FontIcon { Glyph = glyph }, IsEnabled = enabled && model.CanNavigate };
            AutomationProperties.SetName(item, label);
            item.Click += async (_, _) => await Execute(action, "group_" + label.Split(' ')[0].ToLowerInvariant());
            menu.Items.Add(item);
        }
    }

    /// <summary>The group's place in the vault as "Parent / Child", without the root group's name.</summary>
    private string GroupPathLabel(Guid id)
    {
        var byId = model.Groups.ToDictionary(group => group.Id);
        var names = new List<string>();
        for (var current = byId.GetValueOrDefault(id); current is not null; current = current.ParentId is Guid parent ? byId.GetValueOrDefault(parent) : null)
        {
            if (current.ParentId is null) break;
            names.Insert(0, current.Name);
            if (names.Count > 64) break;
        }
        return names.Count == 0 ? (byId.GetValueOrDefault(id)?.Name ?? "") + " (top level)" : string.Join(" / ", names);
    }

    private async Task NewSubgroup(GroupDetails parent)
    {
        var name = new TextBox { Header = "Group name", MaxLength = 150 };
        AutomationProperties.SetName(name, "Group name");
        if (await Show($"New subgroup in {parent.Name}", name, "Create") != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(name.Text))
            return;
        var created = await model.Session.CreateSubgroupAsync(parent.Id, name.Text, shutdown.Token);
        await SaveAndRefresh("Group saved locally");
        model.Group = created;
        await RefreshWorkspace();
    }

    private async Task RenameGroup(GroupDetails group)
    {
        var name = new TextBox { Header = "Group name", Text = group.Name, MaxLength = 150 };
        AutomationProperties.SetName(name, "Group name");
        name.Loaded += (_, _) => name.SelectAll();
        if (await Show("Rename group", name, "Rename") != ContentDialogResult.Primary || name.Text.Trim() == group.Name) return;
        await model.Session.RenameUserGroupAsync(group.Id, name.Text, shutdown.Token);
        await SaveAndRefresh("Group saved locally");
    }

    private async Task GroupProperties(GroupDetails group)
    {
        var editable = group.CanRename;
        var name = new TextBox { Header = "Name", Text = group.Name, MaxLength = 150, IsReadOnly = !editable };
        // Group notes are a standard KDBX group property, shown by KeePass, KeePassXC and Strongbox.
        var notes = new TextBox { Header = "Notes", Text = group.Notes, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            MinHeight = 96, MaxHeight = 220, IsReadOnly = !(editable || (model.CanEditVault && !group.IsArchive && !group.InArchive && !group.IsRecycleBin)) };
        ScrollViewer.SetVerticalScrollBarVisibility(notes, ScrollBarVisibility.Auto);
        AutomationProperties.SetName(name, "Group name");
        AutomationProperties.SetName(notes, "Group notes");
        var facts = new StackPanel { Spacing = 4 };
        void Fact(string label, string value)
        {
            var line = new TextBlock { TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
            line.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run { Text = label + ": ", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
            line.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run { Text = value });
            facts.Children.Add(line);
        }
        Fact("Location", group.IsRoot ? "Top of the vault" : group.Path);
        Fact("Contains", $"{Count(group.Entries, "entry", "entries")} and {Count(group.Subgroups, "subgroup", "subgroups")}, including all subgroups");
        if (group.Created is { } created) Fact("Created", created.ToLocalTime().ToString("f"));
        if (group.Modified is { } modified) Fact("Modified", modified.ToLocalTime().ToString("f"));
        Fact("Identifier", group.Id.ToString("D"));
        var content = new StackPanel { Spacing = 12, MinWidth = 420, Children = { name, notes, facts } };
        if (group.Restriction.Length > 0) content.Children.Add(SupportingText(group.Restriction));
        var canSave = !notes.IsReadOnly && !model.Session.Restrictions.ReadOnly;
        if (await Show("Group properties", content, canSave ? "Save Changes" : null, 560, canSave ? "Cancel" : "Close") != ContentDialogResult.Primary)
            return;
        if (name.Text.Trim() == group.Name && notes.Text == group.Notes) return;
        await model.Session.UpdateGroupPropertiesAsync(group.Id, editable ? name.Text : group.Name, notes.Text, shutdown.Token);
        await SaveAndRefresh("Group saved locally");
    }

    private async Task<Guid?> ChooseDestination(GroupDetails group, bool contents)
    {
        var allowed = await model.Session.GroupDestinationsAsync(group.Id, contents, shutdown.Token);
        if (allowed.Count == 0)
        {
            await Show(contents ? "Move contents" : "Move group", "There is no other group this can move to.", null, null, "Close");
            return null;
        }
        var choices = allowed.Select(id => new ComboBoxItem { Content = GroupPathLabel(id), Tag = id })
            .OrderBy(item => (string)item.Content, StringComparer.CurrentCultureIgnoreCase).ToArray();
        var picker = new ComboBox { Header = "Destination group", ItemsSource = choices, SelectedIndex = 0, MinWidth = 360 };
        AutomationProperties.SetName(picker, "Destination group");
        var explanation = contents
            ? $"Moves the {Count(group.Entries, "entry", "entries")} and {Count(group.Subgroups, "subgroup", "subgroups")} inside “{group.Name}”. The group itself stays, empty."
            : $"Moves “{group.Name}” with everything inside it ({Count(group.Entries, "entry", "entries")}, {Count(group.Subgroups, "subgroup", "subgroups")}).";
        var content = new StackPanel { Spacing = 10, Children = { SupportingText(explanation), picker,
            SupportingText("The Archive, the recycle bin, entry templates and the group's own subgroups are not offered.") } };
        if (await Show(contents ? "Move contents to…" : "Move group to…", content, "Move") != ContentDialogResult.Primary) return null;
        return (picker.SelectedItem as ComboBoxItem)?.Tag as Guid?;
    }

    private async Task MoveGroup(GroupDetails group)
    {
        if (await ChooseDestination(group, false) is not Guid target) return;
        await model.Session.MoveUserGroupAsync(group.Id, target, shutdown.Token);
        await SaveAndRefresh("Group moved");
    }

    private async Task MoveContents(GroupDetails group)
    {
        if (await ChooseDestination(group, true) is not Guid target) return;
        await model.Session.MoveGroupContentsAsync(group.Id, target, shutdown.Token);
        await SaveAndRefresh("Group contents moved");
    }

    private async Task DeleteGroup(GroupDetails group)
    {
        var contents = $"{Count(group.Entries, "entry", "entries")} and {Count(group.Subgroups, "subgroup", "subgroups")}";
        if (group.RecycleBinEnabled)
        {
            if (await Show("Move group to the recycle bin?",
                    $"“{group.Name}” and everything inside it ({contents}) move to the recycle bin together. You can restore the group " +
                    "from the recycle bin to where it was, with its contents.", "Move to recycle bin") != ContentDialogResult.Primary) return;
            await model.Session.DeleteUserGroupAsync(group.Id, false, shutdown.Token);
            await SaveAndRefresh("Group moved to the recycle bin");
            return;
        }
        if (!group.Empty)
        {
            // Product Owner and Lead-DEV decision: without a recycle bin only an empty group is deleted permanently.
            await Show("Recycle bin is off", new StackPanel { Spacing = 10, MaxWidth = 480, Children =
            {
                SupportingText($"“{group.Name}” contains {contents}. While this vault's recycle bin is turned off, only an empty group can be deleted, " +
                    "and that deletion is permanent."),
                SupportingText("To delete the group with its contents, turn the recycle bin on in Settings > Security > Current vault, then " +
                    "delete the group: it moves to the recycle bin and can be restored. Or move or delete its contents first.")
            } }, null, null, "Close");
            return;
        }
        if (await Show("Delete group permanently?",
                $"This vault's recycle bin is off, so “{group.Name}” (empty) is deleted permanently. Other KeePass apps are told the group " +
                "was deleted when they synchronize. This cannot be undone from the vault; Recovery Center keeps the encrypted copy saved before the change.",
                "Delete permanently") != ContentDialogResult.Primary) return;
        await model.Session.DeleteUserGroupAsync(group.Id, true, shutdown.Token);
        model.Group = null;
        await SaveAndRefresh("Group deleted");
    }

    private async Task Restore(GroupDetails group)
    {
        await model.Session.RestoreFromRecycleAsync(group.Id, true, shutdown.Token);
        await SaveAndRefresh("Group restored");
    }

    private async Task DeleteRecycled(GroupDetails group)
    {
        if (await Show("Delete empty group?", $"Permanently delete “{group.Name}” from the recycle bin?", "Delete permanently") != ContentDialogResult.Primary)
            return;
        await model.Session.DeleteGroupAsync(group.Id, true, shutdown.Token);
        model.Group = null;
        await SaveAndRefresh("Group deleted");
    }
}
