using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: 1.1 B storage lifecycle for WebDAV vaults (where the protected copy lives, moving it, keeping the
// converted original as a read-only backup, and removing the original's obsolete recovery data).
public sealed partial class MainWindow
{
    /// <summary>An info icon whose explanation is announced and shown on hover, focus or click.</summary>
    private static Button InfoIcon(string name, string text)
    {
        var info = new Button { Content = new FontIcon { Glyph = "\uE946", FontSize = 14 }, Padding = new Thickness(6),
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent), BorderThickness = new Thickness(0),
            VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(info, name);
        AutomationProperties.SetHelpText(info, text);
        ToolTipService.SetToolTip(info, text);
        info.Flyout = new Flyout { Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 380 } };
        return info;
    }

    /// <summary>Properties > WebDAV vault: where the copy is, and the storage actions for it.</summary>
    private FrameworkElement LocalCopyActions(VaultProfile stored)
    {
        var location = VaultSession.LocalCopyLocation(stored);
        var text = new TextBlock { Text = location, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(text, "Local copy location");
        var label = new TextBlock { Text = "Local copy location", Style = SpartaStyle("SpartaSupportingText"), Width = 170, VerticalAlignment = VerticalAlignment.Center };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16, Children = { label, text,
            InfoIcon("About local copy folders",
                "Folders for new standalone local vaults and for protected WebDAV local copies are set in Settings > Default folders. " +
                "Changing them there does not move existing vaults; use Move local copy here.") } };

        var move = IconAction("Move local copy", "\uE8DE");
        ToolTipService.SetToolTip(move, "Move this vault's protected copy to another folder on this computer");
        move.Click += (_, _) => { CompleteScreen(ContentDialogResult.Secondary); RunWhenIdle(() => MoveLocalCopy(stored), execute: false); };
        var actions = new List<FrameworkElement> { move };
        var converted = stored.OriginalVaultPath is { } original && stored.RetiredVaultPath is null && File.Exists(original);
        if (converted)
        {
            var retire = IconAction("Keep original as backup", "\uE8C8");
            ToolTipService.SetToolTip(retire, "Rename the KDBX file this vault was converted from, so it is not mistaken for the active vault");
            retire.Click += (_, _) => { CompleteScreen(ContentDialogResult.Secondary); RunWhenIdle(() => RetireOriginal(stored), execute: false); };
            actions.Add(retire);
        }
        if (stored.RetiredVaultPath is not null)
        {
            var view = IconAction("Open backup read-only", "\uE8A7");
            view.Click += (_, _) => { CompleteScreen(ContentDialogResult.Secondary); RunWhenIdle(() => OpenRetiredBackup(stored), execute: false); };
            actions.Add(view);
        }
        if (stored.OriginalVaultPath is not null)
        {
            var cleanup = IconAction("Remove old recovery data", "\uE74D");
            ToolTipService.SetToolTip(cleanup, "Remove recovery copies left from before the conversion, once Sparta confirms they are kept in the protected copy");
            cleanup.Click += (_, _) => { CompleteScreen(ContentDialogResult.Secondary); RunWhenIdle(() => CleanUpOldRecovery(stored), execute: false); };
            actions.Add(cleanup);
        }
        var panel = new StackPanel { Spacing = 10, Children = { row, ActionRow([.. actions]) } };
        if (stored.RetiredVaultPath is { } kept)
            panel.Children.Add(SupportingText("Original kept as a backup: " + kept));
        return panel;
    }

    private async Task MoveLocalCopy(VaultProfile stored)
    {
        if (lockRequested) return;
        var chosen = preferences.LocalCopyFolder;
        var options = new RadioButtons { Header = "Move the protected copy to" };
        var current = stored.ManagedRoot;
        if (chosen is not null && !string.Equals(chosen, current, StringComparison.OrdinalIgnoreCase)) options.Items.Add("The folder chosen in Settings: " + chosen);
        if (current is not null) options.Items.Add("Sparta's private folder in this Windows profile (default)");
        options.Items.Add("Another folder…");
        options.SelectedIndex = 0;
        var content = new StackPanel { Spacing = 10, Children = { SupportingText("Current location: " + VaultSession.LocalCopyLocation(stored)), options,
            SupportingText("Sparta locks this vault, copies the encrypted files, checks them, and switches only when the new copy is verified. " +
                "The previous copy is removed after the vault next opens from its new location. Unlock the vault afterwards as usual.") } };
        if (await Show("Move local copy", content, "Move") != ContentDialogResult.Primary || lockRequested) return;
        var choice = (string)options.SelectedItem;
        string? target;
        try
        {
            if (choice.StartsWith("The folder chosen", StringComparison.Ordinal)) target = VaultSession.PrepareLocalCopyFolder(chosen!);
            else if (choice.StartsWith("Sparta's private", StringComparison.Ordinal)) target = null;
            else
            {
                if (await PickDestinationFolder() is not { } picked || lockRequested) return;
                target = await Task.Run(() => VaultSession.PrepareLocalCopyFolder(picked));
            }
        }
        catch (VaultOperationException error)
        {
            await Show("Folder not accepted", error.Message);
            return;
        }
        var id = stored.Id;
        if (model.IsUnlocked) await RequestLock();
        if (model.IsUnlocked || busy) return;
        await Execute(async () =>
        {
            var latest = profileStore.List().Single(item => item.Id == id);
            var moved = await model.Session.MoveLocalCopyAsync(profileStore, latest, target, shutdown.Token);
            model.Report("Local copy moved", "The protected copy is now in " + VaultSession.LocalCopyLocation(moved) + ". Unlock the vault to continue.");
            await UnlockProfile(moved);
        });
    }

    private async Task RetireOriginal(VaultProfile stored)
    {
        if (lockRequested || profile?.Id != stored.Id || !model.IsUnlocked) return;
        var original = stored.OriginalVaultPath!;
        if (await Show("Keep the original as a backup?",
            $"This vault now lives on your WebDAV server, with a protected copy on this computer. Sparta can rename the file it was " +
            $"converted from, {Path.GetFileName(original)}, to {Path.GetFileNameWithoutExtension(original)}_ImportedToWebDav.kdbx in the same folder, " +
            "so it is not opened by mistake. The file is not changed or deleted, and Sparta never replaces an existing file. " +
            "You can open it read-only from Vault Properties.", "Rename original") != ContentDialogResult.Primary || lockRequested) return;
        await Execute(async () =>
        {
            var updated = await model.Session.RetireOriginalVaultAsync(profileStore, stored, shutdown.Token);
            ApplyProfileEdit(updated, false);
            model.Report("Original kept as a backup", Path.GetFileName(updated.RetiredVaultPath) ?? "");
        });
    }

    private async Task OpenRetiredBackup(VaultProfile stored)
    {
        if (lockRequested || stored.RetiredVaultPath is not { } backup) return;
        if (model.IsUnlocked) await RequestLock();
        if (model.IsUnlocked || lockRequested) return;
        VaultSummary? opened = null;
        var result = await VaultCredentials(stored.KeyFilePath, Path.GetFileName(backup), "Backup kept from the conversion · read-only",
            requiresKey: stored.UsesKeyFile,
            authenticate: async (password, key, usePassword, _, _, token) =>
                opened = await Opening(stop => model.Session.OpenRetiredBackupAsync(stored, password, key, usePassword, stop), token));
        if (result is null || opened is null || lockRequested)
        {
            if (opened is not null && !lockRequested) await RequestLock();
            return;
        }
        await ShowOpenedVault(opened, null, localOnly: true);
        model.Report("Backup open read-only", "This is the file kept when the vault moved to WebDAV. Changes are not possible; lock it to return.",
            InfoBarSeverity.Informational);
    }

    private async Task CleanUpOldRecovery(VaultProfile stored)
    {
        if (lockRequested || profile?.Id != stored.Id || !model.IsUnlocked) return;
        RecoveryCleanupPlan plan;
        try { plan = await model.Session.PlanRecoveryCleanupAsync(stored, shutdown.Token); }
        catch (VaultOperationException error) { await Show("Old recovery data", error.Message); return; }
        if (!plan.Allowed)
        {
            await Show("Old recovery data kept", plan.Refusal ?? "Sparta could not confirm that this data is kept elsewhere, so it was left in place.");
            return;
        }
        if (plan.Folders == 0 && plan.Files == 0 && plan.Credentials == 0)
        {
            await Show("Old recovery data", "There is no recovery data left from before the conversion.");
            return;
        }
        var summary = $"{plan.Folders} folder(s) and {plan.Files} file(s), {plan.Bytes / 1048576.0:N1} MB, and {plan.Credentials} protection key " +
            "record(s) in Windows Credential Manager that belong only to those copies.";
        if (await Show("Remove old recovery data?",
            "Before the conversion this vault kept recovery copies beside the original file. Sparta opened every one of them with this " +
            "vault's key and confirmed it is kept, byte for byte, in the protected copy's Recovery Center" +
            (plan.CopiedFirst > 0 ? $" ({plan.CopiedFirst} found only there are copied into Recovery Center and checked first)" : "") +
            ". This removes: " + summary + " It cannot be undone; the vault, its " +
            "Recovery Center and the kept original are not affected.", "Remove") != ContentDialogResult.Primary || lockRequested) return;
        await Execute(async () =>
        {
            await model.Session.CleanUpRecoveryAsync(stored, plan, shutdown.Token);
            model.Report("Old recovery data removed", summary);
        });
    }
}
