using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;
using Windows.ApplicationModel.DataTransfer;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media.Imaging;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: the packaged workflow check the build runs against the published app (build verification only).
public sealed partial class MainWindow
{
    private async Task<bool> CheckWorkspaceIdentity(VaultSummary created, string log)
    {
        const string password = "Synthetic UI fixture!";
        var selection = new VaultProfile(Guid.NewGuid(), "Personal vault", created.Path, null, null,
            KeyFilePath: Path.Combine(Path.GetDirectoryName(created.Path)!, "synthetic-key-location.key"));
        var original = SHA256.HashData(await File.ReadAllBytesAsync(created.Path));
        var display = new WorkspaceViewModel();
        display.Attach(created with { Name = "" });
        if (VaultIdentity.Text != "Incoming") return false;

        await RequestLock();
        if (VaultIdentity.Text != "Vault locked" || SyncVaultCommand.IsEnabled ||
            LockVaultCommand.IsEnabled || NewEntryCommand.IsEnabled || SearchBox.IsEnabled ||
            !OpenVaultCommand.IsEnabled || !SettingsCommand.IsEnabled || display.VaultName != "synthetic.kdbx")
            return false;
        if (!await CheckImportWizardLocked117(Path.GetDirectoryName(created.Path)!, log)) return false;

        await File.AppendAllTextAsync(log, "b1_locked_commands_and_filename_fallback_ok\n");
        await OpenSavedProfile(selection, password, null, true);
        if (VaultIdentity.Text != selection.Name) return false;

        var renamed = selection with { Name = "Personal vault renamed" };
        ApplyProfileEdit(renamed, endpointChanged: false);
        if (VaultIdentity.Text != renamed.Name || endpoint != selection.Endpoint || sessionWebDavUser != selection.WebDavUser)
            return false;
        await RequestLock();
        if (VaultIdentity.Text != "Vault locked") return false;
        var alias = Path.Combine(Path.GetDirectoryName(created.Path)!, ".", Path.GetFileName(created.Path).ToUpperInvariant());
        string? rememberedLocation = null;
        Task<(string Password, string? KeyFile, bool UsePassword)?> Credentials(string? location)
        {
            rememberedLocation = location;
            return Task.FromResult<(string, string?, bool)?>((password, null, true));
        }
        await OpenPickedVault(alias, Credentials, path => path == alias ? renamed : null);
        var reopenedHash = SHA256.HashData(await File.ReadAllBytesAsync(created.Path));
        if (VaultIdentity.Text != renamed.Name || model.HasStatus || model.Active?.RootGroup != created.RootGroup || model.Active?.Name != "Incoming" ||
            model.Active?.Path != created.Path || profile?.Id != renamed.Id || endpoint != renamed.Endpoint ||
            rememberedLocation != renamed.KeyFilePath || !original.AsSpan().SequenceEqual(reopenedHash))
            return false;

        await DetachActiveProfile(Guid.NewGuid());
        if (profile?.Id != renamed.Id) return false;
        await DetachActiveProfile(renamed.Id);
        if (profile is not null || endpoint is not null || sessionWebDavUser is not null ||
            sessionSyncCredentials is not null || VaultIdentity.Text != "Incoming") return false;
        var unassociated = Path.Combine(Path.GetDirectoryName(created.Path)!, "unassociated.kdbx");
        File.Copy(created.Path, unassociated);
        await OpenPickedVault(unassociated, Credentials, _ => null);
        if (rememberedLocation is not null || profile is not null || model.Active?.Path != unassociated ||
            endpoint is not null || VaultIdentity.Text != "Incoming") return false;
        await OpenSavedProfile(renamed, password, null, true);

        await File.AppendAllTextAsync(log, "beta2_file_picker_profile_association_scope_detach_and_unassociated_copy_ok\n");
        return true;
    }

    private async Task<bool> CheckWorkspaceLayout(string log)
    {
        await File.AppendAllTextAsync(log, "b1_checking_toolbar_and_focus\n");
        await ResizeWorkspaceForCheck(1120);
        // Six commands (Recovery Center is in Settings since 1.1.3): the application menu button (Quick Generator, Import, Export and Help) shows only its icon, so it has no label.
        if (VaultToolbar.PrimaryCommands.Count != 6 || VaultToolbar.SecondaryCommands.Count != 0 ||
            HelpCommand.Flyout is not MenuFlyout { Items.Count: 6 } ||
            VaultToolbar.PrimaryCommands.OfType<AppBarButton>().Any(button =>
                button.Icon is null || string.IsNullOrWhiteSpace(button.Label) && !ReferenceEquals(button, HelpCommand) ||
                string.IsNullOrWhiteSpace(AutomationProperties.GetName(button))) ||
            Grid.GetRow(WorkspaceFooter) != Grid.GetRow(CommandStrip) + 1 ||
            Grid.GetRow((FrameworkElement)SearchBox.Parent) != Grid.GetRow(WorkspaceFooter) + 1 ||
            Grid.GetRow(DetailActions) != 0 ||
            !SyncVaultCommand.IsEnabled || !LockVaultCommand.IsEnabled ||
            !NewEntryCommand.IsEnabled || !SearchBox.IsEnabled)
            return false;

        var accelerator = Shell.KeyboardAccelerators.FirstOrDefault(key =>
            key.Key == Windows.System.VirtualKey.F && key.Modifiers == Windows.System.VirtualKeyModifiers.Control);
        if (accelerator is null || !FocusVaultSearch() ||
            !IsWithin(FocusManager.GetFocusedElement(Shell.XamlRoot) as DependencyObject, SearchBox) ||
            // 1.1.6: Search help sits between the search box and New Entry.
            !FocusManager.TryMoveFocus(FocusNavigationDirection.Next, new FindNextElementOptions { SearchRoot = Shell }) ||
            !ReferenceEquals(FocusManager.GetFocusedElement(Shell.XamlRoot), SearchHelpButton) ||
            !FocusManager.TryMoveFocus(FocusNavigationDirection.Next, new FindNextElementOptions { SearchRoot = Shell }) ||
            !ReferenceEquals(FocusManager.GetFocusedElement(Shell.XamlRoot), NewEntryCommand))
            return false;

        await File.AppendAllTextAsync(log, "b1_toolbar_accessible_names_states_search_focus_tab_ok\n");
        ResizeSidebar(306 - GroupWidth.Width.Value);
        if (GroupWidth.Width.Value != 306 || !SidebarGrip.IsEnabled) return false;
        ToggleGroups(SidebarToggle, new RoutedEventArgs());
        if (GroupsPane.Visibility != Visibility.Collapsed || SidebarGrip.IsEnabled ||
            AutomationProperties.GetName(SidebarToggle) != "Expand sidebar") return false;
        ToggleGroups(SidebarToggle, new RoutedEventArgs());
        if (GroupsPane.Visibility != Visibility.Visible || GroupWidth.Width.Value != 306 ||
            AutomationProperties.GetName(SidebarToggle) != "Collapse sidebar") return false;

        await RefreshWorkspace();
        if (GroupWidth.Width.Value != 306) return false;

        await ResizeWorkspaceForCheck(660);
        if (GroupsPane.Visibility != Visibility.Visible || GroupWidth.Width.Value is < 160 or >= 306 ||
            SearchBox.ActualWidth <= 0 || NewEntryCommand.ActualWidth <= 0 || Grid.GetRow(DetailActions) != 1) return false;

        await ResizeWorkspaceForCheck(1120);
        if (GroupWidth.Width.Value != 306) return false;
        ResizeSidebar(212 - GroupWidth.Width.Value);
        await File.AppendAllTextAsync(log, $"b1_toolbar_search_focus_sidebar_resize_narrow_wide_ok scale={Shell.XamlRoot.RasterizationScale}\n");
        return true;
    }

    private async Task ResizeWorkspaceForCheck(int width)
    {
        // Deterministic placement first (restored, on a display that holds the request); the width assertion is unchanged.
        await PlaceCheckWindow(width, "resize");
        var scale = Shell.XamlRoot.RasterizationScale;
        AppWindow.Resize(new((int)Math.Round(width * scale), (int)Math.Round(CheckWindowHeight * scale)));
        var timeout = Stopwatch.StartNew();
        // AppWindow uses physical pixels and the XAML layout reports effective pixels.
        while (Math.Abs(Shell.ActualWidth - width) > 32 && timeout.Elapsed < TimeSpan.FromSeconds(3))
            await Task.Delay(30);
        await File.AppendAllTextAsync(CheckLog(), $"check_resize requested={width}x{CheckWindowHeight} {DescribeCheckWindow()}\n");
        if (Math.Abs(Shell.ActualWidth - width) > 32)
            throw new InvalidOperationException($"Packaged workspace did not reach the requested width ({width}; {DescribeCheckWindow()}).");
        await Task.Delay(100);
    }

    private async Task<bool> ExercisePackagedControls(string folder, Guid group, Guid item, string log, Stopwatch elapsed)
    {
        var input = Path.Combine(folder, "fixture.txt");
        await File.WriteAllTextAsync(input, "Disposable attachment");
        await model.Session.ImportAttachmentAsync(item, input);
        await model.Session.RenameAttachmentAsync(item, "fixture.txt", "renamed.txt");
        var exported = Path.Combine(folder, "export.txt");
        await model.Session.ExportAttachmentAsync(item, "renamed.txt", exported);
        if (await File.ReadAllTextAsync(exported) != "Disposable attachment" ||
            (await model.Session.RevisionDetailsAsync(item)).Count == 0)
            return false;
        await model.Session.RenameGroupAsync(group, "Personal");
        await model.Session.SaveAsync();
        var recoveries = await model.Session.RecoveryAsync();
        if (recoveries.Count == 0 || (await model.Session.InspectSnapshotAsync(recoveries[0])).Hash != recoveries[0].Hash)
            return false;
        var password = PasswordTools.Generate(new(28));
        if (password.Length != 28 || (await model.Session.HealthAsync()).Count == 0)
            return false;
        await RefreshWorkspace();
        await model.SelectEntry(item);
        if (model.Attachments.Single().Name != "renamed.txt" || model.HistoryLabel == "Entry history" ||
            GroupsList.RootNodes.SelectMany(Flatten).All(node => node.Content is not VaultGroup { Name: "Personal" }))
            return false;
        if (!await CheckWorkspaceLayout(log)) return false;
        await BeginEntryEditor(null);
        if (!model.IsEditingEntry || EntryEditorHost.Content is null || SearchBox.IsEnabled ||
            SyncVaultCommand.IsEnabled || !LockVaultCommand.IsEnabled) return false;
        EndEntryEditor();
        if (model.IsEditingEntry || EntryEditorHost.Content is not null || !SearchBox.IsEnabled) return false;
        await File.AppendAllTextAsync(log, "v090_inline_draft_open_cancel_and_navigation_ok\n");
        if (!await InPart("workspace", "editor_110", () => CheckEditorRegressions110(group, item, log))) return false;
        if (!await InPart("workspace", "reveal_111", () => CheckEntryViewReveal111(group, item, log))) return false;
        if (!await InPart("workspace", "totp_112", () => CheckEntryViewTotp112(group, item, log))) return false;
        if (!await InPart("workspace", "notice_112", () => CheckNoticeBand112(log))) return false;
        if (!await InPart("workspace", "strength_113", () => CheckEditorStrength113(group, item, log))) return false;
        if (!await InPart("workspace", "generate_114", () => CheckQuickGenerate114(group, item, log))) return false;
        if (!await InPart("workspace", "icons_115", () => CheckRecordedIcons115(group, item, log))) return false;
        if (!await InPart("workspace", "collections_115", () => CheckCollections115(group, item, log))) return false;
        if (!await InPart("workspace", "import_wizard_117", () => CheckImportWizard117(log))) return false;
        if (!await InPart("maintenance", "maintenance_118", () => CheckMaintenance118(log))) return false;
        if (!await InPart("group-copy", "group_copy_119", () => CheckGroupCopy119(log))) return false;
        Shell.RequestedTheme = ElementTheme.Dark;
        Shell.RequestedTheme = ElementTheme.Light;
        // The former Menu's commands live on the command bar (or its overflow); Recovery Center is in Settings since 1.1.3.
        var commands = VaultToolbar.PrimaryCommands.Concat(VaultToolbar.SecondaryCommands).OfType<AppBarButton>().Select(item => item.Label).ToArray();
        await File.AppendAllTextAsync(log, $"command_bar {string.Join(" | ", commands)}\n");
        // Vault Properties is the last tab of Current Vault Settings; Quick Generator, Import, Export and Help are in the application menu.
        var help = ((MenuFlyout)HelpCommand.Flyout).Items.Select(item => item switch
        {
            MenuFlyoutSubItem sub => sub.Text + " > " + string.Join(", ", sub.Items.OfType<MenuFlyoutItem>().Select(child => child.Text)),
            MenuFlyoutItem single => single.Text,
            _ => "-"
        }).ToArray();
        if (!commands.Contains("Settings") || commands.Contains("Recovery Center") || commands.Contains("Vault Properties") ||
            !help.SequenceEqual(["Quick Generator", "-", "Import > 1Password (.1pux)…, CSV (.csv)…",
                "Export > Encrypted KDBX…, Apple-compatible CSV…, Extended CSV…", "-",
                "Help > User Manual, Frequently Asked Questions, Ask a Question, Report a Bug, Suggest a Feature, Report a Security Vulnerability, " +
                "Welcome and What's New, Check for Updates, Privacy Policy, Legal Notice, Licenses and Acknowledgements, About Sparta Vault"]) ||
            !AboutText().Contains(ReleaseVersion, StringComparison.Ordinal))
            return false;
        await File.AppendAllTextAsync(log, $"workspace_groups_attachments_history_recovery_health_themes_ok  elapsed_ms={elapsed.ElapsedMilliseconds}\n");
        // Issue #11: the December 16 stall left this as the last trace. The watchdog log brackets each step that follows.
        CheckStep("after_workspace_trace");
        var lockedByCheck = false;
        if (Environment.GetCommandLineArgs().Contains("--ui-clipboard", StringComparer.Ordinal))
        {
            CheckStep("clipboard");
            if (Clipboard.GetContent().AvailableFormats.Count != 0)
            {
                await File.AppendAllTextAsync(log, "clipboard_check_requires_empty_clipboard\n");
                return false;
            }
            var copy = Guid.NewGuid().ToString("N");
            // The synthetic run observes the real dispatcher timeout with the minimum supported setting.
            preferences = preferences with { ClipboardSeconds = 5 };
            CopySecret(Guid.NewGuid().ToString("N"));
            CopySecret(copy);
            if (!Clipboard.GetContent().Contains(ClipboardMarker) || await Clipboard.GetContent().GetTextAsync() != copy)
                return false;
            var expiration = Stopwatch.StartNew();
            while (clipboardToken is not null && expiration.Elapsed < TimeSpan.FromSeconds(10))
                await Task.Delay(100);
            if (expiration.Elapsed < TimeSpan.FromSeconds(4.8) || clipboardToken is not null ||
                Clipboard.GetContent().Contains(ClipboardMarker) || model.StatusTitle == "Copied to clipboard")
                return false;
            CopySecret(Guid.NewGuid().ToString("N"));
            var foreign = new DataPackage();
            var text = Guid.NewGuid().ToString("N");
            foreign.SetText(text);
            if (!Clipboard.SetContentWithOptions(foreign, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false }))
                return false;
            var sequence = ClipboardOwnership.GetClipboardSequenceNumber();
            try
            {
                await ClearOwnedClipboard();
                if (await Clipboard.GetContent().GetTextAsync() != text) return false;
            }
            finally { ClipboardOwnership.TryClearIfCurrent(WinRT.Interop.WindowNative.GetWindowHandle(this), sequence); }
            CopySecret(Guid.NewGuid().ToString("N"));
            lockedByCheck = true;
            await RequestLock();
            if (clipboardToken is not null || Clipboard.GetContent().Contains(ClipboardMarker) ||
                model.Active is not null || model.Detail is not null || model.Attachments.Count != 0)
                return false;
            await File.AppendAllTextAsync(log, "clipboard_timeout_repeat_ownership_manual_lock_and_unrelated_contents_ok\n");
        }
        if (Environment.GetCommandLineArgs().Contains("--ui-capture", StringComparer.Ordinal))
        {
            CheckStep("capture");
            var args = Environment.GetCommandLineArgs();
            var index = Array.IndexOf(args, "--ui-capture");
            var path = index + 1 < args.Length && Path.IsPathFullyQualified(args[index + 1]) ?
                args[index + 1] : Path.ChangeExtension(log, ".png");
            await CaptureWorkspace(path);
            await ResizeWorkspaceForCheck(660);
            await CaptureWorkspace(Path.Combine(Path.GetDirectoryName(path)!,
                Path.GetFileNameWithoutExtension(path) + "-narrow.png"));
            await File.AppendAllTextAsync(log, "b1_synthetic_workspace_captures_saved\n");
        }
        CheckStep("release_screens");
        await ExerciseReleaseScreens(folder, item, log);
        CheckStep("inactivity_gate");
        // Inactivity locking is a mandatory check. Only the clipboard step locks the vault on purpose; any other locked
        // state here (for example a Windows session lock) fails the check instead of silently skipping it.
        if (model.Active is null && !lockedByCheck)
        {
            await File.AppendAllTextAsync(log, $"inactivity_check_vault_not_active external_lock={externalLockDuringCheck ?? "none"} " +
                $"lockRequested={lockRequested} busy={busy}\n");
            return false;
        }
        if (model.Active is not null)
        {
            // Step traces locate the intermittent stall seen only after the build's Core run.
            await File.AppendAllTextAsync(log, $"inactivity_begin busy={busy} screen={currentScreen is not null} dialog={activeDialog is not null} elapsed_ms={elapsed.ElapsedMilliseconds}\n");
            CheckStep("inactivity_editor");
            await BeginEntryEditor(model.Detail);
            await File.AppendAllTextAsync(log, $"inactivity_editor_open editing={model.IsEditingEntry}\n");
            CheckStep("inactivity_wait");
            if (!model.IsEditingEntry) return false;
            // 1.1.9: the inactivity lock works, and the warning stays, while Windows refuses session notifications.
            var refused = BeginSessionLockRefusal119();
            idleTimeout = TimeSpan.FromMilliseconds(1);
            lastActivity = DateTimeOffset.UtcNow - idleTimeout;
            var timeout = Stopwatch.StartNew();
            var traced = false;
            while (model.Active is not null && timeout.Elapsed < TimeSpan.FromSeconds(8))
            {
                await Task.Delay(100);
                if (!traced && timeout.Elapsed > TimeSpan.FromSeconds(2))
                {
                    traced = true;
                    await File.AppendAllTextAsync(log, $"inactivity_waiting lockRequested={lockRequested} busy={busy}\n");
                }
            }
            await File.AppendAllTextAsync(log, $"inactivity_wait_done active={model.Active is not null} ms={timeout.ElapsedMilliseconds}\n");
            if (model.Active is not null || model.Detail is not null || model.Attachments.Count != 0 || model.Entries.Count != 0 ||
                model.IsEditingEntry || EntryEditorHost.Content is not null)
                return false;
            var remained = SessionLockWarningShown119();
            var recovered = EndSessionLockRefusal119();
            await File.AppendAllTextAsync(log, $"dispatcher_inactivity_lock_cleared_workspace\nv119_session_lock shown={refused} after_inactivity_lock={remained} recovered={recovered}\n");
            if (!refused || !remained || !recovered) return false;
        }
        CheckStep("controls_complete");
        await File.AppendAllTextAsync(log, $"working_set_bytes={Environment.WorkingSet} elapsed_ms={elapsed.ElapsedMilliseconds}\n");
        return true;
    }

    // The feature checks run in separate processes, each with the full deadline of issue #11 (build/Build-Sparta080.ps1). Without
    // --check-part one process runs all of them. The build compares the check_done names with its own list, so none can be left out.
    private static readonly string[] CheckParts = ["workspace", "maintenance", "group-copy"];

    private static string? CheckPart
    {
        get
        {
            var args = Environment.GetCommandLineArgs();
            var index = Array.IndexOf(args, "--check-part");
            if (index < 0) return null;
            var name = index + 1 < args.Length ? args[index + 1] : "";
            return CheckParts.Contains(name, StringComparer.Ordinal) ? name : throw new ArgumentException("Unknown part of the packaged check.");
        }
    }

    private async Task<bool> InPart(string part, string name, Func<Task<bool>> check)
    {
        if (CheckPart is { } only && only != part) return true;
        CheckStep(name);
        if (!await check()) return false;
        await File.AppendAllTextAsync(CheckLog(), $"check_done {name}\n");
        return true;
    }

    /// <summary>
    /// 1.1 pilot report (December 19, 2026): in Edit entry a multi-line note showed only its first line, and Reveal did not
    /// show a protected custom field value. Synthetic entry and values only.
    /// </summary>
    private async Task<bool> CheckEditorRegressions110(Guid group, Guid item, string log)
    {
        const string notesText = "Synthetic line one\r\nSynthetic line two\r\nSynthetic line three\r\nSynthetic line four";
        var notesEntry = await model.Session.UpdateEntryAsync(new(null, group, "Synthetic multi-line notes", "", "", notesText, "synthetic"));
        await RefreshWorkspace();
        await model.SelectEntry(notesEntry);
        await BeginEntryEditor(model.Detail);
        await Task.Delay(200);
        var notes = EntryEditorHost.Content is DependencyObject editor
            ? VisibleElements(editor).OfType<TextBox>().FirstOrDefault(box => box.Header as string == "Notes") : null;
        var lines = notes?.Text.ReplaceLineEndings("\n").Split('\n') ?? [];
        await File.AppendAllTextAsync(log, $"v110_editor_notes lines={lines.Length} height={notes?.ActualHeight:0} wrap={notes?.TextWrapping}\n");
        if (notes is null || lines.Length != 4 || lines[3] != "Synthetic line four" || notes.TextWrapping != TextWrapping.Wrap ||
            notes.ActualHeight < 100 || !SameNotes(notesText, notes.Text))
            return false;
        EndEntryEditor();
        await model.SelectEntry(item);

        var reveals = new List<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>();
        var secret = new PasswordBox { Password = "Synthetic-custom-value-7" };
        var row = ProtectedValueRow(secret, "value", reveals);
        var shown = row.Children.OfType<TextBlock>().Single();
        // Hosted in the window like the editor's rows: an unloaded PasswordBox raises no PasswordChanged.
        var host = new Border { Child = row, Width = 320, Opacity = 0, IsHitTestVisible = false,
            HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top };
        Grid.SetRowSpan(host, Math.Max(1, Shell.RowDefinitions.Count));
        Grid.SetColumnSpan(host, Math.Max(1, Shell.ColumnDefinitions.Count));
        Shell.Children.Add(host);
        try
        {
            for (var wait = 0; wait < 20 && !secret.IsLoaded; wait++) await Task.Delay(50);
            string Shown() => string.Concat(shown.Inlines.OfType<Microsoft.UI.Xaml.Documents.Run>().Select(run => run.Text));
            reveals.Single().IsChecked = true;
            var revealed = shown.Visibility == Visibility.Visible && Shown() == secret.Password;
            secret.Password = "Synthetic-custom-value-8";
            // PasswordChanged is raised asynchronously on the UI thread.
            for (var wait = 0; wait < 20 && Shown() != secret.Password; wait++) await Task.Delay(50);
            var follows = Shown() == secret.Password;
            reveals.Single().IsChecked = false;
            var hidden = shown.Visibility == Visibility.Collapsed && Shown().Length == 0;
            await File.AppendAllTextAsync(log, $"v110_custom_field_reveal loaded={secret.IsLoaded} shown={revealed} follows_edit={follows} hidden={hidden}\n");
            return revealed && follows && hidden;
        }
        finally
        {
            RetirePasswordReveal();
            secret.Password = "";
            Shell.Children.Remove(host);
        }
    }

    /// <summary>
    /// 1.1.1 (pilot report, December 19, 2026): Reveal on a protected custom field in the entry view (not editing) showed
    /// nothing, because the field rows were rebuilt as soon as the action finished. Synthetic entry and value only.
    /// </summary>
    private async Task<bool> CheckEntryViewReveal111(Guid group, Guid item, string log)
    {
        const string fieldName = "Synthetic protected field";
        const string fieldValue = "Synthetic-entry-view-value-3";
        var entry = await model.Session.UpdateEntryAsync(new(null, group, "Synthetic protected custom field", "", "", "", "synthetic",
            CustomFieldChanges: [new(fieldName, true, fieldValue)]));
        await RefreshWorkspace();
        await model.SelectEntry(entry);
        await Task.Delay(200);
        TextBox? Value() => VisibleElements(Shell).OfType<TextBox>().FirstOrDefault(box =>
            AutomationProperties.GetName(box) == fieldName && box.IsReadOnly);
        var row = Value();
        var button = row?.Parent is StackPanel { Parent: Grid grid }
            ? grid.Children.OfType<StackPanel>().Skip(1).FirstOrDefault()?.Children.OfType<Button>()
                .FirstOrDefault(candidate => AutomationProperties.GetName(candidate) == "Reveal protected field") : null;
        var maskedBefore = row?.Text == "••••••••";
        if (button is not null) RevealCustomValue(button, new RoutedEventArgs());
        // Reveal runs through Execute; wait for it, then for a later state change, which re-reads every binding.
        for (var wait = 0; wait < 40 && Value()?.Text != fieldValue; wait++) await Task.Delay(50);
        await Task.Delay(300);
        model.SetStatus("Synthetic state change");
        await Task.Delay(300);
        var shown = Value()?.Text == fieldValue;
        RetirePasswordReveal();
        await Task.Delay(100);
        var hidden = Value()?.Text == "••••••••";
        await File.AppendAllTextAsync(log, $"v111_entry_view_reveal row={row is not null} button={button is not null} " +
            $"masked={maskedBefore} shown_after_refresh={shown} hidden={hidden}\n");
        await model.SelectEntry(item);
        return row is not null && button is not null && maskedBefore && shown && hidden;
    }

    /// <summary>
    /// 1.1.2 P1 (pilot report): a TOTP field created in Sparta showed no code. An entry is created with an otp field holding
    /// a bare Base32 secret (the RFC 6238 test secret, synthetic) and a second TOTP custom field, then selected: both rows
    /// show a code, the time left and an enabled Copy. Editing the field keeps the rows. Codes are not logged.
    /// </summary>
    private async Task<bool> CheckEntryViewTotp112(Guid group, Guid item, string log)
    {
        const string secret = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
        var entry = await model.Session.UpdateEntryAsync(new(null, group, "Synthetic TOTP entry", "", "", "", "synthetic",
            CustomFieldChanges: [new("otp", true, secret), new("Backup TOTP", true, "otpauth://totp/Backup?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60")]));
        await RefreshWorkspace();
        await model.SelectEntry(entry);
        bool Shown() => oneTimePasswordRows.Count == 2 && oneTimePasswordRows.All(row =>
            System.Text.RegularExpressions.Regex.IsMatch(row.Code.Text, @"^(\d{3} \d{3}|\d{4} \d{4})$") && row.Copy.IsEnabled &&
            row.Remaining.Text.EndsWith("left", StringComparison.Ordinal));
        for (var wait = 0; wait < 60 && !Shown(); wait++) await Task.Delay(50);
        var created = Shown();
        var visible = OneTimePasswordRows.Visibility == Visibility.Visible;
        await model.Session.EditCustomFieldAsync(entry, new("otp", true, "otpauth://totp/Edited?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8") { PreviousName = "otp" });
        await RefreshWorkspace();
        await model.SelectEntry(entry);
        for (var wait = 0; wait < 60 && !(Shown() && oneTimePasswordRows[0].Code.Text.Length == 9); wait++) await Task.Delay(50);
        var edited = Shown() && oneTimePasswordRows[0].Code.Text.Length == 9;
        await File.AppendAllTextAsync(log, $"v112_entry_view_totp created={created} visible={visible} edited={edited} rows={oneTimePasswordRows.Count}\n");
        await model.SelectEntry(item);
        return created && visible && edited;
    }

    /// <summary>
    /// 1.1.2 P2 (pilot report): showing and hiding synchronization notices moved the workspace. The search bar, entry list
    /// and entry view must stay where they are for a routine notice, a long warning and after closing it.
    /// </summary>
    private async Task<bool> CheckNoticeBand112(string log)
    {
        double Top(FrameworkElement element) => element.TransformToVisual(Shell).TransformPoint(new Windows.Foundation.Point(0, 0)).Y;
        async Task<(double Search, double Workspace)> Measure()
        {
            await Task.Delay(250);
            Shell.UpdateLayout();
            return (Top(SearchStrip), Top(Workspace));
        }
        model.Report("", "");
        var before = await Measure();
        model.Report("Synchronized", "Synthetic routine synchronization notice.", InfoBarSeverity.Success);
        var routine = await Measure();
        var routineShown = WorkspaceNotice.IsOpen && WorkspaceNotice.ActualHeight > 0;
        model.Report("Synthetic warning", string.Join(" ", Enumerable.Repeat("This synthetic warning is long enough to wrap onto several lines.", 6)),
            InfoBarSeverity.Warning);
        var warning = await Measure();
        var warningReadable = WorkspaceNotice.IsOpen && WorkspaceNotice.ActualHeight > NoticeBandHeight - 8;
        model.Report("", "");
        var after = await Measure();
        bool Same((double Search, double Workspace) state) => Math.Abs(state.Search - before.Search) < 0.5 && Math.Abs(state.Workspace - before.Workspace) < 0.5;
        var stationary = Same(routine) && Same(warning) && Same(after);
        await File.AppendAllTextAsync(log, $"v112_notice_band stationary={stationary} routine_shown={routineShown} warning_readable={warningReadable} " +
            $"band={NoticeBand.ActualHeight:0} workspace_top={before.Workspace:0}/{routine.Workspace:0}/{warning.Workspace:0}/{after.Workspace:0}\n");
        return stationary && routineShown && warningReadable;
    }
    /// <summary>
    /// 1.1.3 (Product Owner request): Edit entry shows the strength of the password, and the custom field form shows the
    /// strength of a protected text value (not of a one-time password). Synthetic values; only band names are logged.
    /// </summary>
    private async Task<bool> CheckEditorStrength113(Guid group, Guid item, string log)
    {
        static string Band(FrameworkElement view) => VisibleElements(view).OfType<TextBlock>()
            .Select(text => text.Text).FirstOrDefault(text => text.Contains(": about ", StringComparison.Ordinal))?.Split(':')[0] ?? "";
        var entry = await model.Session.UpdateEntryAsync(new(null, group, "Synthetic strength entry", "", "", "", "password123"));
        await RefreshWorkspace();
        await model.SelectEntry(entry);
        await BeginEntryEditor(model.Detail);
        await Task.Delay(300);
        var meter = EntryEditorHost.Content is DependencyObject editor
            ? VisibleElements(editor).OfType<StackPanel>().FirstOrDefault(panel => AutomationProperties.GetName(panel) == "Password strength") : null;
        var weak = meter is not null ? Band(meter) : "";
        EndEntryEditor();
        await model.SelectEntry(item);

        var form = BuildCustomFieldForm(new("Synthetic protected value", true, null), "Vq7#rT9!pL2@xM5$wZ8^kD4&", [], allowGenerate: false);
        var host = new Border { Child = form.View, Opacity = 0, IsHitTestVisible = false };
        Shell.Children.Add(host);
        await Task.Delay(300);
        var custom = VisibleElements(form.View).OfType<StackPanel>().FirstOrDefault(panel => AutomationProperties.GetName(panel) == "Synthetic protected value strength");
        var strong = custom is not null ? Band(custom) : "";
        var type = VisibleElements(form.View).OfType<ComboBox>().First(box => box.Header as string == "Field type");
        type.SelectedIndex = 1;
        await Task.Delay(200);
        var hiddenForTotp = !VisibleElements(form.View).OfType<StackPanel>().Any(panel => AutomationProperties.GetName(panel) == "Synthetic protected value strength");
        form.Clear();
        Shell.Children.Remove(host);
        await File.AppendAllTextAsync(log, $"v113_editor_strength password={weak} custom={strong} hidden_for_totp={hiddenForTotp}\n");
        return weak is "Weak" && strong is "Very strong" or "Excellent" or "Strong" && hiddenForTotp;
    }
    /// <summary>
    /// 1.1.4 (Product Owner request): beside the editor's password, the shuffle icon puts a new password from the Settings
    /// defaults straight into the field and the gear opens the generator. Synthetic policies and entries; only lengths,
    /// word counts and band names are logged, never a password.
    /// </summary>
    private async Task<bool> CheckQuickGenerate114(Guid group, Guid item, string log)
    {
        DependencyObject Editor() => (DependencyObject)EntryEditorHost.Content;
        Button? Find(string name) => VisibleElements(Editor()).OfType<Button>().FirstOrDefault(button => AutomationProperties.GetName(button) == name);
        PasswordBox Password() => VisibleElements(Editor()).OfType<PasswordBox>().First(box => box.Header as string == "Password");
        string Band() => VisibleElements(Editor()).OfType<StackPanel>().FirstOrDefault(panel => AutomationProperties.GetName(panel) == "Password strength") is { } meter
            ? VisibleElements(meter).OfType<TextBlock>().Select(text => text.Text).FirstOrDefault(text => text.Contains(": about ", StringComparison.Ordinal))?.Split(':')[0] ?? ""
            : "";
        // 1.2.0: at least the 300 ms of before, then until the editor is drawn. On a busy computer that can take longer; the time is logged.
        async Task<long> EditorDrawn()
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await Task.Delay(300);
            await WaitFor(() => Find("Generate new password") is not null && Find("Password generator options") is not null, "entry editor drawn");
            return clock.ElapsedMilliseconds;
        }
        var saved = preferences;
        try
        {
            preferences = preferences with { GeneratorPolicy = new PasswordOptions(Length: 31), GeneratorLength = 31 };
            await BeginEntryEditor(null);
            var newEditor = await EditorDrawn();
            var title = VisibleElements(Editor()).OfType<TextBox>().First(box => box.Header as string == "Title");
            title.Text = "Synthetic quick generate";
            var quick = Find("Generate new password");
            var options = Find("Password generator options");
            var distinct = quick is not null && options is not null && !Equals(quick.Content, options.Content) &&
                ToolTipService.GetToolTip(quick) is not null && ToolTipService.GetToolTip(options) is not null;
            var bandBefore = Band();
            InvokeControl(quick!);
            await Task.Delay(150);
            var first = Password().Password;
            var bandAfter = Band();
            // 1.1.6 (Product Owner): generation keeps the Reveal/Hide state. Hidden: the new password stays masked.
            bool Shown(string value) => VisibleElements(Editor()).OfType<TextBlock>().Any(text => value.Length > 0 &&
                (text.Text == value || string.Concat(text.Inlines.OfType<Microsoft.UI.Xaml.Documents.Run>().Select(run => run.Text)) == value));
            var hiddenKept = Password().PasswordRevealMode == PasswordRevealMode.Hidden && !Shown(first);
            // Revealed: each new password is shown at once, repeatedly, without selecting Reveal again; the meter follows.
            var revealToggle = VisibleElements(Editor()).OfType<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>()
                .First(toggle => AutomationProperties.GetName(toggle) == "Reveal password");
            revealToggle.IsChecked = true;
            await Task.Delay(100);
            var revealedRuns = true;
            var previous = first;
            for (var round = 0; round < 3; round++)
            {
                InvokeControl(quick!);
                await Task.Delay(150);
                var next = Password().Password;
                revealedRuns &= next != previous && Password().PasswordRevealMode == PasswordRevealMode.Visible &&
                    revealToggle.IsChecked == true && Shown(next) && !Shown(previous) && Band().Length > 0;
                previous = next;
            }
            // Hidden again: the next one is masked, and not shown anywhere.
            revealToggle.IsChecked = false;
            await Task.Delay(100);
            InvokeControl(quick!);
            await Task.Delay(150);
            var second = Password().Password;
            var masked = hiddenKept && revealedRuns && second != previous && Password().PasswordRevealMode == PasswordRevealMode.Hidden &&
                revealToggle.IsChecked != true && !Shown(second);
            var kept = title.Text == "Synthetic quick generate";
            InvokeControl(options!);
            await WaitFor(() => activeDialog?.Title as string == "Generate Password" &&
                VisibleElements(activeDialog).OfType<Button>().Any(button => button.Name == "CloseButton"), "generator options");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().First(button => button.Name == "CloseButton"));
            await WaitFor(() => activeDialog is null && !busy, "generator cancelled");
            var cancelKept = Password().Password == second;
            InvokeControl(VisibleElements(Editor()).OfType<Button>().First(button => ControlText(button) == "Save Changes"));
            await WaitFor(() => !model.IsEditingEntry && !busy, "entry saved");
            var created = (await model.Session.SearchAsync("Synthetic quick generate", null, shutdown.Token)).Single();
            var stored = await model.Session.RevealPasswordAsync(created.Id, shutdown.Token) == second;

            preferences = preferences with { GeneratorPolicy = new PasswordOptions(Style: PasswordStyle.Words, WordCount: 5) };
            await model.SelectEntry(created.Id);
            await BeginEntryEditor(model.Detail);
            var savedEditor = await EditorDrawn();
            InvokeControl(Find("Generate new password")!);
            await Task.Delay(150);
            var words = System.Text.RegularExpressions.Regex.Matches(Password().Password, "[A-Za-z]+").Count;
            EndEntryEditor();
            var unchanged = await model.Session.RevealPasswordAsync(created.Id, shutdown.Token) == second;
            await File.AppendAllTextAsync(log, $"v114_quick_generate distinct={distinct} band_before={(bandBefore.Length == 0 ? "none" : bandBefore)} " +
                $"band_after={bandAfter} length={first.Length} regenerated={first != second} hidden_kept={hiddenKept} revealed_kept={revealedRuns} reveal_state_kept={masked} draft_kept={kept} " +
                $"cancel_kept={cancelKept} saved={stored} passphrase_words={words} not_saved_without_save={unchanged} editor_drawn_ms={newEditor}/{savedEditor}\n");
            await model.SelectEntry(item);
            return distinct && bandBefore.Length == 0 && bandAfter.Length > 0 && first.Length == 31 && first != second && masked && kept &&
                cancelKept && stored && words == 5 && unchanged;
        }
        finally { preferences = saved; }
    }
    /// <summary>
    /// 1.1.6 (Product Owner decision): only an icon Sparta recorded for the entry's own website is displayed, in the list and
    /// in the entry view alike; the entry view keeps its icon while the workspace changes around it. Synthetic entries and a
    /// generated 16 px image; nothing is downloaded.
    /// </summary>
    private async Task<bool> CheckRecordedIcons115(Guid group, Guid item, string log)
    {
        byte[] png;
        using (var picture = new InMemoryRandomAccessStream())
        {
            var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, picture);
            encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, 16, 16, 96, 96,
                Enumerable.Range(0, 16 * 16).SelectMany(_ => new byte[] { 40, 120, 200, 255 }).ToArray());
            await encoder.FlushAsync();
            picture.Seek(0);
            using var reader = new DataReader(picture);
            var length = await reader.LoadAsync(checked((uint)picture.Size));
            png = new byte[length];
            reader.ReadBytes(png);
        }
        var shown = await model.Session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic icon shown", "", "https://shop.example.com/", "", null), shutdown.Token);
        var hidden = await model.Session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic icon hidden", "", "", "", null), shutdown.Token);
        var saved = await model.Session.SetWebsiteIconsAsync([(shown, png, "shop.example.com")], IconHost, shutdown.Token) +
            await model.Session.SetWebsiteIconsAsync([(hidden, png)], shutdown.Token);
        await model.Session.CommitChangesAsync("website_icons_saved", shutdown.Token);
        customIcons.Clear();
        await model.Refresh("Synthetic icon");
        Border? Tile(Guid id) => VisibleElements(Shell).OfType<Border>().FirstOrDefault(tile => tile.Width == 36 && tile.DataContext is VaultEntry entry && entry.Id == id);
        await WaitFor(() => Tile(shown)?.Child is Image && Tile(hidden) is not null, "list icons");
        var listShown = Tile(shown)?.Child is Image;
        var listHidden = Tile(hidden)?.Child is TextBlock;
        await model.SelectEntry(hidden);
        await Task.Delay(300);
        var detailHidden = DetailIcon.Child is TextBlock;
        await model.SelectEntry(shown);
        await WaitFor(() => DetailIcon.Child is Image, "entry view icon");
        var image = DetailIcon.Child;
        // The workspace changes (status, selection state) redraw the entry view: the icon must stay, not flash back to initials.
        for (var change = 0; change < 5; change++) model.SetStatus($"Synthetic status {change}");
        var steady = ReferenceEquals(DetailIcon.Child, image);
        await Task.Delay(300);
        steady &= ReferenceEquals(DetailIcon.Child, image);
        // 1.1.6 fix (Product Owner test): saving entries gave them their icon; a search then listed other entries in the same
        // rows, and those rows kept the icon. Each round switches the search while the save's refresh and a sync refresh
        // overlap it, after a collection (WinUI then gives the same tiles new managed wrappers, as in a large vault).
        var marketClean = true;
        for (var round = 1; round <= 3; round++)
        {
            var fruit = new List<Guid>();
            var shops = new List<Guid>();
            for (var n = 1; n <= 3; n++)
            {
                fruit.Add(await model.Session.UpdateEntryAsync(new EntryEdit(null, group, $"Synthetic fruit{round} {n}", "", "https://fruit.example.com/", "", null), shutdown.Token));
                shops.Add(await model.Session.UpdateEntryAsync(new EntryEdit(null, group, $"Synthetic market{round} {n}", "", "https://market.example.org/", "", null), shutdown.Token));
            }
            await model.Session.SetWebsiteIconsAsync(fruit.Select(id => (id, png, "fruit.example.com")).ToArray(), IconHost, shutdown.Token);
            await model.Session.CommitChangesAsync("website_icons_saved", shutdown.Token);
            customIcons.Clear();
            SearchBox.Text = $"Synthetic fruit{round}";
            await RefreshWorkspace();
            await model.SelectEntry(fruit[0]);
            await WaitFor(() => fruit.All(id => Tile(id)?.Child is Image), "fruit icons");
            // A large vault collects often; WinUI then hands out new managed wrappers for the same tiles.
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            var pending = model.Refresh($"Synthetic fruit{round}");
            SearchBox.Text = $"Synthetic market{round}";
            var typed = RefreshWorkspace();
            var late = RefreshWorkspaceInPlace();
            await Task.WhenAll(pending, typed, late);
            await Task.Delay(800);
            var rows = shops.Select(Tile).ToArray();
            // Each row: what the tile shows, and the entry its state was last drawn for.
            var rowsSeen = rows.Select(tile => tile is null ? "missing"
                : $"{tile.Child?.GetType().Name}:{(tile.Tag as TileIcon)?.Entry?.Title.Replace("Synthetic ", "") ?? "none"}").ToArray();
            var switched = rows.All(tile => tile?.Child is TextBlock);
            marketClean &= switched;
            await File.AppendAllTextAsync(log, $"v115_search_switch round={round} switched_rows_initials={switched} rows={string.Join(',', rowsSeen)}\n");
        }
        SearchBox.Text = "";
        await File.AppendAllTextAsync(log, $"v115_recorded_icons saved={saved} list_shown={listShown} list_hidden={listHidden} " +
            $"detail_hidden={detailHidden} detail_shown=True detail_steady={steady}\n");
        await model.Refresh("");
        await model.SelectEntry(item);
        return saved == 2 && listShown && listHidden && detailHidden && steady && marketClean;
    }

    private object? FindNameInWorkspace(string name) => Shell.FindName(name);

    private async Task CaptureWorkspace(string path)
    {
        var bitmap = new RenderTargetBitmap();
        await bitmap.RenderAsync(activeDialog is { } dialog ? dialog : Shell);
        using var pixels = Windows.Storage.Streams.DataReader.FromBuffer(await bitmap.GetPixelsAsync());
        var data = new byte[pixels.UnconsumedBufferLength];
        pixels.ReadBytes(data);
        using var picture = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, picture);
        encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore, (uint)bitmap.PixelWidth,
            (uint)bitmap.PixelHeight, 96, 96, data);
        await encoder.FlushAsync();
        picture.Seek(0);
        using var file = new DataReader(picture);
        var length = await file.LoadAsync(checked((uint)picture.Size));
        var result = new byte[length];
        file.ReadBytes(result);
        await File.WriteAllBytesAsync(path, result);
    }
}
