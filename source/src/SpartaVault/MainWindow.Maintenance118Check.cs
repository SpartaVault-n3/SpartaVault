using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;
using Sparta.Import;

namespace SpartaVault;

// MainWindow, part (1.1.8): the packaged checks of the 1.1.8 workspace. They cover the group menu, the Open Vault session
// options, the CSV import and export wizards and the Custom Fields editor. Each runs the real screens through Execute, as
// the menus do, against the check's synthetic vault and the check's isolated profile store. Only names, counts and
// true/false results are logged, never a value.
public sealed partial class MainWindow
{
    private async Task<bool> CheckMaintenance118(string log)
    {
        const string password = "Synthetic UI fixture!";
        var vaultPath = model.Active!.Path;
        var folder = Path.GetDirectoryName(vaultPath)!;
        var results = new List<string>();
        var ok = true;
        void Record(string name, bool passed)
        {
            results.Add($"{name}={passed}");
            ok &= passed;
        }
        var clock = System.Diagnostics.Stopwatch.StartNew();
        async Task Log() => await File.AppendAllTextAsync(log, "v118_" + string.Join(" ", results) + $" ms={clock.ElapsedMilliseconds}\n");
        Button DialogButton(string name) => VisibleElements(activeDialog!).OfType<Button>().First(button => button.Name == name);
        Task WaitDialog(string title) => WaitFor(() => activeDialog?.Title as string == title &&
            VisibleElements(activeDialog).OfType<Button>().Any(button => button.Name is "CloseButton" or "PrimaryButton"), title);
        Task WaitScreen(string title) => WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == title, title);

        try
        {
            // Group menu: the actions on an ordinary, an empty and the top group.
            var root = model.Active.RootGroup;
            var parent = model.Groups.First(group => group.ParentId == root && !group.IsRecycleBin && !group.IsArchive).Id;
            var created = await model.Session.CreateSubgroupAsync(parent, "Synthetic 118 group", shutdown.Token);
            await model.Session.UpdateEntryAsync(new(null, created, "Synthetic 118 grouped", "", "", "", "x"), shutdown.Token);
            await SaveAndRefresh("Group saved locally");
            string[] Labels(MenuFlyout menu) => menu.Items.OfType<MenuFlyoutItem>().Select(item => item.Text).ToArray();
            bool Enabled(MenuFlyout menu, string label) => menu.Items.OfType<MenuFlyoutItem>().Single(item => item.Text == label).IsEnabled;
            var menu = BuildGroupMenu(await model.Session.GroupDetailsAsync(created, shutdown.Token));
            Record("group_menu_actions", Labels(menu).Take(8).SequenceEqual(["New subgroup", "Rename group", "Group properties", "Move group to…",
                "Move contents to…", "Export to new vault…", "Import vault here…", "Delete group and contents"]) && Labels(menu).Take(8).All(label => Enabled(menu, label)) &&
                menu.Items.OfType<MenuFlyoutItem>().All(item => item.Icon is FontIcon));
            var top = BuildGroupMenu(await model.Session.GroupDetailsAsync(root, shutdown.Token));
            Record("group_menu_top_group", !Enabled(top, "Rename group") && !Enabled(top, "Move group to…") && !Enabled(top, "Delete group and contents") &&
                Enabled(top, "New subgroup") && Enabled(top, "Group properties") && !Enabled(top, "Export to new vault…") && Enabled(top, "Import vault here…"));
            model.Group = created;
            await RefreshWorkspace();
            await ShowGroupMenu(created, GroupActionsButton, null);
            Shell.UpdateLayout();
            Record("group_menu_opens_from_button", LastGroupMenu is { IsOpen: true } && GroupActionsButton.IsEnabled);
            LastGroupMenu?.Hide();

            // Delete with the recycle bin on: one confirmation, and the group moves with its entry.
            var details = await model.Session.GroupDetailsAsync(created, shutdown.Token);
            var deleting = Execute(() => DeleteGroup(details));
            await WaitDialog("Move group to the recycle bin?");
            InvokeControl(DialogButton("PrimaryButton"));
            await deleting;
            await WaitFor(() => !busy, "group deleted");
            Record("group_delete_to_bin", (await model.Session.GroupDetailsAsync(created, shutdown.Token)).InRecycleBin);
            await model.Session.RestoreFromRecycleAsync(created, true, shutdown.Token);
            await SaveAndRefresh("Group restored");

            // Recycle bin off: a group with contents is explained, not deleted.
            await model.Session.SetRecycleBinEnabledAsync(false, shutdown.Token);
            await SaveAndRefresh("Settings saved");
            details = await model.Session.GroupDetailsAsync(created, shutdown.Token);
            deleting = Execute(() => DeleteGroup(details));
            await WaitDialog("Recycle bin is off");
            var explained = VisibleElements(activeDialog!).OfType<TextBlock>().Any(text => text.Text.Contains("Settings > Security > Current vault", StringComparison.Ordinal));
            InvokeControl(DialogButton("CloseButton"));
            await deleting;
            Record("group_delete_bin_off_explained", explained && !(await model.Session.GroupDetailsAsync(created, shutdown.Token)).InRecycleBin);
            await model.Session.SetRecycleBinEnabledAsync(true, shutdown.Token);
            await SaveAndRefresh("Settings saved");
            await Log();
            results.Clear();

            // Locked home screen: each vault's options and actions are in its menu; the options are cleared after each opening.
            // The check's isolated profile store already remembers the fixture (with a key file location that does not
            // exist): for these opens it unlocks with the master password only, and the profile is restored afterwards.
            var existing = profileStore.FindByVaultPath(vaultPath);
            var stored = existing is null
                ? profileStore.Save(new VaultProfile(Guid.NewGuid(), "Synthetic 118 vault", vaultPath, null, null))
                : profileStore.Save(existing with { KeyFilePath = null, UsesKeyFile = false, UsesMasterPassword = true });
            var before = SHA256.HashData(await File.ReadAllBytesAsync(vaultPath));
            await RequestLock();
            async Task Open(bool readOnly, bool localOnly)
            {
                await WaitFor(() => LockedHome.Visibility == Visibility.Visible && !busy && home?.List.Items.Count > 0 &&
                    VisibleElements(HomeContent).OfType<Button>().Any(), "locked home screen");
                ListViewItem Row() => home!.List.Items.OfType<ListViewItem>().Single(item => (item.Tag as VaultProfile)?.Id == stored.Id);
                ToggleMenuFlyoutItem Option(string label) => ((MenuFlyout)Row().ContextFlyout).Items.OfType<ToggleMenuFlyoutItem>().Single(item => item.Text == label);
                if (openOptions.Count != 0 || Option("Open read-only").IsChecked || Option("Open local copy only").IsChecked) Record("open_options_cleared", false);
                if (!ChooserComplete(home!, HomeContent)) Record("home_vault_list", false);
                if (readOnly) ((IToggleProvider)new ToggleMenuFlyoutItemAutomationPeer(Option("Open read-only"))).Toggle();
                // The fixture is a local vault, whose local copy option is disabled; its session is checked by setting the option directly.
                if (localOnly) openOptions[stored.Id] = OpenOptions(stored) with { LocalOnly = true };
                home!.List.SelectedItem = Row();
                // A changed list is rebuilt with the same vault and options.
                if (readOnly && localOnly)
                {
                    stored = profileStore.Save(stored with { LastStatus = "Synthetic status" });
                    var shown = home;
                    RefreshHome();
                    Shell.UpdateLayout();
                    Record("home_options_kept_on_refresh", !ReferenceEquals(shown, home) && home.Selected?.Id == stored.Id &&
                        Option("Open read-only").IsChecked && Option("Open local copy only").IsChecked &&
                        AutomationProperties.GetName(Row()).EndsWith("Opens read-only · Local copy only", StringComparison.Ordinal));
                }
                InvokeControl(VisibleElements(HomeContent).OfType<Button>().Single(button => AutomationProperties.GetName(button) == "Open Vault"));
                await WaitScreen("Unlock Vault");
                VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = password;
                InvokeScreenButton("Unlock");
                await WaitFor(() => !busy && model.IsUnlocked, "vault opened");
            }

            bool ChooserComplete(VaultChooser chooser, DependencyObject host)
            {
                string[] actions = ["Vault settings", "Vault information", "Remove from list"];
                static bool MenuComplete(Microsoft.UI.Xaml.Controls.Primitives.FlyoutBase? flyout, VaultProfile vault, string[] actions) => flyout is MenuFlyout menu &&
                    menu.Items.OfType<ToggleMenuFlyoutItem>().ToArray() is [{ Text: "Open read-only", IsEnabled: true } readOnly, { Text: "Open local copy only" } local] &&
                    local.IsEnabled == vault.Endpoint is not null && AutomationProperties.GetHelpText(readOnly) == ReadOnlyOptionText &&
                    AutomationProperties.GetHelpText(local) == (vault.Endpoint is null ? LocalCopyUnavailableText : LocalCopyOptionText) &&
                    menu.Items.OfType<MenuFlyoutItem>().Where(item => item is not ToggleMenuFlyoutItem).Select(item => item.Text).SequenceEqual(actions);
                var buttons = VisibleElements(host).OfType<Button>().Select(button => AutomationProperties.GetName(button)).ToArray();
                return buttons.Contains("Add Existing Vault") && !buttons.Contains("Create New Vault") && !buttons.Intersect(actions).Any() &&
                    buttons.Count(name => name == "Open Vault") == 1 && chooser.Open.Style == SpartaStyle("SpartaPrimaryAction") && chooser.Add.Style == SpartaStyle("SpartaSecondaryAction") &&
                    chooser.Open.Parent is StackPanel pair && pair.Children.SequenceEqual([chooser.Add, chooser.Open]) &&
                    chooser.List.Items.OfType<ListViewItem>().All(row => MenuComplete(row.ContextFlyout, (VaultProfile)row.Tag, actions) &&
                        !VisibleElements(host).OfType<CheckBox>().Any() &&
                        row.Content is Grid grid && grid.Children.OfType<Button>().Single() is { IsTabStop: true } more &&
                        ReferenceEquals(more.Flyout, row.ContextFlyout) && AutomationProperties.GetName(more) == $"Actions for {((VaultProfile)row.Tag).Name}");
            }

            await Open(readOnly: true, localOnly: false);
            Shell.UpdateLayout();
            var refused = false;
            try { await model.Session.CreateGroupAsync(root, "Refused", shutdown.Token); }
            catch (VaultOperationException error) when (error.Code == "session_read_only") { refused = true; }
            var readOnlyMenu = BuildGroupMenu(await model.Session.GroupDetailsAsync(created, shutdown.Token));
            Record("read_only_session", model.Session.Restrictions is { ReadOnly: true, LocalOnly: false } && refused &&
                SessionModeBadge.Visibility == Visibility.Visible && model.SessionModeLabel == "Read-only session" &&
                !NewEntryCommand.IsEnabled && !SyncVaultCommand.IsEnabled && !model.CanEditVault &&
                !Enabled(readOnlyMenu, "Rename group") && !Enabled(readOnlyMenu, "Delete group and contents") &&
                model.StatusTitle == "Opened read-only" && model.StatusMessage.Contains("session only", StringComparison.Ordinal));
            await RequestLock();
            var afterReadOnly = SHA256.HashData(await File.ReadAllBytesAsync(vaultPath));
            Record("read_only_file_unchanged", before.SequenceEqual(afterReadOnly));

            await Open(readOnly: false, localOnly: true);
            Shell.UpdateLayout();
            Record("local_copy_session", model.Session.Restrictions is { ReadOnly: false, LocalOnly: true } && model.CanEditVault &&
                SessionModeBadge.Visibility == Visibility.Visible && model.SessionModeLabel == "Local copy only" && !SyncVaultCommand.IsEnabled);
            await RequestLock();

            await Open(readOnly: true, localOnly: true);
            Record("combined_session", model.Session.Restrictions is { ReadOnly: true, LocalOnly: true } &&
                model.SessionModeLabel == "Read-only · Local copy only" && !model.CanEditVault);
            await RequestLock();

            await Open(readOnly: false, localOnly: false);
            Shell.UpdateLayout();
            Record("normal_reopen", !model.Session.Restrictions.Any && model.CanEditVault && NewEntryCommand.IsEnabled &&
                SessionModeBadge.Visibility == Visibility.Collapsed);

            // Over an open vault the same list is a screen: Back leaves the vault open. With many vaults only the list scrolls.
            static bool OnlyListScrolls(ListView list, ScrollViewer screen) => screen.ScrollableHeight < 1 &&
                VisibleElements(list).OfType<ScrollViewer>().FirstOrDefault()?.ScrollableHeight > 0;
            var active = model.Active;
            var many = Enumerable.Range(1, 16).Select(number => profileStore.Save(new VaultProfile(Guid.NewGuid(), $"Synthetic {number:00}",
                Path.Combine(Path.GetDirectoryName(vaultPath)!, $"synthetic-many-{number}.kdbx"),
                number == 1 ? "https://example.test/synthetic.kdbx" : null, number == 1 ? "sample-user" : null))).ToArray();
            var switching = Execute(OpenVaultScreen);
            await WaitScreen("Open Vault");
            Shell.UpdateLayout();
            var rows118 = VisibleElements(ScreenHost).OfType<ListView>().Single().Items.OfType<ListViewItem>().ToArray();
            // Only the WebDAV vault offers its local copy.
            var same = !VisibleElements(ScreenHost).OfType<CheckBox>().Any() && rows118.All(row => ((MenuFlyout)row.ContextFlyout).Items
                    .OfType<ToggleMenuFlyoutItem>().Single(item => item.Text == "Open local copy only").IsEnabled == ((VaultProfile)row.Tag).Endpoint is not null) &&
                rows118.Any(row => ((VaultProfile)row.Tag).Endpoint is not null) &&
                VisibleElements(ScreenHost).OfType<ListView>().Single().SelectedItem is ListViewItem { Tag: VaultProfile current } && current.Id == stored.Id &&
                VisibleElements(ScreenHost).OfType<Button>().Count(button => AutomationProperties.GetName(button).StartsWith("Actions for ", StringComparison.Ordinal)) > 0;
            var longList = VisibleElements(ScreenHost).OfType<ListView>().Single();
            await WaitFor(() => OnlyListScrolls(longList, VisualAncestors(longList).OfType<ScrollViewer>().First()), "long list scrolls over an open vault");
            InvokeScreenButton("Back");
            await switching;
            foreach (var extra in many) profileStore.Remove(extra.Id);
            Record("open_vault_over_open_vault", same && ReferenceEquals(active, model.Active) && LockedHome.Visibility == Visibility.Collapsed);
            await Log();
            results.Clear();

            // CSV import into the open vault: secret-free preview, one verified import, duplicates and tag.
            var csv = Path.Combine(folder, "synthetic-118.csv");
            await File.WriteAllTextAsync(csv, string.Join(",", Csv.AppleHeaders) + "\r\n" +
                "Synthetic CSV 118,https://csv.example.test/,csv-user,Synthetic csv secret 118,\"Line 1\nLine 2\"," +
                "otpauth://totp/Synthetic:csv?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256\r\n" +
                "Synthetic CSV 118,https://csv.example.test/,csv-user,Synthetic csv secret 118,,\r\n" +
                "Synthetic CSV 118,https://csv.example.test/,csv-user,Synthetic csv secret 118,,\r\n");
            checkCsvSource = csv;
            var importing = Execute(ImportCsv);
            await WaitScreen("Import CSV");
            var add = VisibleElements(ScreenHost).OfType<RadioButton>()
                .FirstOrDefault(radio => radio.Content is string text && text.StartsWith("Add to the open vault", StringComparison.Ordinal));
            var leaks = VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text.Contains("Synthetic csv secret 118", StringComparison.Ordinal) ||
                text.Text.Contains("JBSWY3DPEHPK3PXP", StringComparison.Ordinal));
            var recognized = VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text.StartsWith("Recognized as Apple Passwords", StringComparison.Ordinal));
            InvokeScreenButton("Import");
            await WaitDialog("CSV import");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(button => ControlText(button) == "Review duplicates" ||
                AutomationProperties.GetName(button) == "Review duplicates"));

            // Duplicate review: to the imported entry and back, to the existing one and back, a decision kept in between.
            const string reviewing = "Review imported duplicates";
            Button[] Rows(string prefix) => VisibleElements(ScreenHost).OfType<Button>()
                .Where(button => AutomationProperties.GetName(button)?.StartsWith(prefix, StringComparison.Ordinal) == true).ToArray();
            async Task<bool> ViewAndReturn(string prefix, int row, Guid expected)
            {
                InvokeControl(Rows(prefix)[row]);
                await WaitFor(() => !busy && currentScreen is null && model.Detail is not null, "entry opened from the review");
                Shell.UpdateLayout();
                var shown = model.Detail!.Summary.Id == expected && DuplicateReviewBar.Visibility == Visibility.Visible && BackToDuplicateReview.IsEnabled &&
                    BackToDuplicateReview.IsTabStop && AutomationProperties.GetName(BackToDuplicateReview) == "Back to duplicate review";
                InvokeControl(BackToDuplicateReview);
                await WaitScreen(reviewing);
                await WaitFor(() => Rows("View existing").Length > 0, "duplicate review restored");
                return shown && FocusManager.GetFocusedElement(Shell.XamlRoot) is Button focused && ReferenceEquals(focused, Rows(prefix)[row]);
            }
            await WaitScreen(reviewing);
            await WaitFor(() => Rows("View existing").Length == 2, "two duplicate pairs");
            var pairs = model.DuplicateReview!.Pending.ToArray();
            var toImported = await ViewAndReturn("View imported", 1, pairs[1].Imported);
            var toExisting = await ViewAndReturn("View existing", 1, pairs[1].Existing);
            InvokeControl(VisibleElements(ScreenHost).OfType<Button>().First(button => ControlText(button) == "Keep both"));
            await WaitFor(() => Rows("View existing").Length == 1, "decision applied");
            var afterDecision = await ViewAndReturn("View imported", 0, pairs[1].Imported);
            Record("duplicate_review_navigation", toImported && toExisting && afterDecision && model.DuplicateReview is { Decided: 1, Pending.Count: 1 } &&
                VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text == "1 potential duplicate to review · 1 decided"));
            InvokeScreenButton("Close");
            await importing;
            await WaitFor(() => !busy && activeDialog is null && currentScreen is null, "CSV import closed");
            Record("duplicate_review_closed", model.DuplicateReview is null && DuplicateReviewBar.Visibility == Visibility.Collapsed);
            var imported = await model.Session.SearchAsync("Synthetic CSV 118", null, shutdown.Token);
            var code = imported.Count > 0
                ? (await model.Session.OneTimePasswordAsync(imported.OrderBy(entry => entry.Title).First().Id, "otp", DateTimeOffset.UtcNow, shutdown.Token)).Code
                : "";
            Record("csv_import", add?.IsChecked == true && recognized && !leaks && imported.Count == 3 &&
                imported.Count(entry => entry.Title.Contains("(Imported Duplicate", StringComparison.Ordinal)) == 2 &&
                imported.All(entry => VaultSession.SplitTags(entry.Tags).Contains("imported")) && code.Length == 8 &&
                (await model.Session.RecoveryAsync(shutdown.Token)).Any(copy => copy.Origin == VaultSession.ImportSnapshotRole));
            File.Delete(csv);

            // CSV export: acknowledgement required, TOTP and archived off by default, extended header, reauthenticated.
            var exported = Path.Combine(folder, "synthetic-118-export.csv");
            // The first destination appears while the user is being reauthenticated: refused, untouched, another name asked for.
            var occupied = Path.Combine(folder, "synthetic-118-occupied.csv");
            var attempts = 0;
            checkCsvExport = (() => attempts == 0 ? occupied : exported, () =>
            {
                if (attempts++ == 0) File.WriteAllText(occupied, "synthetic existing file");
                return true;
            });
            var exporting = Execute(() => ExportCsv(CsvProfile.Extended));
            await WaitScreen("Export Extended CSV");
            var options = VisibleElements(ScreenHost).OfType<CheckBox>().ToArray();
            var defaults = options.Single(box => ControlText(box) == "Include archived entries").IsChecked != true &&
                options.Single(box => ControlText(box) == "Include one-time password (TOTP) secrets").IsChecked != true;
            await WaitFor(() => VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text.EndsWith("will be exported.", StringComparison.Ordinal)), "export summary");
            InvokeScreenButton("Choose destination");
            await Task.Delay(300);
            var heldBack = currentScreen is not null && !File.Exists(exported);
            options.Single(box => ControlText(box)?.StartsWith("I understand", StringComparison.Ordinal) == true).IsChecked = true;
            InvokeScreenButton("Choose destination");
            await WaitDialog("Choose another file name");
            var untouched = File.ReadAllText(occupied) == "synthetic existing file" && !File.Exists(exported);
            InvokeControl(DialogButton("PrimaryButton"));
            await WaitDialog("Export Extended CSV");
            InvokeControl(DialogButton("CloseButton"));
            await exporting;
            await WaitFor(() => !busy && activeDialog is null && currentScreen is null, "CSV export closed");
            var table = Csv.Parse(await File.ReadAllTextAsync(exported));
            Record("csv_export_never_replaces", untouched && attempts == 2 && File.ReadAllText(occupied) == "synthetic existing file" &&
                await NewFileDialog.ConfiguresAsync());
            File.Delete(occupied);
            Record("csv_export", defaults && heldBack && table.Headers.SequenceEqual(Csv.ExtendedHeaders) && table.Rows.Count >= 3 &&
                table.Rows.All(row => row[5].Length == 0) && Directory.GetFiles(folder, "*.csv").Length == 1 &&
                table.Rows.Any(row => row[0] == "Synthetic CSV 118" && row[3] == "Synthetic csv secret 118" && row[4] == "Line 1\nLine 2"));
            table.Clear();
            File.Delete(exported);
            await Log();
            results.Clear();

            // Custom fields: the type menu, no Add step, the help text, the Password field's buttons.
            var entry = (await model.Session.SearchAsync("Synthetic UI entry", null, shutdown.Token)).First().Id;
            await model.SelectEntry(entry);
            await Execute(() => BeginEntryEditor(model.Detail));
            Shell.UpdateLayout();
            DependencyObject Editor() => (DependencyObject)EntryEditorHost.Content;
            Button[] EditorButtons(string name) => VisibleElements(Editor()).OfType<Button>().Where(button => AutomationProperties.GetName(button) == name).ToArray();
            var plus = EditorButtons("Add custom field").Single();
            var types = (plus.Flyout as MenuFlyout)?.Items.OfType<MenuFlyoutItem>().Select(item => item.Text).ToArray() ?? [];
            Record("field_type_menu", types.SequenceEqual(["Text", "Protected text", "One-time password (TOTP)"]) &&
                ((MenuFlyout)plus.Flyout).Items.OfType<MenuFlyoutItem>().All(item => item.Icon is FontIcon));
            await Execute(() => addCustomFieldEditor!(CustomFieldKind.ProtectedText));
            Shell.UpdateLayout();
            await Task.Delay(100);
            var name = VisibleElements(Editor()).OfType<TextBox>().Single(box => (string?)box.Header == "Field name");
            var value = VisibleElements(Editor()).OfType<PasswordBox>().Single(box => (string?)box.Header == "Value");
            var help = EditorButtons("About protected values").SingleOrDefault();
            Record("field_editor_opens_focused", name.Text == "Field 1" && FocusManager.GetFocusedElement(Shell.XamlRoot) is TextBox { Header: "Field name" } &&
                !VisibleElements(Editor()).OfType<Button>().Any(button => ControlText(button) is "Add Field" or "Apply"));
            Record("protected_help", help is not null && AutomationProperties.GetHelpText(help) == ProtectedValueHelp && help.Flyout is Flyout &&
                help.IsTabStop && ProtectedValueHelp.StartsWith("Protect this value to display it like a password.", StringComparison.Ordinal) &&
                ProtectedValueHelp.EndsWith("regardless of this setting.", StringComparison.Ordinal));
            var reveal = VisibleElements(Editor()).OfType<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>()
                .Single(toggle => AutomationProperties.GetName(toggle) == "Reveal value");
            reveal.IsChecked = true;
            InvokeControl(EditorButtons("Generate new value").Single());
            Record("protected_buttons", value.Password.Length >= 8 && reveal.IsChecked == true && EditorButtons("Copy value").Length == 1 &&
                EditorButtons("Password generator options").Length == 2);
            reveal.IsChecked = false;
            VisibleElements(Editor()).OfType<ComboBox>().Single(box => (string?)box.Header == "Field type").SelectedIndex = 1;
            Shell.UpdateLayout();
            var setup = EditorButtons("About setting up a one-time password").SingleOrDefault();
            var protect = VisibleElements(Editor()).OfType<CheckBox>().Single(box => ControlText(box) == "Protect value");
            var form = BuildCustomFieldForm(null, "", [], allowGenerate: false, preset: CustomFieldKind.OneTimePassword);
            string? Problem(string text) { ((PasswordBox)form.Focus).Password = text; return form.Validate(); }
            Record("totp_setup_help", setup is { IsTabStop: true, Flyout: Flyout } && AutomationProperties.GetHelpText(setup).StartsWith(TotpSetupHelpTitle, StringComparison.Ordinal) &&
                AutomationProperties.GetHelpText(setup).EndsWith("just like your password.", StringComparison.Ordinal) && protect is { IsChecked: true, IsEnabled: false } &&
                Problem("234567")?.Contains("verification code", StringComparison.Ordinal) == true && Problem("not a key!") is not null &&
                Problem("JBSWY3DPEHPK3PXP") is null && form.Read().Protected);
            form.Clear();
            Record("totp_without_generator", EditorButtons("Generate new value").Length == 0 && EditorButtons("Password generator options").Length == 1);
            InvokeControl(VisibleElements(Editor()).OfType<Button>().Single(button => ControlText(button) == "Remove field"));
            await Execute(() => addCustomFieldEditor!(CustomFieldKind.Text));
            Shell.UpdateLayout();
            VisibleElements(Editor()).OfType<TextBox>().Single(box => (string?)box.Header == "Field name").Text = "Synthetic 118 note";
            VisibleElements(Editor()).OfType<TextBox>().Single(box => (string?)box.Header == "Value").Text = "Plain synthetic value";
            InvokeControl(VisibleElements(Editor()).OfType<Button>().Single(button => ControlText(button) == "Save Changes"));
            await WaitFor(() => !model.IsEditingEntry && !busy, "entry saved with the new field");
            Record("new_field_saved_without_add", (await model.Session.DetailsAsync(entry, shutdown.Token)).CustomFields.Contains("Synthetic 118 note") &&
                await model.Session.RevealCustomFieldAsync(entry, "Synthetic 118 note", shutdown.Token) == "Plain synthetic value");
            Record("collections", CollectionList.Items.OfType<ListViewItem>().Select(item => (string)item.Tag)
                .SequenceEqual(["all", "favorites", "recent"]));
            await Log();
            results.Clear();

            // A WebDAV profile whose managed local copy is missing, then damaged, opened with both options on: explained,
            // no request, nothing recovered.
            var before118Transport = openingTransport;
            using var server = new OpeningFixture(await File.ReadAllBytesAsync(vaultPath));
            openingTransport = server;
            var managedSource = Path.Combine(folder, "synthetic-118-managed.kdbx");
            File.Copy(vaultPath, managedSource);
            var remote = profileStore.Save(new VaultProfile(Guid.NewGuid(), "Synthetic 118 WebDAV", managedSource, "https://example.test/managed-118.kdbx", "fixture"),
                "Synthetic WebDAV credential");
            try
            {
                await OpenSavedProfile(remote, password, null, true, localOnly: true);
                remote = profileStore.List().Single(item => item.Id == remote.Id);

                // Locking while the export is running: no file, vault locked, review context gone.
                model.SetDuplicateReview(new DuplicateReview(pairs) { Viewing = true });
                var stopped = Path.Combine(folder, "synthetic-118-stopped.csv");
                checkCsvExport = (() => stopped, () => { _ = RequestLock(); return true; });
                var locking = Execute(() => ExportCsv(CsvProfile.Apple));
                await WaitScreen("Export Apple-compatible CSV");
                await WaitFor(() => VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text.EndsWith("will be exported.", StringComparison.Ordinal)), "Apple export summary");
                VisibleElements(ScreenHost).OfType<CheckBox>().Single(box => ControlText(box)?.StartsWith("I understand", StringComparison.Ordinal) == true).IsChecked = true;
                InvokeScreenButton("Choose destination");
                await locking;
                await WaitFor(() => !busy && !model.IsUnlocked, "vault locked during the export");
                Record("lock_stops_export_and_review", !File.Exists(stopped) && model.DuplicateReview is null &&
                    DuplicateReviewBar.Visibility == Visibility.Collapsed && activeDialog is null);

                var managedCopy = await File.ReadAllBytesAsync(remote.VaultPath);
                File.Delete(remote.VaultPath);
                var requests = server.Requests;
                var restricted = Execute(async () => { await UnlockProfile(remote, localOnly: true, readOnly: true); });
                await WaitDialog("No local copy on this computer");
                InvokeControl(DialogButton("CloseButton"));
                await restricted;
                Record("restricted_missing_copy", server.Requests == requests && !File.Exists(remote.VaultPath) && !model.IsUnlocked);

                for (var index = managedCopy.Length / 2; index < managedCopy.Length / 2 + 64; index++) managedCopy[index] ^= 0x5A;
                await File.WriteAllBytesAsync(remote.VaultPath, managedCopy);
                restricted = Execute(async () => { await UnlockProfile(remote, localOnly: true, readOnly: true); });
                await WaitScreen("Unlock Vault");
                VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = password;
                InvokeScreenButton("Unlock");
                await WaitFor(() => VisibleElements(ScreenHost).OfType<Button>().Any(button => ControlText(button) == "Recovery options"), "recovery options offered");
                InvokeScreenButton("Recovery options");
                await WaitDialog("Recovery needs a normal open");
                InvokeControl(DialogButton("CloseButton"));
                await restricted;
                var stillDamaged = await File.ReadAllBytesAsync(remote.VaultPath);
                Record("restricted_damaged_copy", server.Requests == requests && !model.IsUnlocked && !model.Session.Restrictions.Any &&
                    managedCopy.AsSpan().SequenceEqual(stillDamaged));
            }
            finally
            {
                openingTransport = before118Transport;
                profileStore.Remove(remote.Id);
            }
            await OpenSavedProfile(stored, password, null, true);
            Record("normal_open_after_restricted", !model.Session.Restrictions.Any && model.CanEditVault);
            await Log();
            if (existing is null) profileStore.Remove(stored.Id);
            else profileStore.Save(existing);
            return ok;
        }
        catch (Exception error)
        {
            await File.AppendAllTextAsync(log, $"v118_failed {error.GetType().Name} {error.Message}\n");
            return false;
        }
    }
}
