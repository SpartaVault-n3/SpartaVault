using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: the release walkthrough that drives every screen and captures screenshots (build verification
// only).
public sealed partial class MainWindow
{
    private async Task ExerciseReleaseScreens(string folder, Guid entry, string log)
    {
        var argument = Array.IndexOf(Environment.GetCommandLineArgs(), "--release-ux");
        if (argument < 0) return;
        CheckWebsiteIconAddresses();
        var args = Environment.GetCommandLineArgs();
        var captures = argument + 1 < args.Length && Path.IsPathFullyQualified(args[argument + 1]) ? args[argument + 1] : null;
        if (captures is not null) Directory.CreateDirectory(captures);
        var original = model.Active ?? throw new InvalidOperationException("A synthetic vault must be open.");
        const string password = "Synthetic UI fixture!";
        var localFile = Path.Combine(folder, "qa-local.kdbx");
        File.Copy(original.Path, localFile);
        var originalHash = System.Security.Cryptography.SHA256.HashData(await File.ReadAllBytesAsync(original.Path));
        var isolated = new ProfileStore(Path.Combine(folder, "packaged-ux-settings.json"));
        var webdav = isolated.Save(new(Guid.NewGuid(), "Demo WebDAV vault", original.Path,
            "https://example.test/fixture.kdbx", "sample-user"), "initial synthetic WebDAV credential");
        var local = isolated.Save(new(Guid.NewGuid(), "Demo local vault", localFile, null, null));
        var legacySettingsPath = Path.Combine(folder, "packaged-ux-settings.json");
        var legacySettings = System.Text.Json.Nodes.JsonNode.Parse(await File.ReadAllTextAsync(legacySettingsPath))!;
        var historical = legacySettings["Profiles"]!.AsArray();
        if (historical.Count != 2 || historical.Any(item => !item!["Profile"]!.AsObject().Remove("OptimisticPublication")))
            throw new InvalidOperationException("Could not create the policy-free historical settings fixture.");
        await File.WriteAllTextAsync(legacySettingsPath, legacySettings.ToJsonString());
        using var server = new OpeningFixture(await File.ReadAllBytesAsync(original.Path)) { AllowPublication = true };
        openingTransport = server;
        var realStore = profileStore;
        var originalTheme = Shell.RequestedTheme;
        var originalPreferences = preferences;
        profileStore = isolated;
        preferences = preferences with { WorkingFolder = folder };

        async Task Capture(string name)
        {
            await File.AppendAllTextAsync(log, "release_ux_screen " + name + "\n");
            if (captures is null) return;
            var root = activeDialog as DependencyObject ?? Shell;
            var userFolder = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var redactions = VisibleElements(root).OfType<TextBlock>()
                .Select(text => (Block: text, Before: text.Text, After: Redact(text.Text)))
                .Where(item => item.Before != item.After).ToArray();
            try
            {
                foreach (var item in redactions) item.Block.Text = item.After;
                Shell.UpdateLayout();
                await Task.Delay(350);
                await CaptureWorkspace(Path.Combine(captures, name + ".png"));
            }
            finally
            {
                foreach (var item in redactions) item.Block.Text = item.Before;
            }

            string Redact(string value)
            {
                var sanitized = value.Replace(folder, @"C:\SyntheticVaults", StringComparison.OrdinalIgnoreCase);
                if (userFolder.Length > 0)
                    sanitized = sanitized.Replace(userFolder, "%LOCALAPPDATA%", StringComparison.OrdinalIgnoreCase);
                return System.Text.RegularExpressions.Regex.Replace(sanitized,
                    @"(?<=SpartaVault080\\Vaults\\)[0-9a-fA-F]{32}", "synthetic-profile");
            }
        }

        async Task WaitFor(Func<bool> ready, string phase, int attempts = 80)
        {
            for (var attempt = 0; attempt < attempts; attempt++)
            {
                if (ready()) return;
                await Task.Delay(35);
            }
            throw new InvalidOperationException("Packaged UX check did not reach " + phase);
        }

        Task WaitForScreen(string title) => WaitFor(() => currentScreen is not null &&
            AutomationProperties.GetName(ScreenHost) == title, title);

        async Task SelectSettingsCategory(string name)
        {
            var list = VisibleElements(ScreenHost).OfType<ListView>().Single(view => AutomationProperties.GetName(view) == "Settings categories");
            list.SelectedItem = list.Items.OfType<ListViewItem>().Single(item => ControlText(item) == name);
            Shell.UpdateLayout();
            await Task.Delay(70);
        }

        async Task Display(Func<Task> action, string title, string file)
        {
            var run = Execute(action);
            await WaitForScreen(title);
            await Capture(file);
            // UX-095-16: no screen shows a text-only button; icon-only buttons carry a single glyph.
            if (VisibleElements(ScreenHost).OfType<Button>().Where(button => !InsideInfoBar(button)).FirstOrDefault(button =>
                    button.Content is string { Length: > 1 }) is { } plain)
                throw new InvalidOperationException($"{title} shows a text-only button: {plain.Content}.");
            InvokeScreenButton(title is "Settings" or "Vault Properties" or "Current Vault Settings" or "Password Health" or "Recovery Center" or "Diagnostics" ? "Close" : "Back");
            await run;
        }

        try
        {
            await RequestLock();
            if (model.IsUnlocked) throw new InvalidOperationException("Synthetic vault did not lock.");
            Shell.RequestedTheme = ElementTheme.Light;
            await Capture("26-locked-workspace");
            var lockedSettings = Execute(ApplicationSettings);
            await WaitForScreen("Settings");
            var lockedNavigation = VisibleElements(ScreenHost).OfType<ListView>().Single();
            if (lockedNavigation.Items.OfType<ListViewItem>().Any(item => ControlText(item) == CurrentVaultLabel))
                throw new InvalidOperationException("Current vault settings are listed while locked.");
            if (lockedNavigation.Items.OfType<ListViewItem>().Select(item => item.Content as string).SequenceEqual(
                    ["Appearance", "Security", "Default folders", "Synchronization", "Password Settings", "Recovery Center", "Diagnostics"]) != true)
                throw new InvalidOperationException("Settings categories differ from the approved names.");
            await Capture("14b-settings-popup-locked");
            InvokeScreenButton("Close");
            await lockedSettings;
            // With no vault unlocked, Recovery Center lists the remembered WebDAV vaults' copies for rescue.
            await Display(RecoveryCenter, "Recovery Center", "52-recovery-center-locked");
            await Display(AddExistingVault, "Add Existing Vault", "27-storage-providers");
            await Display(OpenRemote, "Open from WebDAV", "28-webdav-onboarding");
            // 1Password import screen, from a synthetic two-vault 1PUX (no file picker).
            var pux = Path.Combine(folder, "synthetic.1pux");
            using (var zip = System.IO.Compression.ZipFile.Open(pux, System.IO.Compression.ZipArchiveMode.Create))
            {
                void Put(string name, string text)
                {
                    using var stream = zip.CreateEntry(name).Open();
                    stream.Write(System.Text.Encoding.UTF8.GetBytes(text));
                }
                Put("export.attributes", "{\"version\":3}");
                Put("export.data", "{\"accounts\":[{\"attrs\":{\"accountName\":\"Synthetic account\"},\"vaults\":[" +
                    "{\"attrs\":{\"name\":\"Personal\"},\"items\":[{\"overview\":{\"title\":\"Synthetic login\"},\"details\":{}}," +
                    "{\"state\":\"archived\",\"overview\":{\"title\":\"Old\"},\"details\":{}}]}," +
                    "{\"attrs\":{\"name\":\"Shared\"},\"items\":[{\"overview\":{\"title\":\"Synthetic card\"},\"details\":{}}]}]}]}");
            }
            var imported = Sparta.Import.OnePux.Read(pux);
            await Display(() => ImportOnePasswordScreen(pux, imported), "Import from 1Password", "53-import-1password");
            if (imported.Count != 2 || imported[0].ArchivedItems != 1) throw new InvalidOperationException("Synthetic 1PUX was not read.");
            // 1.1.8: the locked home screen is the vault list; Open Vault opens its selected vault.
            RefreshHome();
            await Capture("01-open-vault-locked-light");
            var many = Enumerable.Range(1, 16).Select(number => isolated.Save(new(Guid.NewGuid(), $"Synthetic vault {number:00}",
                Path.Combine(folder, $"synthetic-many-{number}.kdbx"), null, null))).ToArray();
            RefreshHome();
            await WaitFor(() => LockedHome.ScrollableHeight < 1 &&
                VisibleElements(home!.List).OfType<ScrollViewer>().FirstOrDefault()?.ScrollableHeight > 0, "long vault list scrolls by itself");
            await Capture("01b-open-vault-many-light");
            foreach (var extra in many) isolated.Remove(extra.Id);
            openOptions[webdav.Id] = new(true, true);
            home = null;
            RefreshHome();
            // The locked screen's background for every choice, on both themes; the title bar stays as it is.
            foreach (var theme in new[] { ElementTheme.Light, ElementTheme.Dark })
                for (var background = 0; captures is not null && background < VaultPreferences.HomeBackgroundCount; background++)
                {
                    Shell.RequestedTheme = theme;
                    preferences = preferences with { HomeBackground = background };
                    ApplyHomeScene();
                    await Capture($"01c-locked-{theme}-{HomeBackgroundNames[background]}".ToLowerInvariant());
                }
            Shell.RequestedTheme = ElementTheme.Light;
            preferences = preferences with { HomeBackground = originalPreferences.HomeBackground };
            ApplyHomeScene();
            openOptions.Clear();
            home = null;
            RefreshHome();
            home!.List.SelectedItem = home.List.Items.OfType<ListViewItem>().Single(item => (item.Tag as VaultProfile)?.Id == webdav.Id);
            var open = Execute(OpenVaultScreen);
            await WaitForScreen("Unlock Vault");
            if (!VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text == webdav.Name))
                throw new InvalidOperationException("The selected vault name is missing before authentication.");
            await Capture("02-named-unlock-webdav");
            InvokeScreenButton("Back");
            await open;
            if (LockedHome.Visibility != Visibility.Visible || home.Selected?.Id != webdav.Id)
                throw new InvalidOperationException("A cancelled unlock did not return to the same vault on the locked home screen.");
            open = Execute(OpenVaultScreen);
            await WaitForScreen("Unlock Vault");
            VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = password;
            InvokeScreenButton("Unlock");
            await open;
            var migrated = isolated.FindByVaultPath(original.Path);
            if (profile?.Id != webdav.Id || migrated is not { ManagedVaultDirectory: not null } ||
                migrated.OriginalVaultPath != original.Path || model.Active?.Path != migrated.VaultPath)
                throw new InvalidOperationException("Remembered profile did not open the managed copy.");
            var migratedHash = await model.Session.LocalEncryptedHashAsync();
            if (Convert.ToHexString(originalHash) != migratedHash)
                throw new InvalidOperationException("Managed copy did not contain the exact original ciphertext.");

            await WaitForOpenSync(() => server.Requests >= 1 &&
                isolated.FindByVaultPath(original.Path) is { LastVerified: not null },
                () => $"the background open verification (requests {server.Requests}, status {model.SyncStatus})");
            migrated = isolated.FindByVaultPath(original.Path);
            if (server.Requests != 1 || migrated is not { LastVerified: not null, LastSync: null })
                throw new InvalidOperationException($"Opening did not verify current bytes with one authenticated GET (requests {server.Requests}, verified {migrated?.LastVerified is not null}, last sync {migrated?.LastSync is not null}).");
            webdav = migrated;
            // Unlocked with no entry selected: the shield artwork and guidance replace an empty heading.
            await WaitFor(() => model.Detail is null && EmptyDetail.Visibility == Visibility.Visible && EmptyDetailArt.Children.Count == 1,
                "unlocked empty entry pane");
            await Capture("02b-unlocked-no-entry-light");
            // Without a remembered WebDAV password the status bar offers "Sign in to WebDAV", which opens Current Vault Settings.
            var statusBefore = model.SyncStatus;
            model.SetStatus("WebDAV sign-in required · Local database available");
            await WaitFor(() => SignInWebDavButton.Visibility == Visibility.Visible, "WebDAV sign-in action");
            await Capture("02c-webdav-sign-in-action-light");
            InvokeControl(SignInWebDavButton);
            await WaitForScreen("Current Vault Settings");
            InvokeScreenButton("Close");
            await WaitFor(() => currentScreen is null, "Current Vault Settings closed");
            model.SetStatus(statusBefore);
            var edit = Execute(() => EditProfile(webdav));
            await WaitForScreen("Current Vault Settings");
            await Capture("03-vault-settings-light");
            await SelectSettingsCategory("Authentication");
            if (!VisibleElements(ScreenHost).OfType<Button>().Any(button => AutomationProperties.GetName(button) == "Change key file"))
                throw new InvalidOperationException("Authentication does not offer Change key file.");
            await Capture("03b-vault-authentication-light");
            await SelectSettingsCategory("Properties");
            await WaitFor(() => VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text == "WebDAV vault"), "WebDAV properties tab");
            await Capture("10-vault-properties-dark");
            await SelectSettingsCategory("Synchronization");
            if (VisibleElements(ScreenHost).OfType<CheckBox>().Any(box => (box.Content as string)?.Contains("periodically", StringComparison.Ordinal) == true))
                throw new InvalidOperationException("The per-vault periodic check switch remains.");
            RadioButton StorageOption(string name) =>
                VisibleElements(ScreenHost).OfType<RadioButton>().Single(option => AutomationProperties.GetName(option) == name);
            if (VisibleElements(ScreenHost).OfType<ComboBox>().Any(box => (string?)box.Header == "Storage"))
                throw new InvalidOperationException("Vault Settings still uses the storage drop-down.");
            if (StorageOption("WebDAV").IsChecked != true) throw new InvalidOperationException("The WebDAV option is not selected for a WebDAV vault.");
            StorageOption("Local").IsChecked = true;
            Shell.UpdateLayout();
            if (VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar => bar.Title == "WARNING"))
                throw new InvalidOperationException("The stored WebDAV password warning stays visible for Local storage.");
            StorageOption("WebDAV").IsChecked = true;
            Shell.UpdateLayout();
            await Task.Delay(100);
            VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = "replacement synthetic WebDAV credential";
            sessionSyncCredentials = new(webdav.Endpoint!, webdav.WebDavUser!, "old synthetic WebDAV credential", SyncMode.Intelligent);
            InvokeScreenButton("Save settings");
            await edit;
            if (sessionSyncCredentials is not null || isolated.ReadWebDavPassword(webdav) != "replacement synthetic WebDAV credential")
                throw new InvalidOperationException("WebDAV credential replacement did not retire the session credential.");

            Shell.RequestedTheme = ElementTheme.Dark;
            var settings = Execute(ApplicationSettings);
            await WaitForScreen("Settings");
            await SelectSettingsCategory("Appearance");
            VisibleElements(ScreenHost).OfType<ComboBox>().Single(box => (string?)box.Header == "Theme").SelectedIndex = 2;
            await SelectSettingsCategory("Security");
            VisibleElements(ScreenHost).OfType<NumberBox>().Single(box => (string?)box.Header == "Inactivity lock (minutes)").Value = 8;
            await Capture("04-application-settings-dark");
            await SelectSettingsCategory("Appearance");
            if (VisibleElements(ScreenHost).OfType<GridView>().Single(view => AutomationProperties.GetName(view) == "Title bar background").Items.Count != TitleBackdropNames.Length)
                throw new InvalidOperationException("Appearance does not offer the title bar backdrops.");
            if (VisibleElements(ScreenHost).OfType<GridView>().Single(view => AutomationProperties.GetName(view) == "Vault background").Items.Count != HomeBackgroundNames.Length)
                throw new InvalidOperationException("Appearance does not offer the locked screen backgrounds.");
            await Capture("04b-appearance-backdrops-dark");
            VisibleElements(ScreenHost).OfType<GridView>().Single(view => AutomationProperties.GetName(view) == "Vault background")
                .StartBringIntoView(new() { AnimationDesired = false, VerticalAlignmentRatio = 0 });
            await Task.Delay(300);
            await Capture("04c-appearance-locked-backgrounds-dark");
            await SelectSettingsCategory("Diagnostics");
            VisibleElements(ScreenHost).OfType<ComboBox>().Single(box => (string?)box.Header == "Logging level").SelectedIndex = 2;
            if (VaultDiagnostics.EffectiveLevel != DiagnosticLevel.Verbose || isolated.Preferences().Logging != DiagnosticLevel.Verbose)
                throw new InvalidOperationException("Diagnostics did not apply and persist the running logging level immediately.");
            await Capture("41-diagnostics-settings");
            // Copy runs in place: the status bar reports it and Application Settings stays open.
            InvokeScreenButton("Copy current session");
            await WaitFor(() => VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar => bar.IsOpen && bar.Title == "Copied to the clipboard"),
                "diagnostics copy status");
            if (currentScreen is null || !VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text == "Share with support"))
                throw new InvalidOperationException("Copying diagnostics left the Diagnostics settings.");
            await Task.Delay(300);
            await Capture("41b-diagnostics-copied");
            await ClearOwnedClipboard();
            InvokeScreenButton("Apply");
            // Apply saves and keeps Settings open.
            await WaitFor(() => VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar => bar.IsOpen && bar.Message == "Settings saved."), "settings applied in place");
            if (currentScreen is null || AutomationProperties.GetName(ScreenHost) != "Settings")
                throw new InvalidOperationException("Apply closed Settings.");
            InvokeScreenButton("Close");
            await settings;
            if (isolated.Preferences().InactivityMinutes != 8 || isolated.Preferences().Logging != DiagnosticLevel.Verbose)
                throw new InvalidOperationException("Settings did not apply to the isolated store.");
            var createKey = Path.Combine(folder, "synthetic-creation.key");
            await File.WriteAllBytesAsync(createKey, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var create = Execute(() => CreateVaultScreen(createKey));
            await WaitForScreen("Create Vault");
            await Capture("05-create-vault-dark");
            VisibleElements(ScreenHost).OfType<TextBox>().Single(box => (string?)box.Header == "Vault name").Text = "Demo created vault";
            VisibleElements(ScreenHost).OfType<CheckBox>().Single(box => ControlText(box) == "Remember this vault on this device").IsChecked = false;
            // Create Vault is a wizard: later steps open only through Next, which checks the current step.
            var stepList = VisibleElements(ScreenHost).OfType<ListView>().Single(list =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(list) == "Settings categories");
            if (stepList.Items.Cast<ListViewItem>().Skip(1).Any(item => item.IsEnabled))
                throw new InvalidOperationException("Create Vault opened later steps before the first was complete.");
            async Task NextStep(string expected)
            {
                InvokeScreenButton("Next");
                await WaitFor(() => (stepList.SelectedItem as ListViewItem)?.Content as string == expected, "Create Vault step " + expected);
                Shell.UpdateLayout();
            }
            await NextStep("Storage");
            var webDavChoice = VisibleElements(ScreenHost).OfType<RadioButton>().Single(choice => ControlText(choice) == "A WebDAV server");
            webDavChoice.IsChecked = true;
            Shell.UpdateLayout();
            var serverFile = VisibleElements(ScreenHost).OfType<TextBox>().SingleOrDefault(box => (string?)box.Header == "File name on the server");
            var serverFolder = VisibleElements(ScreenHost).OfType<TextBox>().SingleOrDefault(box => (string?)box.Header == "WebDAV folder URL");
            if (serverFile?.Text != "Demo created vault.kdbx" || serverFolder is null)
                throw new InvalidOperationException("Create Vault did not offer a WebDAV folder with the vault's own file name.");
            // A pasted file address keeps only its folder; the vault's file name stays.
            serverFolder.Text = "https://example.test/vaults/Other.kdbx";
            await WaitFor(() => serverFolder.Text == "https://example.test/vaults/", "pasted WebDAV address split");
            Shell.UpdateLayout();
            if (serverFolder.Text != "https://example.test/vaults/" || serverFile.Text != "Demo created vault.kdbx")
                throw new InvalidOperationException("A pasted WebDAV file address replaced the vault's file name.");
            await Capture("05b-create-vault-webdav-dark");
            VisibleElements(ScreenHost).OfType<RadioButton>().Single(choice => ControlText(choice) == "This computer").IsChecked = true;
            await NextStep("Authentication");
            InvokeScreenButton("Next");
            await Task.Delay(200);
            if ((stepList.SelectedItem as ListViewItem)?.Content as string != "Authentication" ||
                !VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar => bar.IsOpen && bar.Message == "Enter matching master passwords."))
                throw new InvalidOperationException("Next left the Authentication step without matching master passwords.");
            foreach (var box in VisibleElements(ScreenHost).OfType<PasswordBox>()) box.Password = "Synthetic created password";
            Shell.UpdateLayout();
            // The master password meter rates the typed password and confirms the match (UX-095-15).
            await WaitFor(() => VisibleElements(ScreenHost).OfType<Grid>().Any(grid => AutomationProperties.GetName(grid) == "Strength" &&
                    AutomationProperties.GetItemStatus(grid).Length > 0) &&
                VisibleElements(ScreenHost).OfType<TextBlock>().Any(text => text.Text == "The passwords match"), "master password strength and match");
            await Capture("05c-master-password-dark");
            await NextStep("Encryption");
            VisibleElements(ScreenHost).OfType<Expander>().Single(item => (string?)item.Header == "Advanced key derivation").IsExpanded = true;
            Shell.UpdateLayout();
            await Capture("06-encryption-options-dark");
            InvokeScreenButton("Create vault");
            await create;
            if (model.Active?.Name != "Demo created vault" ||
                (await model.Session.PropertiesAsync()).Settings != Sparta.Kdbx.KdbxSettings.Default)
                throw new InvalidOperationException("The packaged create form did not produce an authenticated vault with the approved defaults.");
            await OpenSavedProfile(isolated.FindByVaultPath(original.Path)!, password, null, true);
            await model.SelectEntry(entry);
            model.Report("", "");
            await Capture("07-entry-masked-dark");
            // Notes and custom fields are read-only in the entry view; they change only through Edit entry.
            if (!InlineNotes.IsReadOnly || VisibleElements(Shell).OfType<Button>().Any(button =>
                    Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) is "Edit field" or "Remove field" or "Add custom field"))
                throw new InvalidOperationException("The entry view allowed editing outside Edit entry.");
            await Execute(async () =>
            {
                await model.Session.UpdateNotesAsync(entry, model.Detail!.Notes, "Synthetic multiline note\nSecond line", shutdown.Token);
                await SaveAndRefresh("Notes saved");
            });
            await model.SelectEntry(entry);
            // The text box stores line breaks as carriage returns.
            await WaitFor(() => !busy && model.Detail?.Notes == "Synthetic multiline note\nSecond line" &&
                InlineNotes.Text.Replace("\r\n", "\n").Replace('\r', '\n') == "Synthetic multiline note\nSecond line", "notes shown after an edit");
            await WaitFor(() => !busy && BackgroundSyncIdle, "notes publication settled", attempts: 600);
            await Execute(RevealEntryPassword);
            if (PasswordValue.Visibility != Visibility.Visible || string.Concat(PasswordValue.Inlines
                .OfType<Microsoft.UI.Xaml.Documents.Run>().Select(run => run.Text)) != "Test secret")
                throw new InvalidOperationException("Explicit entry password reveal did not display the synthetic value.");
            await Capture("08-entry-revealed-dark");
            passwordRevealExpires = DateTimeOffset.UtcNow.AddMilliseconds(-1);
            await WaitFor(() => PasswordValue.Visibility == Visibility.Collapsed &&
                !PasswordValue.Inlines.OfType<Microsoft.UI.Xaml.Documents.Run>().Any(run => run.Text.Length > 0), "timed concealment");
            var details = model.Detail ?? throw new InvalidOperationException("Synthetic entry selection was lost.");
            await Execute(() => BeginEntryEditor(details));
            Shell.UpdateLayout();
            await WaitFor(() => VisibleElements(EntryEditorHost).OfType<PasswordBox>().Any(box => (string?)box.Header == "Password"),
                "masked password editor realized");
            var editPassword = VisibleElements(EntryEditorHost).OfType<PasswordBox>().Single(box => (string?)box.Header == "Password");
            if (editPassword.Password != "Test secret" || editPassword.PasswordRevealMode != PasswordRevealMode.Hidden)
                throw new InvalidOperationException("Existing password must be initialized in the masked editor.");
            var revealToggle = VisibleElements(EntryEditorHost).OfType<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>()
                .Single(button => Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == "Reveal password");
            revealToggle.IsChecked = true;
            await WaitFor(() => editPassword.PasswordRevealMode == PasswordRevealMode.Visible, "deliberate password reveal");
            await Capture("09-inline-editor-dark");
            // The synthetic 11-character password is a Password Health finding, shown above the editor's buttons.
            if (!VisibleElements(EntryEditorHost).OfType<CheckBox>().Any(box => (box.Content as string)?.StartsWith("Mark as reviewed", StringComparison.Ordinal) == true))
                throw new InvalidOperationException("Edit Entry does not show the entry's Password Health finding.");
            var policyBefore = isolated.Preferences();
            InvokeControl(VisibleElements(EntryEditorHost).OfType<Button>().Single(button =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == "Password generator options"));
            await WaitFor(() => activeDialog?.Title as string == "Generate Password" &&
                VisibleElements(activeDialog).OfType<Button>().Any(b => ControlText(b) == "Use Password"), "contextual generator");
            await Capture("19-contextual-generator");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(b => AutomationProperties.GetName(b) == "Generate another"));
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(b => ControlText(b) == "Use Password"));
            await WaitFor(() => currentScreen is null && !busy, "return to draft");
            if (VisibleElements(EntryEditorHost).OfType<PasswordBox>().All(box => box.Password.Length == 0) ||
                isolated.Preferences() != policyBefore) throw new InvalidOperationException("Contextual generator did not preserve defaults.");
            var beforeDraftHash = await model.Session.LocalEncryptedHashAsync();
            Button EditorButton(string name) => VisibleElements(EntryEditorHost).OfType<Button>().First(button =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == name || ControlText(button) == name);
            // 1.1.8: "+" is a menu of field types; choosing Protected text opens the field's editor directly.
            await Execute(() => addCustomFieldEditor!(CustomFieldKind.ProtectedText));
            Shell.UpdateLayout();
            await WaitFor(() => activeDialog is null && VisibleElements(EntryEditorHost).OfType<TextBox>().Any(box => (string?)box.Header == "Field name"),
                "inline custom field form");
            VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Field name").Text = "Discarded synthetic field";
            InvokeControl(EditorButton("Generate new value"));
            await WaitFor(() => !busy, "return to the custom field form");
            if (VisibleElements(EntryEditorHost).OfType<PasswordBox>().Single(box => (string?)box.Header == "Value").Password.Length < 8)
                throw new InvalidOperationException("The generator did not fill the protected custom field value.");
            VisibleElements(EntryEditorHost).OfType<Button>().Single(button => ControlText(button) == "Remove field")
                .StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false });
            await Task.Delay(300);
            await Capture("42-custom-field-inline");
            InvokeControl(EditorButton("Remove field"));
            await WaitFor(() => !VisibleElements(EntryEditorHost).OfType<TextBox>().Any(box => (string?)box.Header == "Field name") && !busy,
                "resume draft after field cancellation");
            if (!model.IsEditingEntry || editPassword.Password.Length == 0 ||
                await model.Session.LocalEncryptedHashAsync() != beforeDraftHash)
                throw new InvalidOperationException("Cancelling the contextual field modified the confirmed ciphertext or cleared the entry draft.");
            InvokeControl(VisibleElements(EntryEditorHost).OfType<Button>().Single(button => ControlText(button) == "Cancel"));
            await WaitFor(() => !model.IsEditingEntry && EntryEditorHost.Content is null, "inline editor cancellation");

            await Display(() => RecoveryWorkspace(), "Recovery Center", "11-recovery-center-dark");

            // D-095-11: change the master password through Vault Settings, publish it, check the server copy, change it back.
            static bool OpensWith(byte[] bytes, string secret)
            {
                try
                {
                    using var key = Sparta.Kdbx.KdbxKey.Create(secret);
                    using var opened = Sparta.Kdbx.KdbxFile.Open(bytes, key, default);
                    return true;
                }
                catch (Sparta.Kdbx.KdbxAuthenticationException) { return false; }
            }
            async Task ChangeThroughSettings(string from, string to, string? capture)
            {
                await WaitFor(() => !busy && BackgroundSyncIdle, "idle before the master password change", attempts: 600);
                var settings = Execute(() => EditProfile(profile!));
                await WaitForScreen("Current Vault Settings");
                await SelectSettingsCategory("Authentication");
                var change = VisibleElements(ScreenHost).OfType<Button>()
                    .Single(button => Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == "Change master password");
                if (!change.IsEnabled) throw new InvalidOperationException("Change master password is unavailable for the open vault.");
                InvokeControl(change);
                await settings;
                await WaitForScreen("Change master password");
                var boxes = VisibleElements(ScreenHost).OfType<PasswordBox>().ToList();
                boxes.Single(box => (string?)box.Header == "Current master password").Password = from;
                boxes.Single(box => (string?)box.Header == "New master password").Password = to;
                boxes.Single(box => (string?)box.Header == "Confirm new master password").Password = to + "x";
                InvokeScreenButton("Change password");
                await Task.Delay(200);
                if (!VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar => bar.IsOpen && bar.Message == "Enter matching new master passwords."))
                    throw new InvalidOperationException("Change master password accepted mismatched new passwords.");
                boxes.Single(box => (string?)box.Header == "Confirm new master password").Password = to;
                if (capture is not null) await Capture(capture);
                model.Report("", "");
                InvokeScreenButton("Change password");
                await WaitFor(() => !busy && currentScreen is null && BackgroundSyncIdle &&
                    model.StatusTitle is "Master password changed" or "Master password changed on this computer" or "Master password not changed",
                    "master password change finished", attempts: 900);
                if (model.StatusTitle != "Master password changed" || !OpensWith(server.Bytes, to) || OpensWith(server.Bytes, from))
                    throw new InvalidOperationException($"The master password change did not reach WebDAV ({model.StatusTitle}, {model.SyncStatus}).");
            }
            await ChangeThroughSettings(password, "Synthetic changed master password", "54-change-master-password");
            await ChangeThroughSettings("Synthetic changed master password", password, null);
            model.Report("", "");
            var about = Execute(ShowAbout);
            await WaitFor(() => activeDialog is not null && AutomationProperties.GetName(activeDialog) == "About Sparta Vault", "About dialog");
            await Task.Delay(800); // the dialog fades in
            var aboutText = string.Join("\n", VisibleElements(activeDialog!).OfType<TextBlock>().Select(text => text.Text));
            if (!aboutText.Contains("SPARTA VAULT", StringComparison.Ordinal) || !aboutText.Contains($"Version: {ReleaseVersion}", StringComparison.Ordinal) ||
                !aboutText.Contains("Build: ", StringComparison.Ordinal) ||
                VisibleElements(activeDialog!).OfType<HyperlinkButton>().Count() != 9)
                throw new InvalidOperationException("About does not show the approved content.");
            await Capture("12-about-092-dark");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(b => ControlText(b) == "Close"));
            await about;
            await Display(ShowDiagnostics, "Diagnostics", "13-diagnostics-dark");
            var generatorDialog = Execute(ShowPasswordGenerator);
            await WaitFor(() => activeDialog?.Title as string == "Quick Generator" &&
                VisibleElements(activeDialog).OfType<RadioButtons>().Any(), "Quick Generator");
            var generatorType = VisibleElements(activeDialog!).OfType<RadioButtons>().Single(item => AutomationProperties.GetName(item) == "Password type");
            generatorType.SelectedIndex = 1;
            Shell.UpdateLayout();
            await Task.Delay(100);
            VisibleElements(activeDialog!).OfType<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>()
                .Single(b => AutomationProperties.GetName(b) == "Reveal password").IsChecked = true;
            await Task.Delay(100);
            var phrase = VisibleElements(activeDialog!).OfType<PasswordBox>().Single(box => (string?)box.Header == "Generated value").Password;
            if (phrase.Split(PasswordTools.Separators.ToCharArray()).Length != 6)
                throw new InvalidOperationException("Quick Generator did not produce a six-word passphrase.");
            await Capture("16-password-generator-dark");
            if (VisibleElements(activeDialog!).OfType<Button>().Any(b => AutomationProperties.GetName(b) == "Restore defaults"))
                throw new InvalidOperationException("Quick Generator offers Restore defaults.");
            activeDialog!.Hide();
            await generatorDialog;
            if (isolated.Preferences().GeneratorPolicy?.Style == PasswordStyle.Words)
                throw new InvalidOperationException("Quick Generator changed the password defaults.");
            await Display(ShowSecurityAssessment, "Password Health", "17-security-assessment-dark");
            await model.SelectEntry(entry);
            var history = Execute(ShowEntryHistory);
            await WaitFor(() => activeDialog?.Title as string == "Entry History", "history comparison");
            await Task.Delay(300);
            // The comparison is a table: "Current" appears once, as a column heading, not on every field.
            if (VisibleElements(activeDialog!).OfType<TextBlock>().Count(text => text.Text is "Current" or "This version") != 1)
                throw new InvalidOperationException("Entry History does not show one Field / Revision / Current header row.");
            await Capture("18-entry-history-dark");
            activeDialog!.Hide();
            await history;
            await ResizeWorkspaceForCheck(660);
            Shell.RequestedTheme = ElementTheme.Light;
            await Display(ApplicationSettings, "Settings", "14-settings-narrow-light");
            await Capture("15-workspace-narrow-light");
            await ResizeWorkspaceForCheck(1120);

            var editSettings = Execute(ApplicationSettings);
            await WaitForScreen("Settings");
            await SelectSettingsCategory("Synchronization");
            if (!VisibleElements(ScreenHost).OfType<TextBlock>().Any(text =>
                text.Text.Contains("between the final remote check", StringComparison.Ordinal)))
                throw new InvalidOperationException("Settings did not disclose the optimistic publication race.");
            if (VisibleElements(ScreenHost).OfType<CheckBox>().Any())
                throw new InvalidOperationException("Settings > Synchronization still has an on/off switch.");
            await Capture("48-r3-application-publication-policy");
            // Recovery copies moved to Recovery Center (D-095-10): Application Settings no longer duplicates it.
            if (VisibleElements(ScreenHost).OfType<ListView>().Single(view => AutomationProperties.GetName(view) == "Settings categories")
                    .Items.OfType<ListViewItem>().Any(item => ControlText(item) == "Recovery copies"))
                throw new InvalidOperationException("Application Settings still has a Recovery copies tab.");
            await SelectSettingsCategory("Synchronization");
            await SelectSettingsCategory(CurrentVaultLabel);
            await WaitForScreen("Current Vault Settings");
            await SelectSettingsCategory("Synchronization");
            if (VisibleElements(ScreenHost).OfType<CheckBox>().Any(control =>
                    (control.Content as string)?.Contains("optimistic", StringComparison.OrdinalIgnoreCase) == true))
                throw new InvalidOperationException("An obsolete publication-consent control remains in Vault Settings.");
            await Capture("30-vault-synchronization-settings");
            InvokeScreenButton("Save settings");
            await editSettings;
            if (activeDialog is not null || currentScreen is not null || !model.IsUnlocked)
                throw new InvalidOperationException("Saving Vault Settings opened a modal dialog or lost the open vault.");
            var removal = Execute(() => ConfirmRemoveVault(local));
            await WaitFor(() => activeDialog is not null, "remove confirmation");
            await WaitFor(() => VisibleElements(activeDialog!).OfType<Button>().Any(button => ControlText(button) == "Remove from list"),
                "remove confirmation action");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(button => ControlText(button) == "Remove from list"));
            await removal;
            var reopenedHash = System.Security.Cryptography.SHA256.HashData(await File.ReadAllBytesAsync(original.Path));
            if (isolated.FindByVaultPath(localFile) is not null || !File.Exists(localFile) ||
                !originalHash.SequenceEqual(reopenedHash))
                throw new InvalidOperationException("Profile actions changed an unrelated encrypted database or retained a removed profile.");

            await ExerciseOpeningRefresh(folder, webdav, password, server, Capture);
            await OpenSavedProfile(profileStore.FindByVaultPath(webdav.VaultPath)!, password, null, true);
            await model.SelectEntry(entry);
            Button InlineButton(string name) => VisibleElements(EntryEditorHost).OfType<Button>().First(button =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == name || ControlText(button) == name);
            async Task FieldForm(Func<Task> open)
            {
                await Execute(() => BeginEntryEditor(model.Detail));
                Shell.UpdateLayout();
                await open();
                Shell.UpdateLayout();
                await WaitFor(() => VisibleElements(EntryEditorHost).OfType<TextBox>().Any(box => (string?)box.Header == "Field name"), "inline field form");
            }
            async Task SaveEntry(string? apply)
            {
                if (apply is not null) InvokeControl(InlineButton(apply));
                InvokeControl(InlineButton("Save Changes"));
                await WaitFor(() => !model.IsEditingEntry && !busy, "entry saved with its custom field");
                await model.SelectEntry(entry);
            }
            async Task AddField(string field, string value, bool protect)
            {
                await FieldForm(() => Execute(() => addCustomFieldEditor!(protect ? CustomFieldKind.ProtectedText : CustomFieldKind.Text)));
                var form = VisibleElements(EntryEditorHost).ToArray();
                form.OfType<TextBox>().Single(box => (string?)box.Header == "Field name").Text = field;
                form.OfType<CheckBox>().Single(box => ControlText(box) == "Protect value").IsChecked = protect;
                Shell.UpdateLayout();
                if (protect) VisibleElements(EntryEditorHost).OfType<PasswordBox>().Single(box => (string?)box.Header == "Value").Password = value;
                else VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Value").Text = value;
                // 1.1.8: a new field has no Add step; Save Changes writes it with the entry.
                await SaveEntry(null);
            }
            // UX-095-20: saving an entry with a website reaches the icon step after the editor has cleared its draft. With
            // website icons off (the isolated default) nothing is fetched and the save says how to turn them on.
            var websiteBefore = model.Detail!.Summary.Website;
            await Execute(() => BeginEntryEditor(model.Detail));
            Shell.UpdateLayout();
            VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Website").Text = "www.example.com";
            InvokeControl(InlineButton("Save Changes"));
            await WaitFor(() => !model.IsEditingEntry && model.StatusTitle == "Website icons are off", "website icon step after save");
            await Execute(() => BeginEntryEditor(model.Detail));
            Shell.UpdateLayout();
            VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Website").Text = websiteBefore;
            InvokeControl(InlineButton("Save Changes"));
            await WaitFor(() => !model.IsEditingEntry && !busy, "website restored");
            await model.SelectEntry(entry);            await AddField("Account tier", "Demo standard", false);
            await AddField("Support PIN", "Sample only", true);
            await FieldForm(async () =>
            {
                InvokeControl(InlineButton("Edit Account tier"));
                await WaitFor(() => !busy, "existing field value read");
            });
            if (VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Value").Text != "Demo standard")
                throw new InvalidOperationException("Editing did not load the stored custom field.");
            VisibleElements(EntryEditorHost).OfType<CheckBox>().Single(box => ControlText(box) == "Protect value").IsChecked = true;
            VisibleElements(EntryEditorHost).OfType<TextBox>().Single(box => (string?)box.Header == "Field name").Text = "Private account tier";
            await SaveEntry("Apply");
            await RequestLock();
            // With no vault unlocked, Recovery Center lists the remembered WebDAV vault and its local copies (at most five).
            {
                var locked = Execute(RecoveryCenter);
                await WaitForScreen("Recovery Center");
                var copies = VisibleElements(ScreenHost).OfType<ListView>().Single(view => AutomationProperties.GetName(view) == "Recovery copies");
                var rows = copies.Items.OfType<ListViewItem>().Select(AutomationProperties.GetName).ToList();
                if (rows.Count is < 2 or > 6 || rows[0] != "Demo WebDAV vault, Download the current WebDAV copy")
                    throw new InvalidOperationException($"Locked Recovery Center did not list the WebDAV vault's copies ({rows.Count}).");
                await Capture("52b-recovery-center-locked-copies");
                InvokeScreenButton("Close");
                await locked;
            }
            await OpenSavedProfile(profileStore.FindByVaultPath(webdav.VaultPath)!, password, null, true, localOnly: true);
            await model.SelectEntry(entry);
            if (!model.Fields.Any(f => f.Name == "Private account tier" && f.Protected && f.Text is null) ||
                model.Fields.Any(f => f.Name == "Account tier") ||
                await model.Session.RevealCustomFieldAsync(entry, "Private account tier") != "Demo standard" ||
                !model.Fields.Any(f => f.Name == "Support PIN" && f.Protected && f.Text is null))
                throw new InvalidOperationException("Field details or protection lost on reopening.");
            Shell.UpdateLayout();
            await WaitFor(() => VisibleElements(Shell).OfType<TextBlock>().Any(t => t.Text == "Support PIN"),
                "rendered protected field");
            VisibleElements(Shell).OfType<TextBlock>().First(t => t.Text == "Support PIN").StartBringIntoView();
            await Task.Delay(200);
            await Capture("22-custom-field-details");
            async Task InspectDialog(Action openDialog, string title, string shot)
            {
                openDialog();
                await WaitFor(() => activeDialog?.Title as string == title, title);
                await Capture(shot);
                activeDialog!.Hide();
                await WaitFor(() => activeDialog is null && !busy, "dialog dismissal");
            }
            await InspectDialog(() => LargeType(this, new RoutedEventArgs()), "Password in large type", "31-large-type-synthetic");
            await InspectDialog(() => ViewAttachment(this, new RoutedEventArgs()), "renamed.txt", "32-attachment-preview");
            CollectionList.SelectedIndex = 1;
            await WaitFor(() => !busy, "favorites");
            await Capture("34-favorites");
            CollectionList.SelectedIndex = 0;
            await WaitFor(() => !busy, "all entries");
            await model.SelectEntry(entry);
            await OpenSavedProfile(profileStore.FindByVaultPath(webdav.VaultPath)!, password, null, true);
            await model.SelectEntry(entry);
            var deletion = Execute(() => RemoveEntry(entry));
            await WaitFor(() => activeDialog?.Title as string == "Remove entry", "entry removal prompt");
            await Capture("35-entry-removal");
            activeDialog!.Hide();
            await deletion;
            await Execute(() => BeginEntryEditor(null));
            Shell.UpdateLayout();
            var template = VisibleElements(EntryEditorHost).OfType<ComboBox>().Single(b => (string?)b.Header == "Entry template");
            template.SelectedIndex = 2;
            await Capture("36-template-editor");
            EndEntryEditor();
            // Settings > Password Settings shows the options inline; Words switches to passphrases.
            var defaultsPage = Execute(ApplicationSettings);
            await WaitForScreen("Settings");
            // Settings keeps one size whatever the section; Restore defaults appears beside Close only for Password Settings.
            Border SettingsCard() => (Border)((Grid)ScreenHost.Content).Children[0];
            bool RestoreShown() => VisibleElements(ScreenHost).OfType<Button>().Any(b => AutomationProperties.GetName(b) == "Restore defaults");
            await SelectSettingsCategory("Security");
            var securitySize = (SettingsCard().ActualWidth, SettingsCard().ActualHeight);
            if (RestoreShown()) throw new InvalidOperationException("Restore defaults shows outside Password Settings.");
            await SelectSettingsCategory("Password Settings");
            await Task.Delay(100);
            if ((SettingsCard().ActualWidth, SettingsCard().ActualHeight) != securitySize)
                throw new InvalidOperationException("The Settings pop-up changed size between sections.");
            if (!RestoreShown()) throw new InvalidOperationException("Restore defaults is not beside Close and Apply in Password Settings.");
            if (!VisibleElements(ScreenHost).OfType<Grid>().Any(grid => AutomationProperties.GetName(grid) == "Strength"))
                throw new InvalidOperationException("Password Settings has no strength meter.");
            var passwordType = VisibleElements(ScreenHost).OfType<RadioButtons>().Single(item => AutomationProperties.GetName(item) == "Password type");
            passwordType.SelectedIndex = 1;
            Shell.UpdateLayout();
            await Task.Delay(100);
            if (!VisibleElements(ScreenHost).OfType<NumberBox>().Any(box => (string?)box.Header == "Number of words"))
                throw new InvalidOperationException("Password Settings did not show the passphrase options.");
            await Capture("23-password-defaults");
            InvokeScreenButton("Close");
            await defaultsPage;
            if (preferences.GeneratorPolicy?.Style == PasswordStyle.Words)
                throw new InvalidOperationException("Closing Settings without Apply changed the password defaults.");
            var keyPath = Path.Combine(folder, "demo.key");
            await File.WriteAllBytesAsync(keyPath, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var keyVault = Path.Combine(folder, "keyed.kdbx");
            await using (var creator = new VaultSession())
                await creator.CreateAsync(keyVault, "Demo keyed vault", password, keyPath);
            isolated.Save(new(Guid.NewGuid(), "Demo keyed vault", keyVault, null, null, KeyFilePath: keyPath));
            profileStore = new ProfileStore(Path.Combine(folder, "packaged-ux-settings.json"));
            var keyOpen = Execute(async () => { await UnlockProfile(profileStore.FindByVaultPath(keyVault)!); });
            await WaitForScreen("Unlock Vault");
            await Capture("24-key-file-unlock");
            VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = password;
            InvokeScreenButton("Unlock");
            await keyOpen;
            if (model.Active?.Path != keyVault) throw new InvalidOperationException("Remembered key failed after reloading profiles.");
            // D-095-12: change the key file through Current Vault Settings, generating a new file under an edited name.
            {
                var priorPreferences = preferences;
                preferences = preferences with { KeyFileFolder = folder };
                var keyedSettings = Execute(() => EditProfile(profileStore.FindByVaultPath(keyVault)!));
                await WaitForScreen("Current Vault Settings");
                await SelectSettingsCategory("Authentication");
                var changeKey = VisibleElements(ScreenHost).OfType<Button>().Single(button => AutomationProperties.GetName(button) == "Change key file");
                if (!changeKey.IsEnabled) throw new InvalidOperationException("Change key file is unavailable for the open keyed vault.");
                InvokeControl(changeKey);
                await keyedSettings;
                await WaitForScreen("Change key file");
                VisibleElements(ScreenHost).OfType<PasswordBox>().Single(box => (string?)box.Header == "Current master password").Password = password;
                var keyName = VisibleElements(ScreenHost).OfType<TextBox>().Single(box => (string?)box.Header == "Key file name");
                if (!keyName.Text.StartsWith("Demo keyed vault key ", StringComparison.Ordinal) || !keyName.Text.EndsWith(".key", StringComparison.Ordinal))
                    throw new InvalidOperationException("Change key file did not suggest a name from the vault.");
                keyName.Text = "Renamed demo key.key";
                await Capture("55-change-key-file");
                model.Report("", "");
                InvokeScreenButton("Change key file");
                await WaitFor(() => !busy && currentScreen is null && model.StatusTitle is "Key file changed" or "Key file not changed",
                    "key file change finished", attempts: 600);
                preferences = priorPreferences;
                var renamedKey = Path.Combine(folder, "Renamed demo key.key");
                if (model.StatusTitle != "Key file changed" || new FileInfo(renamedKey).Length != 32 ||
                    profileStore.FindByVaultPath(keyVault)?.KeyFilePath != renamedKey)
                    throw new InvalidOperationException($"The key file change did not complete ({model.StatusTitle}).");
                await using (var probe = new VaultSession())
                {
                    try
                    {
                        await probe.OpenAsync(keyVault, password, keyPath);
                        throw new InvalidOperationException("The previous key file still opens the vault.");
                    }
                    catch (VaultOperationException) { }
                }
                keyPath = renamedKey;
            }
            await RequestLock();
            var savedKeyProfile = profileStore.FindByVaultPath(keyVault)!;
            await model.Session.EnrollManagedKeyAsync(profileStore, savedKeyProfile, managedKeys, keyPath, password, true);
            var managedOpening = Execute(async () => { await UnlockProfile(savedKeyProfile); });
            await WaitForScreen("Unlock Vault");
            for (var failure = 1; failure <= 3; failure++)
            {
                var box = VisibleElements(ScreenHost).OfType<PasswordBox>().Single();
                box.Password = "Incorrect synthetic master password";
                InvokeScreenButton("Unlock");
                var expected = failure switch
                {
                    2 => "One attempt remains",
                    3 => "Select your original key file",
                    _ => "Vault unlock failed"
                };
                await WaitFor(() => VisibleElements(ScreenHost).OfType<InfoBar>().Any(bar =>
                    bar.IsOpen && bar.Message.Contains(expected, StringComparison.Ordinal)), "managed authentication refusal");
                if (failure == 2) await Capture("37-managed-second-failure");
                if (failure == 3) await Capture("38-managed-key-recovery");
            }
            if (model.Active is not null || managedKeys.Status(savedKeyProfile.Id) is not { Configured: false, OriginalRequired: true })
                throw new InvalidOperationException("Three failures must retire the managed key while retaining the unlock screen.");
            InvokeScreenButton("Back");
            await managedOpening;
            await model.Session.OpenProfileAsync(profileStore, savedKeyProfile, managedKeys, password, keyPath, true, false);
            managedKeys.OriginalAuthenticated(savedKeyProfile.Id);
            await model.Session.LockAsync();
            profileStore.Save(savedKeyProfile with { Endpoint = "https://example.test/restart.kdbx", WebDavUser = "demo" }, "synthetic transport");
            var childInfo = new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
            childInfo.ArgumentList.Add("--ui-check");
            childInfo.ArgumentList.Add("--check-reopened-fixture");
            childInfo.ArgumentList.Add(folder);
            using (var child = System.Diagnostics.Process.Start(childInfo)!)
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                try { await child.WaitForExitAsync(deadline.Token); }
                catch (OperationCanceledException) { child.Kill(entireProcessTree: true); throw; }
                if (child.ExitCode != 0) throw new InvalidOperationException("New process failed to reopen remembered composite vault.");
            }
            await ResizeWorkspaceForCheck(1540);
            await OpenSavedProfile(profileStore.FindByVaultPath(webdav.VaultPath)!, password, null, true, localOnly: true);
            await model.SelectEntry(entry);
            await Capture("25-wide-workspace");
            if (AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter presenter)
            {
                presenter.Maximize();
                await Task.Delay(300);
                await Capture("29-maximized-workspace");
                presenter.Restore();
                await Task.Delay(200);
            }
            await ResizeWorkspaceForCheck(1120);
            await CheckAutomaticSync(folder, password, Capture);
            await CheckFirstUpload(folder, password, Capture);
            await OpenSavedProfile(profileStore.FindByVaultPath(webdav.VaultPath)!, password, null, true);
            await File.AppendAllTextAsync(log, "release_ux_open_cancel_unlock_credential_replacement_reveal_timeout_draft_cancel_remove_ok\n");
        }
        finally
        {
            RetirePasswordReveal();
            openingTransport = null;
            profileStore = realStore;
            preferences = originalPreferences;
            Shell.RequestedTheme = originalTheme;
        }
    }

    // An InfoBar's own close button is also named "Close"; screen buttons never sit inside an InfoBar's template.
    private void InvokeScreenButton(string name) =>
        InvokeControl(VisibleElements(ScreenHost).OfType<Button>().Where(button => !InsideInfoBar(button)).Single(button =>
            ControlText(button) == name ||
            button.Content is not string && Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == name));

    private static bool InsideInfoBar(DependencyObject element)
    {
        for (var parent = VisualTreeHelper.GetParent(element); parent is not null; parent = VisualTreeHelper.GetParent(parent))
            if (parent is InfoBar) return true;
        return false;
    }

    private static void InvokeControl(Button button)
    {
        var peer = new ButtonAutomationPeer(button);
        if (peer.GetPattern(PatternInterface.Invoke) is not IInvokeProvider invoke || !button.IsEnabled)
            throw new InvalidOperationException("Packaged workflow button cannot be invoked.");
        invoke.Invoke();
    }

    private static IEnumerable<DependencyObject> VisibleElements(DependencyObject root)
    {
        if (root is UIElement { Visibility: Visibility.Collapsed }) yield break;
        yield return root;
        for (var child = 0; child < VisualTreeHelper.GetChildrenCount(root); child++)
            foreach (var item in VisibleElements(VisualTreeHelper.GetChild(root, child))) yield return item;
    }
}
