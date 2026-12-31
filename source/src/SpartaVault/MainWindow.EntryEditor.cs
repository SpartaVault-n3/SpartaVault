using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: the entry editor (fields, templates, custom fields, saving) and the entry context menu.
public sealed partial class MainWindow
{
    private Action? clearEntryDraft;

    private async void AddEntry(object sender, RoutedEventArgs args)
    {
        if (model.CanSaveVault) await Execute(() => BeginEntryEditor(null));
    }

    private async void Edit(object sender, RoutedEventArgs args)
    {
        if (!model.IsEditingEntry && model.Detail is { } current)
            await Execute(() => BeginEntryEditor(current));
    }

    /// <summary>
    /// Builds the editor for a new or existing entry in place of the entry view. The entry's revision is noted first,
    /// so a change arriving from the server while the draft is open is noticed on Save. After every wait the method
    /// checks that the same vault is still open and not locking. Secrets shown in the draft are cleared when it closes.
    /// </summary>
    private async Task BeginEntryEditor(EntryDetails? current)
    {
        if (model.Active is not { CanEdit: true } active || current is { InRecycleBin: true } or { Summary.Archived: true } || model.IsEditingEntry) return;
        RetirePasswordReveal();
        var groups = (await model.Session.GroupsAsync(shutdown.Token)).Where(group => !group.InRecycleBin && !group.IsRecycleBin).ToArray();
        var original = current?.Summary;
        var draftBase = original is null ? null : await model.Session.EntryRevisionStampAsync(original.Id, shutdown.Token);
        var stored = original is null ? [] : await model.Session.TemplateValuesAsync(original.Id, shutdown.Token);
        if (lockRequested || model.Active != active) return;
        // Protected template values load like the password, so they can be revealed and copied while editing.
        var storedSecrets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var value in stored.Where(value => value.Protected))
            storedSecrets[value.Name] = await model.Session.RevealCustomFieldAsync(original!.Id, value.Name, shutdown.Token);
        if (lockRequested || model.Active != active) return;
        var draftReveals = new List<ToggleButton>();

        var group = new ComboBox { Header = "Group", ItemsSource = groups, DisplayMemberPath = "Name" };
        group.SelectedItem = groups.FirstOrDefault(g => g.Id == (original?.GroupId ?? model.Group ?? active.RootGroup)) ?? groups.FirstOrDefault();
        var title = new TextBox { Header = "Title", Text = original?.Title ?? "" };
        var username = new TextBox { Header = "Username", Text = original?.UserName ?? "" };
        var originalPassword = original is not null && current?.HasPassword == true
            ? await model.Session.RevealPasswordAsync(original.Id, shutdown.Token) : "";
        if (lockRequested || model.Active != active) return;
        var password = new PasswordBox { Header = "Password", Password = originalPassword,
            FontFamily = SecretTypeface, PasswordRevealMode = PasswordRevealMode.Hidden };
        var revealedPassword = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var replacementReveal = IconToggle("\uE7B3", "Reveal password");
        replacementReveal.Checked += (_, _) =>
        {
            password.PasswordRevealMode = PasswordRevealMode.Visible;
            Relabel(replacementReveal, "\uED1A", "Hide password");
            RenderSecret(revealedPassword, password.Password);
            revealedPassword.Visibility = Visibility.Visible;
            ArmPasswordReveal();
        };
        replacementReveal.Unchecked += (_, _) =>
        {
            password.PasswordRevealMode = PasswordRevealMode.Hidden;
            Relabel(replacementReveal, "\uE7B3", "Reveal password");
            revealedPassword.Inlines.Clear();
            revealedPassword.Visibility = Visibility.Collapsed;
        };
        password.PasswordChanged += (_, _) =>
        {
            if (replacementReveal.IsChecked == true) RenderSecret(revealedPassword, password.Password);
        };

        var site = new TextBox { Header = "Website", Text = original?.Website ?? "" };
        // 1.1.6: tags as editable chips, with the vault's tags suggested and new tags created as typed.
        var tags = new TagEditor(original?.Tags, () => model.Session.TagsAsync(shutdown.Token));
        // 1.1 pilot report: only the first line of a multi-line note reached Edit entry. A TextBox that does not accept returns
        // keeps only the first line of the text it is given, and the initializer set Text before AcceptsReturn. Text is now set
        // after AcceptsReturn; the box also wraps and scrolls like the entry view's Notes.
        var notes = new TextBox { Header = "Notes", AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 115, MaxHeight = 300 };
        notes.Text = current?.Notes ?? "";
        ScrollViewer.SetVerticalScrollBarVisibility(notes, ScrollBarVisibility.Auto);
        // 1.1.4 (Product Owner request): the shuffle icon always means "generate another password". Here it puts a new
        // password, from the defaults in Settings > Password Settings (password or passphrase), straight into the field:
        // not copied, not saved, other unsaved changes kept. 1.1.6 (Product Owner, superseding the 1.1.4 masking rule): it
        // keeps the field's Reveal/Hide state, so a revealed field shows each new password at once (the coloured preview and
        // the strength meter follow PasswordChanged) and a hidden one stays masked; the reveal timeout and locking still hide
        // it. The gear opens the generator with all its options, unchanged.
        // If the defaults cannot produce a password, or the generator is cancelled, the draft password stays as it was.
        var generate = IconButton("\uE8B1", "Generate new password");
        var generatorOptions = IconButton("\uE713", "Password generator options");
        var copyPassword = IconButton("\uE8C8", "Copy password");
        copyPassword.Click += (_, _) => { if (password.Password.Length > 0) CopySecret(password.Password); };
        generate.Click += (_, _) =>
        {
            if (lockRequested || closing || model.Active != active || !model.IsEditingEntry) return;
            try
            {
                password.Password = PasswordTools.Generate(DefaultPasswordOptions());
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or InvalidDataException)
            {
                model.Report("No password generated", "The defaults in Settings > Password Settings cannot make a password: " +
                    error.Message + " The password was not changed.", InfoBarSeverity.Warning);
            }
        };
        generatorOptions.Click += async (_, _) => await Execute(async () =>
        {
            var draft = clearEntryDraft;
            if (await PasswordPolicyScreen(editing: true) is { } generated && !lockRequested && clearEntryDraft == draft)
            {
                replacementReveal.IsChecked = false;
                password.Password = generated;
            }
        });

        var choices = new[]
        {
            (EntryTemplate.Login, "Login", "\uE77B"), (EntryTemplate.SecureNote, "Secure Note", "\uE70B"),
            (EntryTemplate.CreditCard, "Credit Card", "\uE8C7"), (EntryTemplate.Identity, "Identity", "\uE779"),
            (EntryTemplate.SoftwareLicense, "Software License", "\uE74C"), (EntryTemplate.ServerCredentials, "Server Credentials", "\uE968")
        };
        // The template only shapes a new entry; an existing entry keeps its template and the choice is not offered.
        var template = new ComboBox
        {
            Header = "Entry template", MinWidth = 260,
            ItemsSource = choices.Select(choice => new TemplateChoice(choice.Item3, choice.Item2)).ToArray(),
            ItemTemplate = (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
                "<DataTemplate xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\"><StackPanel Orientation=\"Horizontal\" Spacing=\"10\">" +
                "<FontIcon Glyph=\"{Binding Glyph}\" FontSize=\"16\"/><TextBlock Text=\"{Binding Name}\" VerticalAlignment=\"Center\"/></StackPanel></DataTemplate>"),
            SelectedIndex = Array.FindIndex(choices, choice => choice.Item1 == (current?.Template ?? EntryTemplate.Login)),
            Visibility = current is null ? Visibility.Visible : Visibility.Collapsed
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(template, "Entry template");
        var standard = Panel();
        foreach (var element in new FrameworkElement[] { username, WithActions(password, replacementReveal, copyPassword, generate, generatorOptions), revealedPassword,
                     EntryPasswordStrength(password, "Password"), site })
            standard.Children.Add(element);
        var custom = Panel();
        var controls = new Dictionary<string, Control>(StringComparer.Ordinal);
        var rows = new Dictionary<string, FrameworkElement>(StringComparer.Ordinal);
        void RenderTemplate()
        {
            if (template.SelectedIndex < 0) return;
            var selected = choices[template.SelectedIndex].Item1;
            standard.Visibility = selected is EntryTemplate.Login or EntryTemplate.ServerCredentials ? Visibility.Visible : Visibility.Collapsed;
            if (standard.Visibility == Visibility.Collapsed) replacementReveal.IsChecked = false;
            custom.Children.Clear();
            foreach (var field in EntryTemplates.For(selected))
            {
                if (!rows.TryGetValue(field.Name, out var row))
                {
                    var prior = stored.FirstOrDefault(value => value.Name == field.Name);
                    if (field.Protected || prior?.Protected == true)
                    {
                        var secret = new PasswordBox { Header = field.Name, MaxLength = Math.Max(4096, storedSecrets.GetValueOrDefault(field.Name)?.Length ?? 0),
                            Password = storedSecrets.GetValueOrDefault(field.Name) ?? "", FontFamily = SecretTypeface,
                            PasswordRevealMode = PasswordRevealMode.Hidden };
                        controls.Add(field.Name, secret);
                        row = ProtectedValueRow(secret, field.Name, draftReveals);
                    }
                    else
                    {
                        var text = new TextBox { Header = field.Name, Text = prior?.Text ?? "", MaxLength = 4096 };
                        controls.Add(field.Name, text);
                        row = text;
                    }
                    rows.Add(field.Name, row);
                }
                custom.Children.Add(row);
            }
        }

        template.SelectionChanged += (_, _) => RenderTemplate();
        RenderTemplate();
        var panel = Panel();
        panel.Children.Add(new TextBlock { Text = current is null ? "New Entry" : "Edit Entry", FontSize = 23,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        foreach (var element in new FrameworkElement[] { title, group, template, standard, custom, notes, tags.View })
            panel.Children.Add(element);
        var fieldChanges = new Dictionary<string, EntryTemplateValue>(StringComparer.Ordinal);
        var error = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var customRows = Panel();
        // 1.1.8: "+" opens a menu of field types; choosing one opens that field's editor at once, focused, with no Add
        // step: the new field is part of the draft and is written with Save Changes (Remove field drops it).
        var addField = IconButton("\uE710", "Add custom field");
        var addMenu = new MenuFlyout { Placement = Microsoft.UI.Xaml.Controls.Primitives.FlyoutPlacementMode.BottomEdgeAlignedRight };
        addField.Flyout = addMenu;
        var fieldEditorHost = Panel();
        CustomFieldForm? openField = null;
        var openIsNew = false;
        void CloseField()
        {
            openField?.Clear();
            openField = null;
            openIsNew = false;
            fieldEditorHost.Children.Clear();
        }
        IEnumerable<string> KnownFields()
        {
            var known = (current?.CustomFields ?? []).Concat(fieldChanges.Values.Where(item => item.Text is not null).Select(item => item.Name));
            var otpRemoved = fieldChanges.TryGetValue("otp", out var removal) && removal.Text is null;
            return current?.HasTotp == true && !otpRemoved ? known.Append("otp") : known;
        }
        void Stage(EntryTemplateValue? field, EntryTemplateValue change)
        {
            var pendingKey = fieldChanges.FirstOrDefault(item => item.Value.Name == field?.Name).Key;
            var sourceName = pendingKey is null ? field?.Name : fieldChanges[pendingKey].PreviousName;
            if (pendingKey is not null) fieldChanges.Remove(pendingKey);
            fieldChanges[sourceName ?? change.Name] = change with { PreviousName = sourceName };
        }
        // The open new field joins the draft when it is valid; an untouched one is dropped. Returns an error otherwise.
        string? CommitNewField()
        {
            if (openField is null || !openIsNew) return null;
            var change = openField.Read();
            if (change.Text is not { Length: > 0 } && change.Name.Length == 0) { CloseField(); return null; }
            if (openField.Validate() is { } invalid) return "Complete the new custom field or remove it: " + invalid;
            CloseField();
            Stage(null, change);
            UpdateCustomRows();
            return null;
        }
        // Edit happens inline, below the field list. Apply stages the change; Save Changes writes the entry.
        async Task ChangeField(EntryTemplateValue? field, CustomFieldKind? kind = null)
        {
            var draft = clearEntryDraft;
            if (CommitNewField() is { } pendingError)
            {
                openField?.Validate();
                error.Text = pendingError;
                return;
            }
            CloseField();
            var known = KnownFields().ToArray();
            var currentValue = field is null ? "" : field.Text ??
                (fieldChanges.Values.FirstOrDefault(item => item.Name == field.Name) is { } pending ? pending.Text ?? "" :
                    await model.Session.RevealCustomFieldAsync(original!.Id, field.Name, shutdown.Token));
            if (draft != clearEntryDraft || lockRequested) return;
            var suggested = kind is null or CustomFieldKind.OneTimePassword ? null :
                Enumerable.Range(1, 999).Select(n => $"Field {n}").First(candidate => !known.Contains(candidate, StringComparer.Ordinal));
            var form = BuildCustomFieldForm(field, currentValue, known, allowGenerate: true, () => draft == clearEntryDraft, draftReveals,
                kind, suggested);
            var previousValue = currentValue;
            currentValue = "";
            var heading = new TextBlock { Text = field is null ? "New custom field" : $"Edit {field.Name}",
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level3);
            form.View.Children.Insert(0, heading);
            if (field is null)
            {
                var drop = ScreenAction("Remove field");
                drop.Click += (_, _) => { CloseField(); addField.Focus(FocusState.Programmatic); };
                form.View.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8,
                    HorizontalAlignment = HorizontalAlignment.Right, Children = { drop } });
                form.View.Children.Add(SupportingText("The field is added when you select Save Changes."));
                openIsNew = true;
            }
            else
            {
                var apply = ScreenAction("Apply", primary: true);
                var discard = ScreenAction("Cancel");
                discard.Click += (_, _) => CloseField();
                apply.Click += async (_, _) =>
                {
                    if (draft != clearEntryDraft || lockRequested || form.Validate() is not null) return;
                    var change = form.Read();
                    // 1.1.8: replacing a one-time password secret needs a confirmation (the change is still only a draft).
                    if (field.Name == "otp" && change.Name == "otp" && change.Text != previousValue &&
                        await Show("Replace the one-time password?", "The new secret replaces the current one when you save the entry. " +
                            "Codes from the current secret stop appearing in Sparta; make sure the account uses the new secret.", "Replace",
                            close: "Cancel") != ContentDialogResult.Primary)
                        return;
                    if (draft != clearEntryDraft || lockRequested) return;
                    CloseField();
                    Stage(field, change);
                    UpdateCustomRows();
                    addField.Focus(FocusState.Programmatic);
                };
                form.View.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8,
                    HorizontalAlignment = HorizontalAlignment.Right, Children = { discard, apply } });
            }
            openField = form;
            fieldEditorHost.Children.Add(new Border { Style = (Style)Application.Current.Resources["SpartaCard"], Child = form.View });
            form.Focus.Focus(FocusState.Programmatic);
        }
        void UpdateCustomRows()
        {
            customRows.Children.Clear();
            // A pending change with no value removes the field when the entry is saved.
            var shown = (current?.Fields ?? []).Where(field => !fieldChanges.ContainsKey(field.Name))
                .Concat(fieldChanges.Values.Where(change => change.Text is not null));
            var any = false;
            foreach (var field in shown)
            {
                var name = field.Name;
                var editField = IconButton("\uE70F", $"Edit {field.Name}");
                editField.Click += async (_, _) => await Execute(() => ChangeField(field));
                var removeField = IconButton("\uE74D", $"Remove {field.Name}");
                removeField.Click += (_, _) => RemoveField(field);
                // 1.1.8 layout: the type's icon, the name (trimmed, full name in the tooltip) and the type below it.
                var glyph = name == "otp" ? "\uE916" : field.Protected ? "\uE72E" : "\uE8D2";
                var label = new TextBlock { Text = name == "otp" ? "One-time password" : name, TextTrimming = TextTrimming.CharacterEllipsis };
                ToolTipService.SetToolTip(label, name);
                var describe = new Grid { ColumnSpacing = 10 };
                describe.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
                describe.ColumnDefinitions.Add(new());
                var text = new StackPanel { Spacing = 0, VerticalAlignment = VerticalAlignment.Center, Children = { label, SupportingText(field.TypeLabel) } };
                Grid.SetColumn(text, 1);
                describe.Children.Add(new FontIcon { Glyph = glyph, FontSize = 16, VerticalAlignment = VerticalAlignment.Center });
                describe.Children.Add(text);
                var row = WithActions(describe, editField, removeField);
                row.Padding = new Thickness(0, 6, 0, 6);
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(row, $"{name}, {field.TypeLabel}");
                customRows.Children.Add(row);
                any = true;
            }
            if (!any) customRows.Children.Add(SupportingText("No custom fields. Select + to add one."));
            // Separators above and below the list (1.1.8 layout review).
            customRows.Children.Insert(0, FieldSeparator());
            customRows.Children.Add(FieldSeparator());
            BuildAddMenu();
        }
        void BuildAddMenu()
        {
            addMenu.Items.Clear();
            var hasOtp = KnownFields().Contains("otp", StringComparer.Ordinal);
            foreach (var (label, glyph, kind, enabled) in new[]
            {
                ("Text", "\uE8D2", CustomFieldKind.Text, true),
                ("Protected text", "\uE72E", CustomFieldKind.ProtectedText, true),
                (hasOtp ? "One-time password (TOTP): already set" : "One-time password (TOTP)", "\uE916", CustomFieldKind.OneTimePassword, !hasOtp)
            })
            {
                var item = new MenuFlyoutItem { Text = label, Icon = new FontIcon { Glyph = glyph }, IsEnabled = enabled };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(item, "Add " + label);
                item.Click += async (_, _) => await Execute(() => ChangeField(null, kind));
                addMenu.Items.Add(item);
            }
        }
        static Border FieldSeparator() => new()
        {
            Height = 1, Margin = new Thickness(0, 2, 0, 2),
            Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"]
        };
        void RemoveField(EntryTemplateValue field)
        {
            var pendingKey = fieldChanges.FirstOrDefault(item => item.Value.Name == field.Name).Key;
            var sourceName = pendingKey is null ? field.Name : fieldChanges[pendingKey].PreviousName;
            if (pendingKey is not null) fieldChanges.Remove(pendingKey);
            // A field added in this draft simply disappears; a stored one (or a renamed one) is removed on save.
            if (sourceName is not null)
                fieldChanges[sourceName] = new EntryTemplateValue(sourceName, field.Protected, null) { PreviousName = sourceName };
            UpdateCustomRows();
        }
        UpdateCustomRows();
        addCustomFieldEditor = kind => ChangeField(null, kind);
        var fieldsSection = ScreenSection("Custom fields", customRows, fieldEditorHost);
        var fieldsContents = (StackPanel)fieldsSection.Child;
        var fieldsHeading = (TextBlock)fieldsContents.Children[0];
        fieldsContents.Children.RemoveAt(0);
        fieldsHeading.VerticalAlignment = VerticalAlignment.Center;
        var fieldsHeader = WithActions(fieldsHeading, addField);
        ((StackPanel)fieldsHeader.Children[1]).VerticalAlignment = VerticalAlignment.Center;
        fieldsContents.Children.Insert(0, fieldsHeader);
        panel.Children.Add(fieldsSection);
        if (current is not null)
            panel.Children.Add(ScreenSection("Attachments", SupportingText(current.Attachments.Count == 0 ? "No attachments" :
                string.Join(Environment.NewLine, current.Attachments))));

        var save = ScreenAction("Save Changes", primary: true);
        var cancel = ScreenAction("Cancel");
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        actions.HorizontalAlignment = HorizontalAlignment.Right;
        actions.Children.Add(cancel);
        actions.Children.Add(save);
        var editor = new Grid { RowSpacing = 8 };
        editor.RowDefinitions.Add(new());
        editor.RowDefinitions.Add(new() { Height = GridLength.Auto });
        var footer = new StackPanel { Spacing = 8, Children = { error, actions } };
        // Password Health findings for this entry stay in view above the buttons, with the reviewed mark beside them.
        CheckBox? reviewedMark = null;
        if (original is not null)
        {
            var findings = (await model.Session.HealthAsync(shutdown.Token)).Where(issue => issue.Entry == original.Id)
                .OrderBy(issue => issue.Severity).ToArray();
            if (lockRequested || model.Active != active) return;
            if (findings.Length != 0)
            {
                var (glyph, style, severityName) = SeverityLook(findings[0].Severity);
                reviewedMark = new CheckBox { IsChecked = findings[0].Reviewed,
                    Content = "Mark as reviewed: the issue is intended, so Password Health stops counting this entry" };
                var band = new Grid { ColumnSpacing = 12 };
                band.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
                band.ColumnDefinitions.Add(new());
                var icon = new FontIcon { Glyph = glyph, FontSize = 18, Style = SpartaStyle(style), VerticalAlignment = VerticalAlignment.Top,
                    Margin = new Thickness(0, 2, 0, 0) };
                var text = new StackPanel { Spacing = 2, Children =
                {
                    new TextBlock { Text = $"Password Health · {string.Join(", ", findings.Select(issue => issue.Issue))}",
                        FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap },
                    SupportingText(string.Join(" · ", findings.Select(issue => issue.Detail)) + ". Change the password, then save to re-check."),
                    reviewedMark
                } };
                Grid.SetColumn(text, 1);
                band.Children.Add(icon);
                band.Children.Add(text);
                var warning = new Border { Style = SpartaStyle("SpartaHealthWarning"), Child = band };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(warning,
                    $"Password Health, {severityName} severity: {string.Join(", ", findings.Select(issue => issue.Issue))}");
                footer.Children.Insert(0, warning);
            }
        }
        var initiallyReviewed = reviewedMark?.IsChecked == true;
        Grid.SetRow(footer, 1);
        editor.Children.Add(new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        editor.Children.Add(footer);
        cancel.Click += (_, _) => EndEntryEditor();

        hideDraftPassword = () =>
        {
            replacementReveal.IsChecked = false;
            foreach (var reveal in draftReveals) reveal.IsChecked = false;
        };
        clearEntryDraft = () =>
        {
            hideDraftPassword?.Invoke();
            hideDraftPassword = null;
            password.Password = "";
            originalPassword = "";
            storedSecrets.Clear();
            foreach (var control in controls.Values)
                if (control is PasswordBox secret) secret.Password = "";
                else if (control is TextBox text) text.Text = "";
            fieldChanges.Clear();
            CloseField();
            username.Text = site.Text = notes.Text = tags.Text = title.Text = "";
        };
        EntryEditorHost.Content = editor;
        SetEditingEntryId(original?.Id);
        model.SetEditingEntry(true);
        title.Focus(FocusState.Programmatic);
        save.Click += async (_, _) => await Execute(async () =>
        {
            if (lockRequested || model.Active?.Path != active.Path || clearEntryDraft is null) return;
            VaultDiagnostics.RecordEditorSaveStage("requested");
            if (CommitNewField() is { } fieldProblem)
            {
                error.Text = fieldProblem;
                return;
            }
            if (openField is not null)
            {
                error.Text = "Apply or cancel the open custom field first.";
                return;
            }
            if (group.SelectedItem is not VaultGroup target || string.IsNullOrWhiteSpace(title.Text) || template.SelectedIndex < 0)
            {
                VaultDiagnostics.RecordEditorSaveStage("input_invalid");
                error.Text = "Enter a title and choose a destination group.";
                return;
            }
            if (FieldTooLong((title.Text, original?.Title, TitleLimit, "Title"), (username.Text, original?.UserName, UserNameLimit, "Username"),
                (password.Password, originalPassword, PasswordLimit, "Password"), (site.Text, original?.Website, WebsiteLimit, "Website"),
                (tags.Text, original?.Tags, TagsLimit, "Tags"), (notes.Text, current?.Notes, NotesLimit, "Notes")) is { } tooLong)
            {
                VaultDiagnostics.RecordEditorSaveStage("input_invalid");
                error.Text = tooLong;
                return;
            }

            if (lockRequested || clearEntryDraft is null || model.Active?.Path != active.Path) return;
            if (original is not null && (draftBase is null ||
                await model.Session.EntryRevisionStampAsync(original.Id, shutdown.Token) != draftBase))
            {
                VaultDiagnostics.RecordDraftRetained();
                VaultDiagnostics.RecordEditorSaveStage("revision_changed");
                error.Text = "This entry changed during reconciliation. Review its current revision before applying this draft.";
                return;
            }
            var currentGroups = await model.Session.GroupsAsync(shutdown.Token);
            if (!currentGroups.Any(item => item.Id == target.Id && !item.InRecycleBin && !item.IsRecycleBin))
            {
                group.ItemsSource = currentGroups.Where(item => !item.InRecycleBin && !item.IsRecycleBin).ToArray();
                error.Text = "Choose a different destination group. The previous group is unavailable.";
                return;
            }

            VaultDiagnostics.RecordEditorSaveStage("input_and_revision_validated");
            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var field in controls)
            {
                if (field.Value is PasswordBox secret && secret.Password != (storedSecrets.GetValueOrDefault(field.Key) ?? ""))
                    values[field.Key] = secret.Password;
                if (field.Value is TextBox text &&
                    text.Text != (stored.FirstOrDefault(value => value.Name == field.Key)?.Text ?? ""))
                    values[field.Key] = text.Text;
            }
            var format = choices[template.SelectedIndex].Item1;
            var secretEdit = original is not null && password.Password == originalPassword ? null : password.Password;
            var moveOnly = original is not null && original.GroupId != target.Id && original.Title == title.Text &&
                original.UserName == username.Text && original.Website == site.Text && original.Tags == tags.Text &&
                SameNotes(current!.Notes, notes.Text) && current.Template == format && values.Count == 0 && secretEdit is null && fieldChanges.Count == 0;
            // Before the entry is saved: saving it into an Archive group makes it read-only.
            if (original is not null && reviewedMark is not null && (reviewedMark.IsChecked == true) != initiallyReviewed)
                await model.Session.SetHealthReviewedAsync(original.Id, reviewedMark.IsChecked == true, shutdown.Token);
            Guid id;
            if (moveOnly)
            {
                id = original!.Id;
                await model.Session.MoveEntryAsync(id, target.Id, shutdown.Token);
            }
            else
            {
                // Unchanged Notes keep their stored line breaks (the text box turns CR LF into CR).
                var savedNotes = current is not null && SameNotes(current.Notes, notes.Text) ? current.Notes : notes.Text;
                id = await model.Session.UpdateEntryAsync(new(original?.Id, target.Id, title.Text, username.Text,
                    site.Text, savedNotes, secretEdit, tags.Text, format, values, fieldChanges.Values.ToArray()), shutdown.Token);
            }
            // Read before the editor closes: closing clears every field of the draft.
            var savedWebsite = site.Text.Trim();
            var siteChanged = !moveOnly && WebsiteIconStore.GetOrigin(original?.Website)?.Host != WebsiteIconStore.GetOrigin(savedWebsite)?.Host;
            try { await SaveAndRefresh(moveOnly ? "Entry moved" : "Entry saved"); }
            catch
            {
                VaultDiagnostics.RecordDraftRetained();
                throw;
            }
            EndEntryEditor();
            if (!lockRequested && model.Entries.FirstOrDefault(entry => entry.Id == id) is { } selected)
            {
                EntriesList.SelectedItem = selected;
                await model.SelectEntry(id);
                EntriesList.Focus(FocusState.Programmatic);
            }
            if (!moveOnly && savedWebsite.Length > 0) IconAfterSave(id, siteChanged);
        });
    }

    /// <summary>Notes compared regardless of line-break style (CR LF, LF or CR).</summary>
    internal static bool SameNotes(string? stored, string edited) =>
        string.Equals((stored ?? "").ReplaceLineEndings("\n"), edited.ReplaceLineEndings("\n"), StringComparison.Ordinal);

    /// <summary>What a choice in the "+" field type menu of the open editor does (the packaged checks choose through it).</summary>
    private Func<CustomFieldKind, Task>? addCustomFieldEditor;

    private void EndEntryEditor(bool restoreFocus = true)
    {
        if (clearEntryDraft is null) return;
        clearEntryDraft();
        clearEntryDraft = null;
        addCustomFieldEditor = null;
        EntryEditorHost.Content = null;
        SetEditingEntryId(null);
        model.SetEditingEntry(false);
        if (restoreFocus && model.IsUnlocked) EntriesList.Focus(FocusState.Programmatic);
        DispatcherQueue.TryEnqueue(ResumeDeferredWorkspaceWork);
    }

    private void EntryContextRequested(UIElement sender, ContextRequestedEventArgs args)
    {
        if (model.Active is not { } vault || model.IsEditingEntry || busy) return;
        var source = args.OriginalSource as DependencyObject;
        if (!args.TryGetPosition(EntriesList, out _))
            source = FocusManager.GetFocusedElement(Shell.XamlRoot) as DependencyObject;
        var container = FindEntryRow(source);
        if (container?.Content is not VaultEntry row) return;
        var menu = BuildEntryMenu(row, vault);
        args.Handled = true;
        if (args.TryGetPosition(container, out var position)) menu.ShowAt(container, position);
        else menu.ShowAt(container);
    }

    private MenuFlyout BuildEntryMenu(VaultEntry row, VaultSummary vault)
    {
        var menu = new MenuFlyout();
        void Add(string text, Func<Task> action, bool enabled = true)
        {
            var item = new MenuFlyoutItem { Text = text, IsEnabled = enabled, Icon = new FontIcon { Glyph = ActionGlyph(text, false) } };
            item.Click += async (_, _) => await Execute(async () =>
            {
                if (model.Active == vault && !model.IsEditingEntry && !lockRequested) await action();
            });
            menu.Items.Add(item);
        }

        Add("Edit entry", async () => await BeginEntryEditor(await model.Session.DetailsAsync(row.Id, shutdown.Token)), vault.CanEdit && !row.Archived);
        Add("Copy username", () => { if (row.UserName.Length > 0) CopySecret(row.UserName); return Task.CompletedTask; });
        Add("Copy password", async () =>
        {
            var secret = await model.Session.RevealPasswordAsync(row.Id, shutdown.Token);
            if (!lockRequested && secret.Length > 0) CopySecret(secret);
        });
        menu.Items.Add(new MenuFlyoutSeparator());
        if (row.Archived) Add("Unarchive", () => Unarchive(row.Id, row.Title), model.CanEditVault);
        Add("Remove entry", () => RemoveEntry(row.Id), vault.CanEdit);
        return menu;
    }

    private ListViewItem? FindEntryRow(DependencyObject? source)
    {
        for (var current = source; current is not null && !ReferenceEquals(current, EntriesList);
            current = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(current))
        {
            if (current is ListViewItem item && IsWithin(item, EntriesList)) return item;
        }
        return null;
    }

    private async Task RemoveEntry(Guid id)
    {
        var current = await model.Session.DetailsAsync(id, shutdown.Token);
        var recycle = current.DeleteToRecycleBin;
        var entryTitle = current.Summary.Title.Length > 0 ? current.Summary.Title : "Untitled entry";
        var message = recycle ? $"Move “{entryTitle}” to the recycle bin?" : $"Permanently delete “{entryTitle}”?";
        if (await Show("Remove entry", message, recycle ? "Move to recycle bin" : "Delete permanently") != ContentDialogResult.Primary ||
            lockRequested) return;
        await model.Session.DeleteEntryAsync(id, shutdown.Token, allowPermanent: !recycle);
        await SaveAndRefresh("Entry removed");
        if (model.Detail?.Summary.Id == id) model.SetDetails(null);
    }

    // Flat icon buttons (SpartaTheme.xaml); the tooltip and automation name carry the action's text.
    private static Button IconButton(string glyph, string label)
    {
        var button = new Button { Content = glyph, Style = (Style)Application.Current.Resources["SpartaIconButton"] };
        Relabel(button, glyph, label);
        return button;
    }

    /// <summary>
    /// A protected value being edited, with Reveal and Copy beside it like the password. Reveal is a toggle that the
    /// usual reveal timeout and locking turn off (the toggle is added to <paramref name="reveals"/>). As for the entry
    /// password, the revealed value is also shown as text below the box: a PasswordBox's own reveal mode alone did not
    /// show custom field values in Edit entry (1.1 pilot report, December 19, 2026).
    /// </summary>
    private StackPanel ProtectedValueRow(PasswordBox box, string name, List<ToggleButton>? reveals, params FrameworkElement[] extra)
    {
        var reveal = IconToggle("\uE7B3", $"Reveal {name}");
        var revealed = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed, IsTextSelectionEnabled = false };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(revealed, $"Revealed {name}");
        reveal.Checked += (_, _) =>
        {
            box.PasswordRevealMode = PasswordRevealMode.Visible;
            Relabel(reveal, "\uED1A", $"Hide {name}");
            RenderSecret(revealed, box.Password);
            revealed.Visibility = Visibility.Visible;
            if (reveals is not null) ArmPasswordReveal();
        };
        reveal.Unchecked += (_, _) =>
        {
            box.PasswordRevealMode = PasswordRevealMode.Hidden;
            Relabel(reveal, "\uE7B3", $"Reveal {name}");
            revealed.Inlines.Clear();
            revealed.Visibility = Visibility.Collapsed;
        };
        box.PasswordChanged += (_, _) =>
        {
            if (reveal.IsChecked == true) RenderSecret(revealed, box.Password);
            else revealed.Inlines.Clear();
        };
        var copy = IconButton("\uE8C8", $"Copy {name}");
        copy.Click += (sender, _) => { if (box.Password.Length > 0) { CopySecret(box.Password); ShowCopied(sender); } };
        reveals?.Add(reveal);
        return new StackPanel { Spacing = 4, Children = { WithActions(box, [reveal, copy, .. extra]), revealed } };
    }

    private static ToggleButton IconToggle(string glyph, string label)
    {
        var button = new ToggleButton { Content = glyph, Style = (Style)Application.Current.Resources["SpartaIconToggle"] };
        Relabel(button, glyph, label);
        return button;
    }

    private static void Relabel(ContentControl button, string glyph, string label)
    {
        button.Content = glyph;
        ToolTipService.SetToolTip(button, label);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, label);
    }

    /// <summary>An entry template in the editor's list. Its text is its accessible name.</summary>
    public sealed record TemplateChoice(string Glyph, string Name)
    {
        public override string ToString() => Name;
    }
}
