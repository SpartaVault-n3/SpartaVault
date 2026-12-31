using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;
using Sparta.Import;

namespace SpartaVault;

// MainWindow, part (1.1.8): Import > CSV. The file (or the Passwords.csv inside a Safari export ZIP) is read in memory
// within Sparta.Import's limits; its columns are recognized (Apple, Sparta extended, KeePass, KeePassXC and others) or
// mapped by the user. The preview shows titles, usernames, websites and groups only: secrets appear as "set". The items
// then go through the same verified import as 1Password (snapshot first, atomic, duplicates marked, tag "imported").
public sealed partial class MainWindow
{
    private async void ImportCsvFromMenu(object sender, RoutedEventArgs args) => await Execute(ImportCsv);

    // Packaged check only: the synthetic CSV the next CSV import uses instead of the file picker (taken once).
    private string? checkCsvSource;

    private async Task<string?> PickFileOfTypes(params string[] extensions)
    {
        var picker = new Microsoft.Windows.Storage.Pickers.FileOpenPicker(AppWindow.Id);
        foreach (var extension in extensions) picker.FileTypeFilter.Add(extension);
        return (await picker.PickSingleFileAsync())?.Path;
    }

    private async Task ImportCsv()
    {
        var picked = checkCsvSource;
        checkCsvSource = null;
        if ((picked ?? await PickFileOfTypes(".csv", ".zip")) is not { } source || lockRequested) return;
        CsvTable table;
        try { table = await Task.Run(() => Csv.Read(source, shutdown.Token), shutdown.Token); }
        catch (ImportFormatException error)
        {
            await Show("Cannot import this file", SupportingText(error.Message), null, null, "Close");
            return;
        }
        try { await ImportCsvScreen(source, table); }
        finally { table.Clear(); }
    }

    private static readonly CsvField[] CsvFieldChoices =
        [CsvField.Ignore, CsvField.Title, CsvField.UserName, CsvField.Password, CsvField.Url, CsvField.Notes, CsvField.Totp,
         CsvField.Group, CsvField.Tags, CsvField.Archived, CsvField.Custom];

    /// <summary>
    /// The CSV import screen: which column becomes which field, a preview, and the destination. The preview hides
    /// protected values, and the parsed file is cleared when the screen closes.
    /// </summary>
    private async Task ImportCsvScreen(string source, CsvTable table)
    {
        var schema = Csv.Detect(table.Headers);
        var rows = new List<(ComboBox Field, TextBox Name, CheckBox Protected, int Index, string Header)>();
        var mapping = new StackPanel { Spacing = 6 };
        var preview = new StackPanel { Spacing = 4 };
        AutomationProperties.SetName(preview, "Preview of the first records");
        var problems = SupportingText("");
        problems.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SystemFillColorCriticalBrush"];

        IReadOnlyList<CsvColumn> Columns() => rows.Select(row =>
        {
            var field = CsvFieldChoices[Math.Max(0, row.Field.SelectedIndex)];
            return new CsvColumn(row.Index, row.Header, field, field == CsvField.Custom ? row.Name.Text.Trim() : "", row.Protected.IsChecked == true);
        }).ToArray();

        void Refresh()
        {
            foreach (var row in rows)
            {
                var custom = CsvFieldChoices[Math.Max(0, row.Field.SelectedIndex)] == CsvField.Custom;
                row.Name.Visibility = row.Protected.Visibility = custom ? Visibility.Visible : Visibility.Collapsed;
            }
            var columns = Columns();
            problems.Text = Csv.ValidateMapping(columns) ?? "";
            problems.Visibility = problems.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            preview.Children.Clear();
            string Value(string[] record, CsvField field) =>
                columns.FirstOrDefault(column => column.Field == field) is { } column && column.Index < record.Length ? record[column.Index] : "";
            bool Has(string[] record, CsvField field) => Value(record, field).Length > 0;
            foreach (var record in table.Rows.Take(5))
            {
                var title = Value(record, CsvField.Title);
                var parts = new List<string>();
                if (Value(record, CsvField.UserName) is { Length: > 0 } user) parts.Add(user);
                if (Value(record, CsvField.Url) is { Length: > 0 } url) parts.Add(url);
                if (Value(record, CsvField.Group) is { Length: > 0 } group) parts.Add("Group: " + string.Join(" / ", Csv.SplitGroupPath(group)));
                if (Has(record, CsvField.Password)) parts.Add("Password set");
                if (Has(record, CsvField.Totp)) parts.Add("One-time password set");
                if (Has(record, CsvField.Notes)) parts.Add("Notes");
                if (Has(record, CsvField.Archived) && Csv.IsTrue(Value(record, CsvField.Archived))) parts.Add("Archived");
                preview.Children.Add(new StackPanel { Spacing = 0, Children =
                {
                    new TextBlock { Text = title.Length == 0 ? "(no title)" : title, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                        TextTrimming = TextTrimming.CharacterEllipsis },
                    new TextBlock { Text = string.Join(" · ", parts), TextTrimming = TextTrimming.CharacterEllipsis,
                        Style = SpartaStyle("SpartaSupportingText") }
                } });
            }
            if (table.Rows.Count > 5) preview.Children.Add(SupportingText($"… and {table.Rows.Count - 5:N0} more"));
        }

        foreach (var column in schema.Columns)
        {
            var field = new ComboBox { ItemsSource = CsvFieldChoices.Select(Csv.Label).ToArray(), SelectedIndex = Array.IndexOf(CsvFieldChoices, column.Field),
                MinWidth = 190 };
            AutomationProperties.SetName(field, $"Column {column.Header} imports as");
            var name = new TextBox { Text = column.CustomName.Length > 0 ? column.CustomName : column.Header, MaxLength = 150, MinWidth = 160,
                PlaceholderText = "Field name" };
            AutomationProperties.SetName(name, $"Custom field name for column {column.Header}");
            var hidden = new CheckBox { Content = "Protected", IsChecked = column.Protected, MinWidth = 0 };
            AutomationProperties.SetName(hidden, $"Protect column {column.Header}");
            var filled = table.Rows.Count(record => column.Index < record.Length && record[column.Index].Length > 0);
            var header = new StackPanel { Spacing = 0, VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new TextBlock { Text = column.Header.Length == 0 ? $"Column {column.Index + 1}" : column.Header, TextTrimming = TextTrimming.CharacterEllipsis },
                SupportingText(filled == 1 ? "1 value" : $"{filled:N0} values")
            } };
            var line = new Grid { ColumnSpacing = 10 };
            line.ColumnDefinitions.Add(new() { Width = new GridLength(180) });
            line.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            line.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            line.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            Grid.SetColumn(field, 1); Grid.SetColumn(name, 2); Grid.SetColumn(hidden, 3);
            line.Children.Add(header); line.Children.Add(field); line.Children.Add(name); line.Children.Add(hidden);
            field.SelectionChanged += (_, _) => Refresh();
            name.TextChanged += (_, _) => Refresh();
            rows.Add((field, name, hidden, column.Index, column.Header));
            mapping.Children.Add(line);
        }
        Refresh();

        // Destination: the open vault (a chosen group) when it can be changed, else a new encrypted vault.
        var canAdd = model.IsUnlocked && model.CanEditVault && !model.IsEditingEntry && !lockRequested;
        var intoOpen = new RadioButton { Content = $"Add to the open vault “{model.VaultName}”", GroupName = "csv-destination", IsChecked = canAdd,
            Visibility = canAdd ? Visibility.Visible : Visibility.Collapsed };
        var newVault = new RadioButton { Content = "Create a new encrypted vault", GroupName = "csv-destination", IsChecked = !canAdd };
        var groups = model.Groups.Where(group => !group.IsRecycleBin && !group.InRecycleBin && !group.IsArchive &&
                !model.Groups.Any(parent => parent.IsArchive && IsInside(group, parent.Id)))
            .Select(group => new ComboBoxItem { Content = group.ParentId is null ? model.VaultName + " (top level)" : GroupPathLabel(group.Id), Tag = group.Id })
            .ToArray();
        var target = new ComboBox { Header = "Group", ItemsSource = groups, MinWidth = 320,
            SelectedItem = groups.FirstOrDefault(item => (Guid)item.Tag == model.Group) ?? groups.FirstOrDefault() };
        AutomationProperties.SetName(target, "Destination group");
        var vaultName = new TextBox { Header = "Vault name", Text = Path.GetFileNameWithoutExtension(source), MaxLength = 80 };
        var folder = VaultWorkingFolder;
        var location = new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap };
        var browse = ScreenAction("Choose vault folder");
        browse.Click += async (_, _) =>
        {
            if (await PickDestinationFolder(folder) is { } chosen && !lockRequested) { folder = chosen; location.Text = chosen; }
        };
        var pass = new PasswordBox { Header = "Master password for the new vault" };
        var confirm = new PasswordBox { Header = "Confirm master password" };
        string? keyPath = null;
        var keyLabel = new TextBlock { Text = "No key file selected" };
        var selectKey = ScreenAction("Choose key file");
        selectKey.Click += async (_, _) =>
        {
            if (await PickFile("*") is { } selected && !lockRequested) { keyPath = selected; keyLabel.Text = Path.GetFileName(selected); }
        };
        var generateKey = ScreenAction("Generate key file");
        generateKey.Click += async (_, _) =>
        {
            var (generated, failure) = await SaveNewKeyFile(vaultName.Text.Trim());
            if (lockRequested) return;
            if (failure is not null) keyLabel.Text = failure;
            else if (generated is not null) { keyPath = generated; keyLabel.Text = Path.GetFileName(generated); }
        };
        var remember = new CheckBox { Content = "Remember the new vault on this device", IsChecked = true };
        var rememberKey = new CheckBox { Content = "Remember the key file location with it" };
        var newSection = ScreenSection("New vault", vaultName, location, browse, remember, pass, confirm, MasterPasswordStrength(pass, confirm),
            WithActions(keyLabel, selectKey, generateKey), KeySeparationBar(() => folder, () => keyPath, null, location, keyLabel).Bar, rememberKey,
            SupportingText("The new vault uses this master password and key file, AES-256 and Argon2id. Keep the key file apart from the vault."));
        void Shape()
        {
            target.Visibility = intoOpen.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            newSection.Visibility = intoOpen.IsChecked == true ? Visibility.Collapsed : Visibility.Visible;
        }
        intoOpen.Checked += (_, _) => Shape();
        newVault.Checked += (_, _) => Shape();
        Shape();

        var counts = $"{table.Rows.Count:N0} record(s)" +
                     (table.EmptyRows > 0 ? $" · {table.EmptyRows:N0} empty skipped" : "") +
                     (table.MalformedLines.Count > 0 ? $" · {table.MalformedLines.Count:N0} malformed skipped (line {string.Join(", ", table.MalformedLines.Take(8))}{(table.MalformedLines.Count > 8 ? ", …" : "")})" : "");
        var panel = Panel();
        panel.Children.Add(new InfoBar
        {
            IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "This CSV file is not encrypted",
            Message = $"Anyone with {Path.GetFileName(source)} can read every password in it. After the import, delete the file and empty the Recycle Bin."
        });
        panel.Children.Add(ScreenSection("Columns",
            SupportingText(schema.Complete
                ? $"Recognized as {schema.Name}. Check the columns, then continue. {counts}."
                : $"Some columns were not recognized. Choose what each column imports as: unrecognized columns start as protected custom fields. {counts}."),
            mapping, problems));
        panel.Children.Add(ScreenSection("Preview", SupportingText("Titles, usernames, websites and groups only: passwords, one-time passwords, notes and custom fields are not shown."),
            preview));
        panel.Children.Add(ScreenSection("Destination", intoOpen, target, newVault,
            SupportingText("Existing entries are never changed. Every record is added as a new entry tagged “imported”; one with the same title, " +
                "username and website as an existing entry or another record gets “(Imported Duplicate)” after its title. An open vault is " +
                "copied to Recovery Center (“Before import”) first, and the import is saved as a whole or not at all.")));
        panel.Children.Add(newSection);

        string? Validate()
        {
            if (Csv.ValidateMapping(Columns()) is { } invalid) return invalid;
            if (!Columns().Any(column => column.Field is not (CsvField.Ignore or CsvField.Group or CsvField.Tags or CsvField.Archived)))
                return "Choose at least one column to import.";
            if (intoOpen.IsChecked == true)
                return !model.CanEditVault ? "The open vault cannot be changed now." : target.SelectedItem is null ? "Choose a group." : null;
            if (!SafeFileName(vaultName.Text.Trim())) return "Enter a vault name Windows can use as a filename.";
            if (pass.Password.Length == 0 || pass.Password != confirm.Password) return "Enter matching master passwords.";
            if (pass.Password.Length > MasterPasswordLimit) return $"Use a master password of at most {MasterPasswordLimit:N0} characters.";
            if (keyPath is null) return "Generate or choose a key file to protect the new vault.";
            return null;
        }

        string password;
        try
        {
            if (await ShowScreen("Import CSV", Path.GetFileName(source) + (table.Source.Length > 0 && table.Source != Path.GetFileName(source) ? " · " + table.Source : ""),
                    panel, "Import", Validate, rows.FirstOrDefault().Field) != ContentDialogResult.Primary || lockRequested) return;
            password = pass.Password;
        }
        finally { pass.Password = confirm.Password = ""; }

        var (items, skipped) = Csv.Items(table, Columns());
        var content = new[] { new ImportedVault("", Path.GetFileNameWithoutExtension(source), "", items) };
        try
        {
            var unsupported = VaultSession.UnsupportedOneTimePasswords(items);
            var notImported = $"Skipped: {skipped + table.EmptyRows:N0} empty and {table.MalformedLines.Count:N0} malformed record(s). " +
                (unsupported > 0 ? $"{unsupported:N0} one-time password value(s) are in a form Sparta cannot generate codes for; they were kept as entered. " : "") +
                "Columns set to “Do not import” were not imported.";
            if (intoOpen.IsChecked == true && (target.SelectedItem as ComboBoxItem)?.Tag is Guid group)
            {
                await ImportIntoOpenVault(source, content, false, group, "CSV", "csv_import", notImported);
                return;
            }
            var name = vaultName.Text.Trim();
            var path = Path.Combine(folder, name + ".kdbx");
            for (var n = 2; File.Exists(path); n++) path = Path.Combine(folder, $"{name} ({n}).kdbx");
            var summary = await model.Session.CreateImportedAsync(path, Path.GetFileNameWithoutExtension(path), password, keyPath, true,
                content, false, shutdown.Token);
            password = "";
            model.Attach(summary);
            ChangeProfileAssociation(null);
            if (remember.IsChecked == true)
                ChangeProfileAssociation(profileStore.Save(new(Guid.NewGuid(), Path.GetFileNameWithoutExtension(path), summary.Path, null, null,
                    KeyFilePath: rememberKey.IsChecked == true ? keyPath : null, UsesMasterPassword: true, UsesKeyFile: true)));
            await ClearOwnedClipboard();
            SearchBox.Text = "";
            CollectionList.SelectedIndex = 0;
            RememberVaultFolder(folder);
            await RefreshWorkspace();
            model.Report("CSV import complete", $"{Count(items.Count, "entry", "entries")} imported into a new encrypted vault.", InfoBarSeverity.Success);
            var report = Panel();
            report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success, Title = "Import complete",
                Message = $"{Count(items.Count, "entry", "entries")} imported. The vault was written, reopened and verified." });
            report.Children.Add(SupportingText(summary.Path));
            report.Children.Add(SupportingText(notImported));
            report.Children.Add(SupportingText($"Now delete {Path.GetFileName(source)}: it is not encrypted."));
            await Show("CSV import", report, close: "Close");
        }
        finally { foreach (var vault in content) vault.Clear(); }
    }

    private bool IsInside(VaultGroup group, Guid ancestor)
    {
        var byId = model.Groups.ToDictionary(item => item.Id);
        for (var current = group.ParentId; current is Guid id && byId.TryGetValue(id, out var parent); current = parent.ParentId)
            if (id == ancestor) return true;
        return false;
    }
}
