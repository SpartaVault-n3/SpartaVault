using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;
using Sparta.Kdbx;

namespace SpartaVault;

// MainWindow, part: the Vault Properties view.
public sealed partial class MainWindow
{
    /// <summary>Vault Settings > Synchronization: what Local and WebDAV storage are for.</summary>
    /// <summary>
    /// The storage choice in Vault Settings > Synchronization: one option per storage with its icon and explanation, so the
    /// selection reads as what it means. Returns the panel and the two options (Local first).
    /// </summary>
    private static (FrameworkElement View, RadioButton Local, RadioButton WebDav) StorageChoices(bool webDav)
    {
        static RadioButton Choice(string glyph, string title, string text)
        {
            var grid = new Grid { ColumnSpacing = 12 };
            grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new());
            grid.Children.Add(new FontIcon { Glyph = glyph, FontSize = 22, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 2, 0, 0),
                Style = SpartaStyle("SpartaAccentIcon") });
            var body = new StackPanel { Spacing = 2, Children =
            {
                new TextBlock { Text = title, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold },
                SupportingText(text)
            } };
            Grid.SetColumn(body, 1);
            grid.Children.Add(body);
            var option = new RadioButton { GroupName = "VaultStorage", Content = grid, HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(option, title);
            return option;
        }
        var local = Choice("\uE8B7", "Local",
            "The vault is a KDBX file in a folder on this computer. Put it in a folder that OneDrive, Google Drive, Dropbox, Tresorit " +
            "or a similar service syncs to reach it from other devices: the service moves the file, and Sparta reviews changes made " +
            "elsewhere before it saves.");
        var server = Choice("\uE753", "WebDAV",
            "For a fully self-hosted setup: Sparta keeps a protected copy on this computer and synchronizes it with a KDBX file on " +
            "your own WebDAV server (for example Nextcloud or a NAS), merging changes entry by entry and checking every upload.");
        local.IsChecked = !webDav;
        server.IsChecked = webDav;
        var heading = new TextBlock { Text = "Storage" };
        var panel = new StackPanel { Spacing = 8, Children = { heading,
            new Border { Style = SpartaStyle("SpartaCard"), Padding = new Thickness(12, 8, 12, 8), Child = local },
            new Border { Style = SpartaStyle("SpartaCard"), Padding = new Thickness(12, 8, 12, 8), Child = server } } };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(panel, "Storage");
        return (panel, local, server);
    }

    /// <summary>Vault Settings > Properties for the open vault, read from the authenticated database.</summary>
    private async Task<FrameworkElement> VaultPropertiesView(VaultProfile stored)
    {
        var properties = await model.Session.PropertiesAsync(shutdown.Token);
        var settings = properties.Settings;
        var webDav = stored.Endpoint is not null;

        static FrameworkElement Group(string glyph, string title, params (string Label, string Value)[] rows)
        {
            var grid = new Grid { ColumnSpacing = 16, RowSpacing = 6 };
            grid.ColumnDefinitions.Add(new() { Width = new GridLength(170) });
            grid.ColumnDefinitions.Add(new());
            for (var index = 0; index < rows.Length; index++)
            {
                grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
                var label = new TextBlock { Text = rows[index].Label, Style = SpartaStyle("SpartaSupportingText") };
                var value = new TextBlock { Text = rows[index].Value, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(value, rows[index].Label);
                Grid.SetRow(label, index);
                Grid.SetRow(value, index);
                Grid.SetColumn(value, 1);
                grid.Children.Add(label);
                grid.Children.Add(value);
            }
            var heading = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Children =
            {
                new FontIcon { Glyph = glyph, FontSize = 18, Style = SpartaStyle("SpartaAccentIcon") },
                new TextBlock { Text = title, Style = SpartaStyle("SpartaSectionTitle") }
            } };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetHeadingLevel(heading.Children[1], Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level3);
            return new Border { Style = SpartaStyle("SpartaCard"), Child = new StackPanel { Spacing = 10, Children = { heading, grid } } };
        }

        var file = new FileInfo(properties.Path);
        var storageRows = new List<(string, string)>
        {
            ("Storage", webDav ? "WebDAV, with a protected copy on this computer" : "Local KDBX file"),
        };
        if (webDav)
        {
            var uri = new Uri(stored.Endpoint!);
            storageRows.Add(("Server", uri.IdnHost));
            storageRows.Add(("File on the server", Uri.UnescapeDataString(uri.Segments[^1])));
            storageRows.Add(("Local copy", properties.ManagedEnvelope ? "Protected with a ChaCha20-Poly1305 envelope" : properties.Path));
        }
        else storageRows.Add(("File", properties.Path));
        if (file.Exists)
        {
            storageRows.Add(("Size", $"{file.Length / 1048576.0:N2} MB ({file.Length:N0} bytes)"));
            storageRows.Add(("Last modified", file.LastWriteTime.ToString("g")));
        }
        storageRows.Add(("Synchronization", webDav ? model.SyncStatus : "Not applicable (local file)"));

        var derivation = settings.Derivation == KdbxDerivation.Aes
            ? $"AES-KDF, {settings.Rounds:N0} rounds"
            : $"{settings.Derivation}, {settings.MemoryBytes / 1048576.0:0.#} MiB, {settings.Rounds} iterations, {settings.Parallelism} lanes";
        var panel = new StackPanel { Spacing = 12, Children =
        {
            Group(webDav ? "" : "", webDav ? "WebDAV vault" : "Local vault", [.. storageRows]),
            Group("", "Database",
                ("Name", properties.Name),
                ("Display name", stored.Name),
                ("Contents", $"{properties.EntryCount:N0} entries in {properties.GroupCount:N0} groups")),
            Group("", "Encryption",
                ("Format", $"KDBX {properties.FormatVersion >> 16}.{properties.FormatVersion & 0xFFFF}"),
                ("Cipher", settings.Cipher == KdbxCipher.Aes256 ? "AES-256" : "ChaCha20"),
                ("Key derivation", derivation),
                ("Compression", settings.Compressed ? "GZip" : "None"),
                ("Protected fields", properties.ProtectedStream),
                ("Unlocks with", stored.UsesMasterPassword ? "Master password" + (stored.UsesKeyFile ? " and key file" : "") : "Key file"))
        } };
        // 1.1 B: where the protected copy is, and moving it, keeping the converted original and removing old recovery data.
        if (webDav && stored.ManagedVaultDirectory is not null && !model.Session.IsRetiredBackupView)
            ((StackPanel)((Border)panel.Children[0]).Child).Children.Add(LocalCopyActions(stored));
        return panel;
    }
}
