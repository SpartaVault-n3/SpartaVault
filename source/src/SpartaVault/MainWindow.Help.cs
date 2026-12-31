using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace SpartaVault;

// MainWindow, part (1.2.0 WP3): the Help menu and the license texts, which are read from the program folder and need no connection.
public sealed partial class MainWindow
{
    private Func<Uri, Task<bool>> openAddress = uri => Windows.System.Launcher.LaunchUriAsync(uri).AsTask(); // Replaced by packaged checks.

    /// <summary>Fills Help in the application menu.</summary>
    private void BuildHelpMenu()
    {
        foreach (var entry in HelpLinks.Menu)
        {
            if (entry is not { } link) { HelpMenu.Items.Add(new MenuFlyoutSeparator()); continue; }
            var item = new MenuFlyoutItem { Text = link.Label, Icon = new FontIcon { Glyph = link.Glyph } };
            AutomationProperties.SetName(item, link.Label);
            if (link.Address is { } address)
            {
                AutomationProperties.SetHelpText(item, "Opens in your web browser");
                ToolTipService.SetToolTip(item, "Opens in your web browser:\n" + address);
            }
            Func<Task> action = link switch
            {
                { Address: { } target } => () => OpenHelpAddress(target),
                { Label: HelpLinks.Welcome } => ShowWelcome,
                { Label: HelpLinks.Licenses } => () => ShowLicenses(),
                _ => ShowAbout
            };
            item.Click += async (_, _) => await Execute(action);
            HelpMenu.Items.Add(item);
            // The welcome screen is shown only while every vault is locked.
            if (link.Label == HelpLinks.Welcome)
                ((MenuFlyout)HelpCommand.Flyout).Opening += (_, _) => item.IsEnabled = !model.IsUnlocked;
        }
    }

    private async Task OpenHelpAddress(string address)
    {
        try { if (await openAddress(new Uri(address))) return; }
        catch (Exception error) when (error is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }
        await Show("Page not opened", SupportingText("Windows did not open your web browser. You can type this address yourself:\n\n" + address));
    }

    private static string LicensesFolder => Path.Combine(AppContext.BaseDirectory, "licenses");

    // The project's own documents first, in this order; then the components' texts by name.
    private static readonly (string File, string Label)[] OwnDocuments =
    [
        ("Sparta-GPL.txt", "Sparta Vault: License"), ("LICENSE-EXCEPTION.md", "Sparta Vault: License, additional permission"),
        ("LEGAL-NOTICE.md", "Sparta Vault: Legal Notice"), ("PRIVACY.md", "Sparta Vault: Privacy Policy"),
        ("AI-DEVELOPMENT.md", "Sparta Vault: AI-Assisted Development"), ("THIRD-PARTY-NOTICES.md", "Sparta Vault: Third-party notices"),
        ("DEPENDENCIES.md", "Sparta Vault: Components and versions")
    ];
    private const string LegalDocument = "LEGAL-NOTICE.md", PrivacyDocument = "PRIVACY.md", AiDocument = "AI-DEVELOPMENT.md";

    private static int DocumentOrder(string file) =>
        Array.FindIndex(OwnDocuments, item => item.File == Path.GetFileName(file)) is >= 0 and var index ? index : OwnDocuments.Length;

    /// <summary>The license and notice files delivered with the program.</summary>
    private static string[] LicenseFiles() => Directory.Exists(LicensesFolder)
        ? [.. Directory.GetFiles(LicensesFolder).OrderBy(DocumentOrder).ThenBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)]
        : [];

    private static string LicenseLabel(string file) => DocumentOrder(file) is var index && index < OwnDocuments.Length
        ? OwnDocuments[index].Label
        : Path.GetFileNameWithoutExtension(file).Replace("Microsoft.NETCore.App.Runtime.win-x64", "Microsoft .NET runtime", StringComparison.Ordinal)
            .Replace("Microsoft.Windows.SDK.NET.Ref", "Microsoft Windows SDK", StringComparison.Ordinal);

    /// <summary>The documents and license texts in the program folder, read without a connection.</summary>
    /// <param name="first">The file to show first; the project's license when absent.</param>
    private async Task ShowLicenses(string? first = null)
    {
        var files = LicenseFiles();
        var intro = SupportingText("Sparta Vault uses the KDBX file format created by the KeePass project. Thank you to KeePass, KeePassXC, Strongbox, " +
            "KeePassium and Bouncy Castle and to everyone who contributes to them. Passphrases use the EFF large word list (CC BY). Sparta Vault is " +
            "independent and is not affiliated with or endorsed by them.");
        var thanks = new WrapPanel { Spacing = 14 };
        foreach (var (label, address) in new[] { ("KeePass", HelpLinks.KeePass), ("KeePassXC", HelpLinks.KeePassXC), ("Strongbox", HelpLinks.Strongbox),
            ("KeePassium", HelpLinks.KeePassium), ("Bouncy Castle", HelpLinks.BouncyCastle) }) thanks.Children.Add(WebLink(label, address));
        if (files.Length == 0)
        {
            await ShowScreen(HelpLinks.Licenses, "", ScreenSection("License texts", intro, thanks,
                SupportingText("The license texts are added when the program is packaged. This development build has none.")), backLabel: "Close");
            return;
        }
        var choice = new ComboBox { Header = "Document", ItemsSource = files.Select(LicenseLabel).ToArray(), HorizontalAlignment = HorizontalAlignment.Stretch };
        // One row for each group of lines: a notice file can have several thousand lines, and only the visible rows are built.
        var text = new ListView { SelectionMode = ListViewSelectionMode.None, Height = 380, ItemTemplate = LicenseTextTemplate() };
        AutomationProperties.SetName(text, "Document text");
        var run = 0;
        choice.SelectionChanged += async (_, _) =>
        {
            var current = ++run;
            if (choice.SelectedIndex < 0) return;
            string[] rows;
            try { rows = DocumentText.Rows(files[choice.SelectedIndex], await File.ReadAllLinesAsync(files[choice.SelectedIndex], shutdown.Token)); }
            catch (OperationCanceledException) { return; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { rows = ["This file could not be read. It is in the program folder, under licenses."]; }
            if (current == run) text.ItemsSource = rows;
        };
        choice.SelectedIndex = Math.Max(0, Array.FindIndex(files, file => Path.GetFileName(file) == first));
        var texts = ScreenSection("Documents", choice, text);
        await ShowScreen(HelpLinks.Licenses, "These texts are stored with the program and need no internet connection.",
            first is null ? new StackPanel { Spacing = 12, Children = { texts, ScreenSection("Acknowledgements", intro, thanks) } } : texts,
            backLabel: "Close", initialFocus: choice);
    }

    /// <summary>A compact link with a descriptive label. The full address is in its tooltip.</summary>
    private static HyperlinkButton WebLink(string label, string address)
    {
        var link = new HyperlinkButton { Content = label, NavigateUri = new Uri(address), Padding = new Thickness(0, 2, 0, 2), MinHeight = 0 };
        AutomationProperties.SetName(link, label);
        AutomationProperties.SetHelpText(link, "Opens in your web browser");
        ToolTipService.SetToolTip(link, "Opens in your web browser:\n" + address);
        return link;
    }

    private static DataTemplate LicenseTextTemplate() => (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
        "<DataTemplate xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\">" +
        "<TextBlock Text=\"{Binding}\" TextWrapping=\"Wrap\" FontSize=\"13\" IsTextSelectionEnabled=\"True\"/></DataTemplate>");
}
