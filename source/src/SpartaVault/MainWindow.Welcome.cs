using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Sparta.Core;
using Windows.ApplicationModel.DataTransfer;

namespace SpartaVault;

// MainWindow, part (1.2.0 WP9): About, and the welcome screen shown once for each released version. Information only: nothing here is
// a condition for using the program. The version whose notice was closed is kept in the local settings and sent nowhere.
public sealed partial class MainWindow
{
    private const string Tagline = "Your secrets. Your infrastructure. Your control.", WelcomeTitle = "Welcome to Sparta Vault";
    private const string Copyright = "Copyright © 2026 Sparta Vault Project", AiStatement = "Developed with the help of AI tools.",
        AiTools = "Developed with the help of ChatGPT, Codex, Claude and Claude Code. Their makers do not endorse Sparta Vault.";
    private const string LicenseName = "GNU General Public License v3.0 or later, with an additional permission for Microsoft components (GPL-3.0-or-later WITH GPL-3.0-linking-exception)";

    private bool welcomeShown, guardAfterWelcome;
    private DateTimeOffset guardUntil;

    /// <summary>After the start: the welcome screen when this version is newer than the last one whose screen was closed.</summary>
    private Task ShowWelcomeOnce() => preferences.WelcomeDue(ReleaseVersion) ? ShowWelcome() : Task.CompletedTask;

    /// <summary>The welcome screen, only while every vault is locked. Locking or closing the program ends it like any other screen; it then
    /// counts as not seen.</summary>
    private async Task ShowWelcome()
    {
        if (model.IsUnlocked || opening is not null || currentScreen is not null || lockRequested || closing) return;
        (welcomeShown, guardAfterWelcome) = (true, false);
        try
        {
            while (true)
            {
                string? document = null;
                var next = ScreenAction("Continue", primary: true);
                next.MinWidth = 160;
                AutomationProperties.SetHelpText(next, "Closes this information. There is nothing to accept.");
                var result = await ShowScreen(WelcomeTitle, "", WelcomeBody(name => { document = name; CompleteScreen(ContentDialogResult.None); }),
                    "Continue", initialFocus: next, primaryButton: next, oneAction: true);
                if (lockRequested || closing) return;
                if (document is null)
                {
                    if (result == ContentDialogResult.Primary) break;
                    return;
                }
                await ShowLicenses(document);
                if (lockRequested || closing) return;
            }
        }
        finally { welcomeShown = false; }
        RememberWelcome();
        // The key that chose Continue must not open the vault that gets the focus next.
        guardAfterWelcome = true;
        guardUntil = DateTimeOffset.UtcNow.AddMilliseconds(600);
        lockedHomeFocus = true;
    }

    private void GuardAfterWelcome(object sender, KeyRoutedEventArgs args)
    {
        if (!guardAfterWelcome || args.Key is not (Windows.System.VirtualKey.Enter or Windows.System.VirtualKey.Space)) return;
        if (args.KeyStatus.WasKeyDown || DateTimeOffset.UtcNow < guardUntil) args.Handled = true;
        else guardAfterWelcome = false;
    }

    /// <summary>Notes the version in the settings file as it is now. When that fails, the program goes on and asks again at the next start.</summary>
    private void RememberWelcome()
    {
        preferences = preferences with { WelcomeSeen = ReleaseVersion };
        try { profileStore.SavePreferences(profileStore.Preferences() with { WelcomeSeen = ReleaseVersion }); }
        catch (Exception error) { RecordWorkspaceFailure(nameof(RememberWelcome), error); }
    }

    private StackPanel WelcomeBody(Action<string> read)
    {
        TextBlock Line(string text, double size = 14, bool secondary = false)
        {
            var block = secondary ? SupportingText(text) : new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
            block.FontSize = size;
            block.TextAlignment = TextAlignment.Center;
            return block;
        }
        // A document of the program folder, or its page when this build has none.
        HyperlinkButton Local(string label, string file, string address)
        {
            var link = WebLink(label, address);
            if (!File.Exists(Path.Combine(LicensesFolder, file))) return link;
            link.NavigateUri = null;
            AutomationProperties.SetHelpText(link, "Shown here, without a connection");
            ToolTipService.SetToolTip(link, "Shown here, without a connection");
            link.Click += (_, _) => read(file);
            return link;
        }
        Grid Advice(string glyph, string text, HyperlinkButton? link = null)
        {
            var row = new Grid { ColumnSpacing = 14 };
            row.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new());
            row.Children.Add(new FontIcon { Glyph = glyph, FontSize = 20, Style = SpartaStyle("SpartaAccentIcon"), VerticalAlignment = VerticalAlignment.Top });
            var words = new StackPanel { Children = { new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap } } };
            if (link is not null) words.Children.Add(link);
            Grid.SetColumn(words, 1);
            row.Children.Add(words);
            return row;
        }

        var heading = Line($"{WelcomeTitle} {ReleaseVersion}", 28);
        heading.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        var choice = HighContrastNow ? 0 : preferences.HomeBackground;
        var links = new WrapPanel { Spacing = 20, HorizontalAlignment = HorizontalAlignment.Center };
        foreach (var link in new[]
        {
            WebLink("User Manual", HelpLinks.UserManual), WebLink("What's New", HelpLinks.WhatsNew), WebLink("FAQ", HelpLinks.Faq),
            Local("Legal Notice", LegalDocument, HelpLinks.LegalNotice), Local("Privacy Policy", PrivacyDocument, HelpLinks.Privacy)
        }) links.Children.Add(link);
        return new StackPanel
        {
            Spacing = 12, MaxWidth = 640, Children =
            {
                new StackPanel { Spacing = 2, Children =
                {
                    HeroArt(HeroKind.Locked, 150, choice is > 0 and < VaultPreferences.HomeBackgroundCount ? SceneColors(choice) : null),
                    heading, Line(Tagline, 15, secondary: true)
                } },
                Line("Sparta Vault is free, open-source software provided as-is, without warranty, to the extent permitted by applicable law."),
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Center, Children =
                {
                    new TextBlock { Text = AiStatement, VerticalAlignment = VerticalAlignment.Center }, Local("Learn more", AiDocument, HelpLinks.AiDevelopment)
                } },
                ScreenSection("Keep your vault secure",
                    Advice("\uE8D7", "Protect your master password and key file. Nobody can recover them."),
                    Advice("\uE74E", "Maintain independent encrypted backups."),
                    Advice("\uE777", "Keep Sparta Vault and Windows up to date. Sparta Vault does not look for updates and cannot tell you about a security " +
                        "correction. GitHub can: on the project page, choose Watch > Custom > Releases.", WebLink("Open the project page", HelpLinks.Project))),
                links
            }
        };
    }

    /// <summary>The shield, the name and a line below it, on the user's own vault background.</summary>
    private Grid BrandBand(string title, string line)
    {
        const double height = 124, scale = 0.2;
        var choice = HighContrastNow || preferences.HomeBackground is < 0 or >= VaultPreferences.HomeBackgroundCount ? 0 : preferences.HomeBackground;
        var band = new Grid { Height = height, CornerRadius = new CornerRadius(8) };
        if (choice != 0)
        {
            var (sky, scene, _) = SceneFor(choice, Shell.ActualTheme == ElementTheme.Dark);
            band.Background = sky;
            scene.RenderTransform = new ScaleTransform { ScaleX = scale, ScaleY = scale };
            var layer = new Canvas { Children = { scene }, IsHitTestVisible = false };
            band.SizeChanged += (_, args) =>
            {
                Canvas.SetLeft(scene, (args.NewSize.Width - SceneWidth * scale) / 2);
                Canvas.SetTop(scene, height - SceneHeight * scale);
                layer.Clip = new RectangleGeometry { Rect = new(0, 0, args.NewSize.Width, height) };
            };
            band.Children.Add(layer);
            var ground = Shell.ActualTheme == ElementTheme.Dark ? Hex("202020") : Hex("FFFFFF");
            band.Children.Add(new Border { Background = new SolidColorBrush(Windows.UI.Color.FromArgb(0x70, ground.R, ground.G, ground.B)), CornerRadius = new CornerRadius(8) });
        }
        var name = new TextBlock { Text = title, FontSize = 28, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, IsTextSelectionEnabled = true };
        AutomationProperties.SetHeadingLevel(name, AutomationHeadingLevel.Level1);
        band.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal, Spacing = 14, Padding = new Thickness(14, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center, Children =
            {
                HeroArt(HeroKind.Locked, 116, choice == 0 ? null : SceneColors(choice)),
                new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { name, new TextBlock { Text = line, TextWrapping = TextWrapping.Wrap } } }
            }
        });
        return band;
    }

    private async Task ShowAbout()
    {
        TextBlock Text(string text, bool secondary = false)
        {
            var block = secondary ? SupportingText(text) : new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
            block.IsTextSelectionEnabled = true;
            return block;
        }
        TextBlock Heading(string text)
        {
            var block = new TextBlock { Text = text, Style = SpartaStyle("SpartaSectionTitle") };
            AutomationProperties.SetHeadingLevel(block, AutomationHeadingLevel.Level2);
            return block;
        }

        var copy = IconButton("\uE8C8", "Copy version and build");
        copy.VerticalAlignment = VerticalAlignment.Center;
        copy.Click += (_, _) =>
        {
            var data = new DataPackage();
            data.SetText($"Sparta Vault {ReleaseVersion}, build {BuildRevision}");
            try
            {
                Clipboard.SetContent(data);
                Relabel(copy, "\uE73E", "Copied");
            }
            catch (System.Runtime.InteropServices.COMException) { } // Another program holds the clipboard. The text can be selected.
        };
        var links = new Grid { ColumnSpacing = 24, RowSpacing = 2 };
        links.ColumnDefinitions.Add(new());
        links.ColumnDefinitions.Add(new());
        var showLicenses = false;
        var licenses = new HyperlinkButton { Content = HelpLinks.Licenses, Padding = new Thickness(0, 2, 0, 2), MinHeight = 0 };
        AutomationProperties.SetName(licenses, HelpLinks.Licenses);
        AutomationProperties.SetHelpText(licenses, "Shown here, without a connection");
        ToolTipService.SetToolTip(licenses, "Shown here, without a connection");
        HyperlinkButton[] resources =
        [
            WebLink("Official Project", HelpLinks.Project), WebLink("User Manual", HelpLinks.UserManual), WebLink("FAQ", HelpLinks.Faq),
            WebLink("Source Code", HelpLinks.SourceCode), WebLink("Privacy Policy", HelpLinks.Privacy), WebLink("Legal Notice", HelpLinks.LegalNotice),
            WebLink("AI-Assisted Development", HelpLinks.AiDevelopment), licenses
        ];
        for (var index = 0; index < resources.Length; index++)
        {
            if (index % 2 == 0) links.RowDefinitions.Add(new() { Height = GridLength.Auto });
            Grid.SetRow(resources[index], index / 2);
            Grid.SetColumn(resources[index], index % 2);
            links.Children.Add(resources[index]);
        }

        var panel = new StackPanel
        {
            Spacing = 14, Children =
            {
                BrandBand("SPARTA VAULT", Tagline),
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children =
                {
                    new StackPanel { Spacing = 2, Children = { Text($"Version: {ReleaseVersion}"), Text($"Build: {BuildRevision}") } }, copy
                } },
                Text("A free, open-source password manager for Windows 11. Your vault stays where you choose to keep it, and works without a connection."),
                Text("It uses the open KDBX format and needs no Sparta account or cloud service."),
                Text(AiTools),
                Heading("Project resources"),
                links,
                Heading("License and notices"),
                new StackPanel { Spacing = 4, Children =
                {
                    Text(Copyright), Text($"License: {LicenseName}"),
                    Text("Provided as-is, without warranty, to the maximum extent permitted by applicable law.", secondary: true),
                    Text("Community support only. No guaranteed response or service-level agreement.", secondary: true)
                } }
            }
        };

        // The dialog's own button row splits the width in two; a single right-aligned Close button reads better.
        var close = IconAction("Close", "\uE711");
        close.MinWidth = 96;
        close.HorizontalAlignment = HorizontalAlignment.Right;
        var layout = new Grid { RowSpacing = 12, Width = 560 };
        layout.RowDefinitions.Add(new() { Height = new GridLength(1, GridUnitType.Star) });
        layout.RowDefinitions.Add(new() { Height = GridLength.Auto });
        layout.Children.Add(new ScrollViewer { Content = panel, MaxHeight = Math.Max(200, Shell.ActualHeight - 160), Padding = new Thickness(0, 0, 12, 0) });
        Grid.SetRow(close, 1);
        layout.Children.Add(close);
        var dialog = new ContentDialog { XamlRoot = Shell.XamlRoot, RequestedTheme = Shell.ActualTheme, Content = layout };
        AutomationProperties.SetName(dialog, HelpLinks.About);
        dialog.Resources["ContentDialogMaxWidth"] = 640d;
        close.Click += (_, _) => dialog.Hide();
        licenses.Click += (_, _) => { showLicenses = true; dialog.Hide(); };
        dialog.Opened += (_, _) => close.Focus(FocusState.Programmatic);
        activeDialog = dialog;
        try { await dialog.ShowAsync(); }
        finally { activeDialog = null; }
        if (showLicenses && !lockRequested && !closing) await ShowLicenses();
    }
}
