using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: Quick Generator, password settings and the strength meters.
public sealed partial class MainWindow
{
    /// <summary>The password options shared by Settings (the defaults), Quick Generator and the entry editor.</summary>
    private sealed record PasswordOptionsEditor(FrameworkElement View, Control InitialFocus, Func<PasswordOptions> Read,
        Action<PasswordOptions> Load, Func<string?> Validate);

    private PasswordOptionsEditor BuildPasswordOptionsEditor(PasswordOptions initial, Action? changed = null)
    {
        var style = new RadioButtons { Header = "Type", MaxColumns = 2 };
        style.Items.Add("Random characters");
        style.Items.Add("Words (passphrase)");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(style, "Password type");

        var length = new NumberBox { Header = "Length", Minimum = 12, Maximum = 128, Width = 144, HorizontalAlignment = HorizontalAlignment.Left,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline };
        var upper = new CheckBox { Content = "Uppercase letters (A–Z)" };
        var lower = new CheckBox { Content = "Lowercase letters (a–z)" };
        var digits = new CheckBox { Content = "Digits (0–9)" };
        var symbols = new CheckBox { Content = "Special characters" };
        var ambiguous = new CheckBox { Content = "Exclude look-alike characters (0 O o 1 l I |)" };
        var approved = new TextBox { Header = "Approved special characters", MaxLength = 128, FontFamily = SecretTypeface };
        var excluded = new TextBox { Header = "Always exclude these characters", MaxLength = 255, FontFamily = SecretTypeface };
        var classes = new Grid { ColumnSpacing = 12 };
        classes.ColumnDefinitions.Add(new());
        classes.ColumnDefinitions.Add(new());
        var left = new StackPanel { Children = { upper, digits } };
        var right = new StackPanel { Children = { lower, symbols } };
        Grid.SetColumn(right, 1);
        classes.Children.Add(left);
        classes.Children.Add(right);
        var characters = new StackPanel { Spacing = 10, Children = { length, classes, ambiguous, approved, excluded } };

        var wordCount = new NumberBox { Header = "Number of words", Minimum = PasswordTools.MinimumWords, Maximum = PasswordTools.MaximumWords,
            Width = 144, HorizontalAlignment = HorizontalAlignment.Left, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline };
        var wordList = new ComboBox { Header = "Word list", MinWidth = 240 };
        foreach (var (_, name) in PasswordTools.WordLists) wordList.Items.Add(name);
        var capitalize = new CheckBox { Content = "Capitalize each word" };
        var mixSeparators = new CheckBox { Content = "Mix separators ( . - _ ) between words" };
        var number = new CheckBox { Content = "Add one digit to a random word" };
        var words = new StackPanel { Spacing = 10, Children = { wordCount, wordList, mixSeparators, capitalize, number,
            SupportingText("Words use plain letters only and are joined by hyphens, for example correct-horse-battery-staple, or by a " +
                "random mix of . - and _ (correct.horse_battery-staple), which adds a little strength. Clear the mix for apps that accept " +
                "only hyphens. A Spanish word list is not available yet.") } };

        var strength = SupportingText("");
        var meter = StrengthMeter();
        var loading = false;

        PasswordOptions Read() => new((int)length.Value, upper.IsChecked == true, lower.IsChecked == true,
            digits.IsChecked == true, symbols.IsChecked == true, ambiguous.IsChecked == true, approved.Text, excluded.Text,
            style.SelectedIndex == 1 ? PasswordStyle.Words : PasswordStyle.Characters, (int)wordCount.Value, capitalize.IsChecked == true,
            number.IsChecked == true, PasswordTools.WordLists[Math.Max(0, wordList.SelectedIndex)].Code, mixSeparators.IsChecked == true);
        string? Validate()
        {
            if (style.SelectedIndex == 1)
            {
                if (!WholeInRange(wordCount.Value, PasswordTools.MinimumWords, PasswordTools.MaximumWords))
                    return $"Choose from {PasswordTools.MinimumWords} to {PasswordTools.MaximumWords} words.";
            }
            else if (!WholeInRange(length.Value, 12, 128)) return "Choose a length from 12 to 128.";
            try { PasswordTools.Validate(Read()); }
            catch (ArgumentException failure) { return failure.Message; }
            return null;
        }
        void Update()
        {
            characters.Visibility = style.SelectedIndex == 1 ? Visibility.Collapsed : Visibility.Visible;
            words.Visibility = style.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            if (Validate() is null)
            {
                var bits = PasswordTools.EntropyBits(Read());
                var level = meter.Show(bits);
                strength.Text = $"{StrengthLevels[level].Label}: about {bits:0} bits of randomness. {StrengthLevels[level].Advice}";
            }
            else
            {
                meter.Show(null);
                strength.Text = "";
            }
            if (!loading) changed?.Invoke();
        }
        void Load(PasswordOptions source)
        {
            loading = true;
            style.SelectedIndex = source.Style == PasswordStyle.Words ? 1 : 0;
            length.Value = source.Length;
            upper.IsChecked = source.Upper;
            lower.IsChecked = source.Lower;
            digits.IsChecked = source.Digits;
            symbols.IsChecked = source.Symbols;
            ambiguous.IsChecked = source.ExcludeAmbiguous;
            approved.Text = source.ApprovedSymbols ?? PasswordTools.StandardSymbols;
            excluded.Text = source.Excluded;
            wordCount.Value = source.WordCount;
            wordList.SelectedIndex = Math.Max(0, PasswordTools.WordLists.ToList().FindIndex(item => item.Code == source.WordList));
            capitalize.IsChecked = source.CapitalizeWords;
            number.IsChecked = source.AddNumber;
            mixSeparators.IsChecked = source.MixSeparators;
            loading = false;
            Update();
        }
        style.SelectionChanged += (_, _) => Update();
        foreach (var box in new[] { length, wordCount }) box.ValueChanged += (_, _) => Update();
        foreach (var box in new[] { upper, lower, digits, symbols, ambiguous, capitalize, number, mixSeparators })
        {
            box.Checked += (_, _) => Update();
            box.Unchecked += (_, _) => Update();
        }
        foreach (var text in new[] { approved, excluded }) text.TextChanged += (_, _) => Update();
        wordList.SelectionChanged += (_, _) => Update();

        var view = new StackPanel { Spacing = 12, Children = { style, characters, words,
            new StackPanel { Spacing = 6, Children = { meter.View, strength } } } };
        Load(initial);
        return new(view, style, Read, Load, Validate);
    }

    /// <summary>
    /// Strength bands by estimated bits of randomness, weakest first, with the meter colour of each. The scale assumes the
    /// worst case, an offline attack on a stolen password database: 80 bits is the old minimum security level, 112 bits
    /// is NIST's minimum from 2031, and 128 bits matches AES-128, beyond which more length adds no practical security.
    /// A generated 13-character password (about 84 bits) is Good; 16 characters reach Strong and 20 reach Excellent.
    /// </summary>
    private static readonly (double Below, string Label, string Advice, Windows.UI.Color Color)[] StrengthLevels =
    [
        (64, "Weak", "Too easy to guess offline. Use more characters or words.", Windows.UI.Color.FromArgb(255, 0xD1, 0x34, 0x38)),
        (80, "Fair", "Only where the site limits sign-in attempts. Longer is better.", Windows.UI.Color.FromArgb(255, 0xF7, 0x63, 0x0C)),
        (96, "Good", "Fine for everyday accounts.", Windows.UI.Color.FromArgb(255, 0xE8, 0xA3, 0x00)),
        (112, "Strong", "Suitable for important accounts.", Windows.UI.Color.FromArgb(255, 0x8C, 0xBD, 0x18)),
        (128, "Very strong", "Suitable for email, banking and other critical accounts.", Windows.UI.Color.FromArgb(255, 0x3A, 0x9E, 0x3A)),
        (double.PositiveInfinity, "Excellent", "Beyond the reach of brute-force guessing. Suitable for a master password.",
            Windows.UI.Color.FromArgb(255, 0x10, 0x7C, 0x10)),
    ];

    /// <summary>
    /// Master password bands, by Sparta's estimate of a typed password (<see cref="PasswordEstimate"/>). They sit about 20
    /// bits below the generator's because every guess at a master password must run Argon2id (64 MiB, 4 iterations by
    /// default), roughly a million times the work of a fast hash. The default six-word passphrase (about 88 bits) is Strong.
    /// </summary>
    private static readonly (double Below, string Label, string Advice, Windows.UI.Color Color)[] MasterStrengthLevels =
    [
        (45, "Weak", "Could be guessed quickly from a stolen copy of the vault. Add more random words.", StrengthLevels[0].Color),
        (60, "Fair", "Stops casual guessing only. Your master password protects everything, so make it longer.", StrengthLevels[1].Color),
        (72, "Good", "Acceptable. One more random word would make it Strong.", StrengthLevels[2].Color),
        (85, "Strong", "Recommended for a master password.", StrengthLevels[3].Color),
        (100, "Very strong", "Far beyond today's guessing capacity, even against a stolen vault.", StrengthLevels[4].Color),
        (double.PositiveInfinity, "Excellent", "As strong as it needs to be. Make sure you can remember it.", StrengthLevels[5].Color),
    ];

    /// <summary>
    /// The master password meter under a new master password (Create Vault, Import, Change master password): the estimate
    /// band and advice, and whether the confirmation matches. Everything runs on the boxes' current text and keeps no copy.
    /// </summary>
    private static FrameworkElement MasterPasswordStrength(PasswordBox password, PasswordBox? confirm)
    {
        var meter = StrengthMeter(MasterStrengthLevels);
        var advice = new TextBlock { Style = SpartaStyle("SpartaSupportingText") };
        var matchIcon = new FontIcon { FontSize = 14, VerticalAlignment = VerticalAlignment.Center };
        var matchText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        var match = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { matchIcon, matchText } };
        void Update()
        {
            if (password.Password.Length == 0)
            {
                meter.Show(null);
                advice.Text = "Use six or more random words (Quick Generator can suggest some) or 16 or more random characters. " +
                    "Sparta cannot recover a forgotten master password.";
            }
            else
            {
                var level = meter.Show(PasswordEstimate.Bits(password.Password));
                advice.Text = $"{MasterStrengthLevels[level].Label}: {MasterStrengthLevels[level].Advice}";
            }
            if (confirm is null) return;
            var matches = confirm.Password.Length > 0 && confirm.Password == password.Password;
            match.Visibility = confirm.Password.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            matchIcon.Glyph = matches ? "" : "";
            matchIcon.Style = SpartaStyle(matches ? "SpartaHealthGood" : "SpartaSeverityHigh");
            matchText.Text = matches ? "The passwords match" : "The passwords do not match yet";
        }
        password.PasswordChanged += (_, _) => Update();
        if (confirm is not null) confirm.PasswordChanged += (_, _) => Update();
        Update();
        // The meter fills the form's width up to 600 pixels instead of shrinking to its labels.
        var track = new Grid();
        track.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star), MaxWidth = 600 });
        track.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        meter.View.HorizontalAlignment = HorizontalAlignment.Stretch;
        track.Children.Add(meter.View);
        var view = new StackPanel { Spacing = 6, Children = { track, advice } };
        if (confirm is not null) view.Children.Add(match);
        return view;
    }

    /// <summary>
    /// 1.1.3: the strength of an entry password or protected custom field while editing: the generator's bands applied to
    /// Sparta's estimate of a typed value (<see cref="PasswordEstimate"/>, conservative: it looks for words, keyboard runs,
    /// repeats and years). Hidden while the box is empty. It reads the box's current text on each change and keeps no copy;
    /// only the band name and the estimate in bits are shown.
    /// </summary>
    private static FrameworkElement EntryPasswordStrength(PasswordBox box, string name)
    {
        var meter = StrengthMeter(StrengthLevels);
        var advice = new TextBlock { Style = SpartaStyle("SpartaSupportingText"), TextWrapping = TextWrapping.Wrap };
        var view = new StackPanel { Spacing = 4, Children = { meter.View, advice } };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(view, $"{name} strength");
        void Update()
        {
            if (box.Password.Length == 0)
            {
                meter.Show(null);
                view.Visibility = Visibility.Collapsed;
                advice.Text = "";
                return;
            }
            var bits = PasswordEstimate.Bits(box.Password);
            var level = meter.Show(bits);
            advice.Text = $"{StrengthLevels[level].Label}: about {bits:0} bits. {StrengthLevels[level].Advice}";
            view.Visibility = Visibility.Visible;
        }
        box.PasswordChanged += (_, _) => Update();
        box.Loaded += (_, _) => Update();
        Update();
        return view;
    }

    private sealed record StrengthMeterView(FrameworkElement View, Func<double?, int> Show);

    /// <summary>
    /// A six-segment colour bar with the band names under it. Segments up to the current band take that band's colour;
    /// the current name is bold. The accessible name states the band.
    /// </summary>
    private static StrengthMeterView StrengthMeter((double Below, string Label, string Advice, Windows.UI.Color Color)[]? bands = null)
    {
        var levels = bands ?? StrengthLevels;
        var grid = new Grid { ColumnSpacing = 4, RowSpacing = 4, MaxWidth = 600, HorizontalAlignment = HorizontalAlignment.Left };
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        var bars = new Border[levels.Length];
        var names = new TextBlock[levels.Length];
        for (var index = 0; index < levels.Length; index++)
        {
            grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            bars[index] = new Border { Height = 6, CornerRadius = new CornerRadius(3), Style = SpartaStyle("SpartaMeterTrack") };
            names[index] = new TextBlock { Text = levels[index].Label, FontSize = 12, HorizontalAlignment = HorizontalAlignment.Center,
                Style = SpartaStyle("SpartaSupportingText") };
            Grid.SetColumn(bars[index], index);
            Grid.SetColumn(names[index], index);
            Grid.SetRow(names[index], 1);
            grid.Children.Add(bars[index]);
            grid.Children.Add(names[index]);
        }
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(grid, "Strength");
        int Show(double? bits)
        {
            var level = bits is { } value ? Array.FindIndex(levels, band => value < band.Below) : -1;
            for (var index = 0; index < bars.Length; index++)
            {
                if (index <= level) bars[index].Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(levels[level].Color);
                else bars[index].ClearValue(Border.BackgroundProperty);
                names[index].FontWeight = index == level ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal;
            }
            grid.Visibility = level < 0 ? Visibility.Collapsed : Visibility.Visible;
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetItemStatus(grid, level < 0 ? "" : levels[level].Label);
            return level;
        }
        return new(grid, Show);
    }

    private PasswordOptions DefaultPasswordOptions() =>
        (preferences.GeneratorPolicy ?? new()) with { Length = preferences.GeneratorLength };

    /// <summary>
    /// Quick Generator (from the ? menu) and the entry editor's generator. Options start from the defaults in Settings and
    /// apply to this password only: the defaults never change here.
    /// </summary>
    private async Task<string?> PasswordPolicyScreen(bool editing = false)
    {
        var preview = new PasswordBox { Header = editing ? "Generated password" : "Generated value", PasswordRevealMode = PasswordRevealMode.Hidden,
            FontFamily = SecretTypeface, IsTabStop = false, IsHitTestVisible = false };
        var revealed = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed, VerticalAlignment = VerticalAlignment.Bottom,
            Padding = new Thickness(10, 5, 6, 5), MaxHeight = 72 };
        var reveal = IconToggle("", "Reveal password");
        var regenerate = IconButton("", "Generate another");
        var error = SupportingText("");
        error.Visibility = Visibility.Collapsed;
        string? generated = null;
        PasswordOptionsEditor? editor = null;

        void Hide()
        {
            reveal.IsChecked = false;
            revealed.Inlines.Clear();
        }
        reveal.Checked += (_, _) =>
        {
            RenderSecret(revealed, preview.Password);
            Relabel(reveal, "", "Hide password");
            revealed.Visibility = Visibility.Visible;
            preview.Opacity = 0;
            ArmPasswordReveal();
        };
        reveal.Unchecked += (_, _) =>
        {
            revealed.Inlines.Clear();
            Relabel(reveal, "", "Reveal password");
            revealed.Visibility = Visibility.Collapsed;
            preview.Opacity = 1;
        };
        void Regenerate()
        {
            if (editor is null) return;
            var wasRevealed = reveal.IsChecked == true;
            Hide();
            preview.Password = "";
            generated = null;
            error.Text = editor.Validate() ?? "";
            error.Visibility = error.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            if (error.Text.Length != 0) return;
            preview.Password = generated = PasswordTools.Generate(editor.Read());
            if (wasRevealed) reveal.IsChecked = true;
        }
        regenerate.Click += (_, _) => Regenerate();
        // Every option change produces a new value, so the value shown always matches the options shown.
        editor = BuildPasswordOptionsEditor(DefaultPasswordOptions(), Regenerate);

        var previewRow = new Grid { ColumnSpacing = 4 };
        previewRow.ColumnDefinitions.Add(new());
        previewRow.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        previewRow.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        var previewContent = new Grid { Children = { preview, revealed } };
        reveal.VerticalAlignment = regenerate.VerticalAlignment = VerticalAlignment.Bottom;
        Grid.SetColumn(reveal, 1);
        Grid.SetColumn(regenerate, 2);
        previewRow.Children.Add(previewContent);
        previewRow.Children.Add(reveal);
        previewRow.Children.Add(regenerate);
        var panel = Panel();
        if (!editing)
            panel.Children.Add(SupportingText("Generate a password or passphrase to copy into another app. These options apply only here; " +
                "change the defaults in Settings > Password Settings."));
        panel.Children.Add(previewRow);
        panel.Children.Add(error);
        panel.Children.Add(ScreenSection("Options", editor.View));
        Regenerate();
        try
        {
            var dialog = new ContentDialog { Title = editing ? "Generate Password" : "Quick Generator", XamlRoot = Shell.XamlRoot,
                RequestedTheme = Shell.ActualTheme, PrimaryButtonText = editing ? "Use Password" : "Copy",
                CloseButtonText = editing ? "Cancel" : "Close", DefaultButton = ContentDialogButton.Primary,
                Content = new ScrollViewer { Content = panel, MaxHeight = Math.Max(110, Shell.ActualHeight - 230) } };
            dialog.Resources["ContentDialogMaxWidth"] = 640d;
            DecorateDialogButtons(dialog);
            hideGeneratorPassword = Hide;
            dialog.PrimaryButtonClick += (_, args) =>
            {
                error.Text = editor.Validate() ?? (generated is null ? "Generate a value first." : "");
                args.Cancel = error.Text.Length > 0;
                error.Visibility = args.Cancel ? Visibility.Visible : Visibility.Collapsed;
            };
            activeDialog = dialog;
            ContentDialogResult result;
            try { result = await dialog.ShowAsync(); }
            finally { activeDialog = null; }
            return result == ContentDialogResult.Primary && !lockRequested ? generated : null;
        }
        finally { Hide(); hideGeneratorPassword = null; generated = null; preview.Password = ""; }
    }
}
