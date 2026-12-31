using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Automation;
using System.Globalization;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: revealing secrets and large type, with automatic re-hiding.
public sealed partial class MainWindow
{
    private VaultSummary? revealedVault;
    private Guid? revealedEntry;
    private DateTimeOffset passwordRevealExpires;
    private Panel? largeTypePassword;
    private static readonly FontFamily SecretTypeface = new("Cascadia Mono, Consolas");

    private void RenderSecret(TextBlock text, string value)
    {
        text.Inlines.Clear();
        text.FontFamily = SecretTypeface;
        var highContrast = new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast;
        var dark = Shell.ActualTheme == ElementTheme.Dark;
        foreach (var unit in value.EnumerateRunes())
        {
            var run = new Run { Text = unit.ToString() };
            if (!highContrast)
            {
                run.Foreground = System.Text.Rune.GetUnicodeCategory(unit) switch
                {
                    UnicodeCategory.UppercaseLetter => SecretBrush(dark, 0x89db9a, 0x23643a),
                    UnicodeCategory.DecimalDigitNumber => SecretBrush(dark, 0x9bc7ff, 0x17499b),
                    UnicodeCategory.LowercaseLetter or UnicodeCategory.OtherLetter or UnicodeCategory.NonSpacingMark or
                        UnicodeCategory.SpaceSeparator => text.Foreground,
                    _ => SecretBrush(dark, 0xffaaa5, 0x9e2d2d)
                };
            }
            text.Inlines.Add(run);
        }
    }

    private static SolidColorBrush SecretBrush(bool dark, uint darkRgb, uint lightRgb)
    {
        var color = dark ? darkRgb : lightRgb;
        return new(Windows.UI.Color.FromArgb(255, (byte)(color >> 16), (byte)(color >> 8), (byte)color));
    }
    private ContentDialog? largeTypeDialog;
    private Action? hideInlineCustomValue;
    private EntryDetails? inlineCustomDetail;
    private Action? hideDraftPassword;
    private Action? hideUnlockPassword;
    private Action? hideHistoryValues;
    private Action? hideGeneratorPassword;

    private const int RevealSeconds = 20;

    /// <summary>Starts the timer that hides every revealed secret: 20 s, or the Large Type setting for large type.</summary>
    private void ArmPasswordReveal(int seconds = RevealSeconds) => passwordRevealExpires = DateTimeOffset.UtcNow.AddSeconds(seconds);

    private int LargeTypeSeconds => Math.Clamp(preferences.LargeTypeSeconds, VaultPreferences.MinimumLargeTypeSeconds,
        VaultPreferences.MaximumLargeTypeSeconds);

    private void HidePassword(object sender, RoutedEventArgs args) => RetirePasswordReveal();

    private void RetirePasswordReveal()
    {
        revealedVault = null;
        revealedEntry = null;
        if (PasswordValue is null) return;
        PasswordValue.Inlines.Clear();
        PasswordValue.Text = "";
        PasswordValue.Visibility = Visibility.Collapsed;
        PasswordMask.Visibility = Visibility.Visible;
        HidePasswordAction.Visibility = Visibility.Collapsed;
        RevealPasswordAction.Visibility = Visibility.Visible;
        largeTypePassword?.Children.Clear();
        largeTypeDialog?.Hide();
        hideInlineCustomValue?.Invoke();
        hideDraftPassword?.Invoke();
        hideUnlockPassword?.Invoke();
        hideHistoryValues?.Invoke();
        hideConflictValues?.Invoke();
        hideGeneratorPassword?.Invoke();
    }

    private void CheckPasswordSelection()
    {
        if (revealedEntry is { } id && (model.Detail?.Summary.Id != id || model.Active != revealedVault))
            RetirePasswordReveal();
    }

    private async Task RevealEntryPassword()
    {
        if (model.Active is not { } active || model.Detail?.Summary is not { } entry || lockRequested) return;
        var value = await model.Session.RevealPasswordAsync(entry.Id, shutdown.Token);
        if (lockRequested || model.Active != active || model.Detail?.Summary.Id != entry.Id || value.Length == 0) return;
        revealedVault = active;
        revealedEntry = entry.Id;
        RenderSecret(PasswordValue, value);
        RevealPasswordAction.Visibility = Visibility.Collapsed;
        PasswordValue.Visibility = Visibility.Visible;
        PasswordMask.Visibility = Visibility.Collapsed;
        HidePasswordAction.Visibility = Visibility.Visible;
        ArmPasswordReveal();
    }

    private async void LargeType(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Active is not { } active || model.Detail?.Summary is not { } entry || lockRequested) return;
        var value = await model.Session.RevealPasswordAsync(entry.Id, shutdown.Token);
        if (lockRequested || model.Active != active || model.Detail?.Summary.Id != entry.Id || value.Length == 0) return;
        RetirePasswordReveal();
        var contents = BuildLargeTypeCells(value);
        largeTypePassword = contents;
        var scroll = new ScrollViewer { Content = contents, MaxHeight = 460 };
        revealedVault = active;
        revealedEntry = entry.Id;
        ArmPasswordReveal(LargeTypeSeconds);
        try
        {
            var opening = Show("Password in large type", scroll);
            largeTypeDialog = activeDialog;
            await opening;
        }
        finally
        {
            contents.Children.Clear();
            largeTypeDialog = null;
            largeTypePassword = null;
            RetirePasswordReveal();
        }
    });

    private Panel BuildLargeTypeCells(string value)
    {
        var contents = new VariableSizedWrapGrid
            { Orientation = Orientation.Horizontal, ItemWidth = 64, ItemHeight = 82, MaxWidth = 512 };
        var items = StringInfo.GetTextElementEnumerator(value);
        var position = 0;
        while (items.MoveNext())
        {
            position++;
            var character = items.GetTextElement();
            var (glyph, name) = character switch
            {
                " " => ("␣", "space"), "\t" => ("⇥", "tab"), "\r" or "\n" or "\r\n" => ("↵", "line break"),
                _ => (character, character)
            };
            var label = new TextBlock { FontSize = 13, HorizontalAlignment = HorizontalAlignment.Center, Text = position.ToString() };
            var secret = new TextBlock { FontSize = 27, HorizontalAlignment = HorizontalAlignment.Center };
            RenderSecret(secret, glyph);
            var stack = new StackPanel { Spacing = 5, VerticalAlignment = VerticalAlignment.Center };
            stack.Children.Add(label);
            stack.Children.Add(secret);
            var cell = new Border { Child = stack, Margin = new Thickness(2), CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1), BorderBrush = label.Foreground };
            AutomationProperties.SetName(cell, $"Position {position}, {name}");
            contents.Children.Add(cell);
        }
        return contents;
    }
}
