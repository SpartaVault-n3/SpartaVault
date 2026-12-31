using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: 1.1 A2, one-time passwords in the entry view. Each TOTP source the entry holds (EntryDetails.
// OneTimePasswords) gets a row with its label, the current code, the seconds it stays valid and a Copy button. Codes come
// from Core one at a time (the secret never reaches the UI), refresh when they expire, and are cleared from the view when
// the entry changes, the vault locks or the window closes. Copy uses the protected clipboard path (CopySecret).
public sealed partial class MainWindow
{
    /// <summary>One one-time password in the entry view: its controls and the code they show.</summary>
    private sealed class OneTimePasswordRow
    {
        public required OneTimePasswordField Source { get; init; }
        public required TextBlock Code { get; init; }
        public required TextBlock Remaining { get; init; }
        public required ProgressBar Validity { get; init; }
        public required Button Copy { get; init; }
        public TotpCode? Current { get; set; }
        public bool Fetching { get; set; }
    }

    private readonly List<OneTimePasswordRow> oneTimePasswordRows = [];
    private EntryDetails? oneTimePasswordDetail;
    private DispatcherQueueTimer? oneTimePasswordTimer;
    private int oneTimePasswordGeneration;

    private void RefreshOneTimePasswords()
    {
        var detail = lockRequested || closing ? null : model.Detail;
        if (ReferenceEquals(detail, oneTimePasswordDetail)) return;
        ClearOneTimePasswords();
        oneTimePasswordDetail = detail;
        if (detail is null || detail.OneTimePasswords.Count == 0) return;
        foreach (var source in detail.OneTimePasswords) OneTimePasswordRows.Children.Add(BuildOneTimePasswordRow(source));
        OneTimePasswordRows.Visibility = Visibility.Visible;
        oneTimePasswordTimer ??= DispatcherQueue.CreateTimer();
        oneTimePasswordTimer.Interval = TimeSpan.FromSeconds(1);
        oneTimePasswordTimer.Tick -= OneTimePasswordTick;
        oneTimePasswordTimer.Tick += OneTimePasswordTick;
        oneTimePasswordTimer.Start();
        UpdateOneTimePasswords();
    }

    private void ClearOneTimePasswords()
    {
        oneTimePasswordGeneration++;
        oneTimePasswordTimer?.Stop();
        foreach (var row in oneTimePasswordRows)
        {
            row.Current = null;
            row.Code.Text = "";
        }
        oneTimePasswordRows.Clear();
        OneTimePasswordRows.Children.Clear();
        OneTimePasswordRows.Visibility = Visibility.Collapsed;
        oneTimePasswordDetail = null;
    }

    private void OneTimePasswordTick(DispatcherQueueTimer sender, object args)
    {
        if (lockRequested || closing || !ReferenceEquals(model.Detail, oneTimePasswordDetail))
        {
            ClearOneTimePasswords();
            return;
        }
        UpdateOneTimePasswords();
    }

    private void UpdateOneTimePasswords()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var row in oneTimePasswordRows.Where(row => row.Source.Supported))
        {
            if (row.Current is not { } code || now >= code.ValidUntil)
            {
                row.Current = null;
                row.Code.Text = "";
                row.Copy.IsEnabled = false;
                _ = FetchOneTimePassword(row);
                continue;
            }
            var seconds = Math.Max(0, (int)Math.Ceiling((code.ValidUntil - now).TotalSeconds));
            row.Remaining.Text = seconds == 1 ? "1 second left" : $"{seconds} seconds left";
            row.Validity.Maximum = code.Period;
            row.Validity.Value = Math.Min(seconds, code.Period);
        }
    }

    private async Task FetchOneTimePassword(OneTimePasswordRow row)
    {
        if (row.Fetching || oneTimePasswordDetail is not { } detail) return;
        row.Fetching = true;
        var generation = oneTimePasswordGeneration;
        try
        {
            var code = await model.Session.OneTimePasswordAsync(detail.Summary.Id, row.Source.Field, DateTimeOffset.UtcNow, shutdown.Token);
            if (generation != oneTimePasswordGeneration || lockRequested || closing) return;
            row.Current = code;
            row.Code.Text = Grouped(code.Code);
            row.Copy.IsEnabled = true;
            UpdateOneTimePasswords();
        }
        catch (Exception error) when (error is VaultOperationException or OperationCanceledException or InvalidOperationException)
        {
            if (generation != oneTimePasswordGeneration) return;
            row.Code.Text = "";
            row.Remaining.Text = "Sparta cannot generate a code for this one-time password.";
        }
        finally { row.Fetching = false; }
    }

    // "123 456" and "1234 5678" read more easily; Copy always copies the digits alone.
    private static string Grouped(string code) => code.Length switch
    {
        6 => $"{code[..3]} {code[3..]}",
        7 => $"{code[..3]} {code[3..]}",
        8 => $"{code[..4]} {code[4..]}",
        _ => code
    };

    private FrameworkElement BuildOneTimePasswordRow(OneTimePasswordField source)
    {
        var label = new TextBlock { Text = source.Label, FontSize = 12, Foreground = SecondaryText() };
        var account = new TextBlock { Text = source.Account, FontSize = 12, Foreground = SecondaryText(), TextTrimming = TextTrimming.CharacterEllipsis,
            Visibility = source.Account.Length > 0 ? Visibility.Visible : Visibility.Collapsed };
        var code = new TextBlock { FontSize = 22, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"), IsTextSelectionEnabled = false };
        AutomationProperties.SetName(code, $"{source.Label} code");
        var remaining = new TextBlock { FontSize = 12, Foreground = SecondaryText(), TextWrapping = TextWrapping.Wrap };
        var validity = new ProgressBar { Minimum = 0, Maximum = 30, Height = 3, Margin = new Thickness(0, 2, 0, 0) };
        AutomationProperties.SetAccessibilityView(validity, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        var copy = new Button { Style = (Style)Application.Current.Resources["SpartaIconButton"], Content = "\uE8C8", IsEnabled = false,
            VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(copy, $"Copy {source.Label} code");
        ToolTipService.SetToolTip(copy, "Copy code");
        var text = new StackPanel { Spacing = 2, Children = { label, account } };
        if (source.Supported)
        {
            text.Children.Add(code);
            text.Children.Add(validity);
            text.Children.Add(remaining);
        }
        else
        {
            remaining.Text = "This one-time password uses a format Sparta cannot generate codes for. The stored field is unchanged.";
            text.Children.Add(remaining);
            copy.Visibility = Visibility.Collapsed;
        }
        // A2: a secret stored without KDBX protection (extra 1Password one-time passwords imported by 1.0) is reported, and
        // protected only when the user asks, for this entry alone. Nothing is rewritten in bulk.
        if (source.Unprotected)
        {
            var notice = new TextBlock { FontSize = 12, Foreground = SecondaryText(), TextWrapping = TextWrapping.Wrap,
                Text = "This one-time password's secret is stored without protection." };
            var protect = new HyperlinkButton { Content = "Protect secret", Padding = new Thickness(0), IsEnabled = model.CanEditEntry };
            AutomationProperties.SetName(protect, $"Protect the secret of {source.Label}");
            ToolTipService.SetToolTip(protect, "Stores this secret as a protected value, like a password. The code does not change, " +
                "and KeePassXC and Strongbox read it as before.");
            protect.Click += async (_, _) => await Execute(async () =>
            {
                if (oneTimePasswordDetail is not { } detail || lockRequested) return;
                if (await model.Session.ProtectOneTimePasswordAsync(detail.Summary.Id, source.Field, shutdown.Token))
                    await SaveAndRefresh("One-time password protected");
            });
            text.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { notice, protect } });
        }
        var row = new OneTimePasswordRow { Source = source, Code = code, Remaining = remaining, Validity = validity, Copy = copy };
        copy.Click += async (sender, _) => await Execute(async () =>
        {
            if (row.Current is not { } current || DateTimeOffset.UtcNow >= current.ValidUntil || oneTimePasswordDetail is not { } detail) return;
            // The code is fetched again so a code about to expire is not copied.
            var fresh = await model.Session.OneTimePasswordAsync(detail.Summary.Id, source.Field, DateTimeOffset.UtcNow, shutdown.Token);
            if (!ReferenceEquals(oneTimePasswordDetail, detail) || lockRequested) return;
            CopySecret(fresh.Code);
            ShowCopied(sender);
        });
        oneTimePasswordRows.Add(row);
        var grid = new Grid { ColumnSpacing = 8 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(text);
        Grid.SetColumn(copy, 1);
        grid.Children.Add(copy);
        return new Border { Padding = new Thickness(13, 8, 13, 8), CornerRadius = new CornerRadius(8), BorderThickness = new Thickness(1),
            Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
            BorderBrush = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"], Child = grid };
    }

    private static Microsoft.UI.Xaml.Media.Brush SecondaryText() =>
        (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
}
