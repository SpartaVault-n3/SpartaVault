using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// Password Health: one table row per entry with its most urgent issue first. Each row opens the entry or marks it as reviewed
// (KeePassXC's "exclude from reports" flag, saved with the entry); reviewed entries are listed on request and can be restored.
public sealed partial class MainWindow
{
    private const string HealthAbout = "Sparta checks every entry in this vault, on this computer only: reused, short (under 12 " +
        "characters) and missing passwords, and entries past their expiry date. A reused password matters most: if one site leaks " +
        "it, every account sharing it is exposed. Nothing is sent anywhere.";

    /// <summary>One entry with all its findings, as Password Health lists it.</summary>
    private sealed record HealthRow(Guid Entry, string Title, string UserName, HealthSeverity Severity, string Issues, string Details,
        bool Reviewed, bool Archived);

    private static IReadOnlyList<HealthRow> HealthRows(IEnumerable<PasswordHealth> issues) => issues
        .GroupBy(issue => issue.Entry)
        .Select(entry =>
        {
            var ordered = entry.OrderBy(issue => issue.Severity).ToArray();
            return new HealthRow(entry.Key, ordered[0].Title, ordered[0].UserName, ordered[0].Severity,
                string.Join(", ", ordered.Select(issue => issue.Issue)), string.Join(" · ", ordered.Select(issue => issue.Detail)),
                ordered[0].Reviewed, ordered[0].Archived);
        })
        .OrderBy(row => row.Severity).ThenBy(row => row.Title, StringComparer.CurrentCultureIgnoreCase)
        .ToArray();

    private static (string Glyph, string Style, string Name) SeverityLook(HealthSeverity severity) => severity switch
    {
        HealthSeverity.High => ("", "SpartaSeverityHigh", "High"),
        HealthSeverity.Medium => ("", "SpartaSeverityMedium", "Medium"),
        _ => ("", "SpartaSeverityLow", "Low")
    };

    private static StackPanel SeverityLabel(HealthSeverity severity)
    {
        var (glyph, style, name) = SeverityLook(severity);
        return new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center,
            Children = { new FontIcon { Glyph = glyph, FontSize = 16, Style = SpartaStyle(style) }, new TextBlock { Text = name } } };
    }

    private async Task ShowSecurityAssessment()
    {
        var rows = HealthRows(await model.Session.HealthAsync(shutdown.Token));
        Guid? target = null;
        var overview = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 22 };
        var heading = new TextBlock { Style = SpartaStyle("SpartaSectionTitle") };
        AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level2);
        var table = new StackPanel();
        AutomationProperties.SetName(table, "Entries to review");
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var showReviewed = new CheckBox();
        showReviewed.Checked += (_, _) => Render();
        showReviewed.Unchecked += (_, _) => Render();

        void Render()
        {
            var open = rows.Where(row => !row.Reviewed).ToArray();
            var reviewed = rows.Count(row => row.Reviewed);
            heading.Text = open.Length switch { 0 => "No issues to review", 1 => "1 entry to review", _ => $"{open.Length} entries to review" };
            overview.Children.Clear();
            foreach (var severity in new[] { HealthSeverity.High, HealthSeverity.Medium, HealthSeverity.Low })
            {
                var count = open.Count(row => row.Severity == severity);
                var chip = SeverityLabel(severity);
                ((TextBlock)chip.Children[1]).Text = $"{count} {SeverityLook(severity).Name.ToLowerInvariant()}";
                chip.Opacity = count == 0 ? 0.55 : 1;
                overview.Children.Add(chip);
            }
            showReviewed.Content = reviewed == 1 ? "Show 1 reviewed entry" : $"Show {reviewed} reviewed entries";
            showReviewed.Visibility = reviewed == 0 ? Visibility.Collapsed : Visibility.Visible;

            table.Children.Clear();
            var header = HealthTableRow(Header("Severity"), Header("Entry"), Header("Issue"), Header("Actions"));
            header.Style = SpartaStyle("SpartaTableHeader");
            table.Children.Add(header);
            var shown = showReviewed.IsChecked == true ? rows : open;
            if (shown.Count == 0)
            {
                table.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Margin = new Thickness(12, 14, 12, 14),
                    Children =
                    {
                        new FontIcon { Glyph = "", FontSize = 16, Style = SpartaStyle("SpartaHealthGood") },
                        SupportingText(reviewed == 0 ? "Every entry passed these checks." : "Every remaining entry passed these checks.")
                    } });
                return;
            }
            foreach (var row in shown) table.Children.Add(Row(row));
        }

        static TextBlock Header(string text) => new() { Text = text, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold };

        Border Row(HealthRow row)
        {
            var entry = new StackPanel { Spacing = 1, VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new TextBlock { Text = row.Title.Length == 0 ? "(untitled)" : row.Title, TextTrimming = TextTrimming.CharacterEllipsis }
            } };
            if (row.UserName.Length != 0)
                entry.Children.Add(new TextBlock { Text = row.UserName, Style = SpartaStyle("SpartaSupportingText"),
                    TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis });
            var issue = new StackPanel { Spacing = 1, VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new TextBlock { Text = row.Issues, TextWrapping = TextWrapping.Wrap },
                SupportingText((row.Archived ? "Archived · " : "") + (row.Reviewed ? "Reviewed · " : "") + row.Details)
            } };
            var name = row.Title.Length == 0 ? "untitled entry" : row.Title;
            var open = IconButton("", $"Open {name}");
            open.Click += (_, _) => { target = row.Entry; CompleteScreen(ContentDialogResult.Secondary); };
            var review = row.Reviewed ? IconButton("", $"Review {name} again") : IconButton("", $"Mark {name} as reviewed");
            review.IsEnabled = model.CanEditVault && !row.Archived;
            review.Click += async (_, _) => await MarkReviewed(row, !row.Reviewed, review);
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, VerticalAlignment = VerticalAlignment.Center,
                Children = { open, review } };
            var line = HealthTableRow(SeverityLabel(row.Severity), entry, issue, actions);
            if (row.Reviewed) line.Opacity = 0.7;
            AutomationProperties.SetName(line, $"{SeverityLook(row.Severity).Name} severity, {name}, {row.Issues}");
            return line;
        }

        async Task MarkReviewed(HealthRow row, bool reviewed, Button source)
        {
            if (lockRequested || !model.CanEditVault) return;
            source.IsEnabled = false;
            try
            {
                await model.Session.SetHealthReviewedAsync(row.Entry, reviewed, shutdown.Token);
                await SaveAndRefresh(reviewed ? "Entry marked as reviewed" : "Entry restored to Password Health");
                if (lockRequested) return;
                rows = HealthRows(await model.Session.HealthAsync(shutdown.Token));
                status.Text = reviewed
                    ? $"{row.Title} is marked as reviewed and no longer counted. Edit Entry shows the mark and can clear it."
                    : $"{row.Title} is counted again.";
                status.Visibility = Visibility.Visible;
                Render();
            }
            catch (Exception failure) when (failure is VaultOperationException or InvalidOperationException or IOException)
            {
                RecordWorkspaceFailure(nameof(MarkReviewed), failure);
                status.Text = "The entry could not be updated. " + failure.Message;
                status.Visibility = Visibility.Visible;
                source.IsEnabled = true;
            }
        }

        Render();
        var body = new StackPanel { Spacing = 14, Children =
        {
            new Border { Style = SpartaStyle("SpartaCard"), Child = new StackPanel { Spacing = 10, Children =
                { SupportingText(HealthAbout), overview } } },
            new Border { Style = SpartaStyle("SpartaCard"), Child = new StackPanel { Spacing = 10, Children =
            {
                heading,
                SupportingText("Open an entry to change its password, or mark it as reviewed when the issue is intended, " +
                    "for example a PIN that must be short."),
                table, status, showReviewed
            } } }
        } };
        await ShowScreen("Password Health", model.VaultName, body, backLabel: "Close", popup: true, popupSize: new(960, 740));
        await RefreshHealthSummary();
        if (target is { } id && !lockRequested) await GoToEntry(id);
    }

    private static Border HealthTableRow(FrameworkElement severity, FrameworkElement entry, FrameworkElement issue, FrameworkElement actions)
    {
        var grid = new Grid { ColumnSpacing = 12, Padding = new Thickness(12, 8, 8, 8), MinHeight = 48 };
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(110) });
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(1.3, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new() { Width = new GridLength(84) });
        foreach (var (cell, column) in new[] { (severity, 0), (entry, 1), (issue, 2), (actions, 3) })
        {
            cell.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(cell, column);
            grid.Children.Add(cell);
        }
        return new Border { Style = SpartaStyle("SpartaTableRow"), Child = grid };
    }

    private async Task GoToEntry(Guid id)
    {
        var entry = await model.Session.DetailsAsync(id, shutdown.Token);
        model.Group = entry.InRecycleBin ? entry.Summary.GroupId : null;
        // 1.1.6: archived entries are listed only in Archive (Security > Archive since 1.1.8).
        model.Collection = entry.Summary.Archived ? "archive" : "all";
        model.TagFilters.Clear();
        CollectionList.SelectedItem = entry.InRecycleBin || entry.Summary.Archived ? null : CollectionList.Items.OfType<ListViewItem>()
            .First(item => (string)item.Tag == model.Collection);
        SearchBox.Text = "";
        await RefreshWorkspace();
        EntriesList.SelectedItem = model.Entries.FirstOrDefault(item => item.Id == id);
        await model.SelectEntry(id);
    }
}
