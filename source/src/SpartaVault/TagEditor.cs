using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

/// <summary>
/// 1.1.6: the entry editor's tags as removable chips, with an "Add a tag" box that suggests the vault's existing tags and
/// offers to create a new one. <see cref="Text"/> is what is saved: the entry's stored text when the tags are unchanged
/// (nothing is rewritten), otherwise the tags separated by ';' as KeePass stores them. A tag typed but not yet added is
/// included, so Save never drops it.
/// </summary>
internal sealed class TagEditor
{
    private readonly string original;
    private readonly List<string> tags;
    private readonly WrapPanel chips = new() { Spacing = 6 };
    private readonly AutoSuggestBox input = new() { PlaceholderText = "Add a tag", UpdateTextOnSelect = false, MinWidth = 220 };
    private readonly Func<Task<IReadOnlyList<(string Tag, int Count)>>> known;
    private IReadOnlyList<(string Tag, int Count)>? vaultTags;

    /// <summary>A tag offered while typing, with the text that shows how often it is used.</summary>
    internal sealed record Suggestion(string Tag, string Label)
    {
        public override string ToString() => Label;
    }

    internal TagEditor(string? stored, Func<Task<IReadOnlyList<(string Tag, int Count)>>> knownTags)
    {
        original = stored ?? "";
        tags = VaultSession.SplitTags(original).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        known = knownTags;
        AutomationProperties.SetName(input, "Add a tag");
        ToolTipService.SetToolTip(input, "Type a tag and press Enter. Choose a suggestion to reuse a tag from this vault.");
        input.TextChanged += async (_, args) =>
        {
            if (args.Reason != AutoSuggestionBoxTextChangeReason.UserInput) return;
            // A separator typed or pasted adds what comes before it.
            if (input.Text.IndexOfAny([';', ',']) >= 0)
            {
                var parts = input.Text.Split([';', ','], StringSplitOptions.TrimEntries);
                foreach (var part in parts[..^1]) Add(part);
                input.Text = parts[^1];
            }
            await Suggest();
        };
        input.GotFocus += async (_, _) => await Suggest();
        input.QuerySubmitted += (_, args) =>
        {
            Add(args.ChosenSuggestion is Suggestion chosen ? chosen.Tag : args.QueryText);
            input.Text = "";
            input.ItemsSource = null;
        };
        View = new StackPanel { Spacing = 6, Children =
        {
            new TextBlock { Text = "Tags" },
            chips,
            input
        } };
        Render();
    }

    internal FrameworkElement View { get; }

    internal string Text
    {
        get
        {
            var all = tags.ToList();
            foreach (var pending in input.Text.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                if (!all.Contains(pending, StringComparer.OrdinalIgnoreCase)) all.Add(pending);
            return all.SequenceEqual(VaultSession.SplitTags(original).Distinct(StringComparer.OrdinalIgnoreCase), StringComparer.Ordinal)
                ? original : string.Join(";", all);
        }
        set
        {
            tags.Clear();
            tags.AddRange(VaultSession.SplitTags(value).Distinct(StringComparer.OrdinalIgnoreCase));
            input.Text = "";
            Render();
        }
    }

    private void Add(string tag)
    {
        tag = tag.Trim();
        if (tag.Length == 0 || tags.Contains(tag, StringComparer.OrdinalIgnoreCase)) return;
        tags.Add(tag);
        Render();
    }

    private async Task Suggest()
    {
        try { vaultTags ??= await known(); }
        catch (VaultOperationException) { vaultTags = []; }
        var typed = input.Text.Trim();
        var matches = vaultTags.Where(item => !tags.Contains(item.Tag, StringComparer.OrdinalIgnoreCase) &&
                (typed.Length == 0 || item.Tag.Contains(typed, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(item => typed.Length > 0 && item.Tag.StartsWith(typed, StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(item => item.Count).ThenBy(item => item.Tag, StringComparer.CurrentCultureIgnoreCase)
            .Take(8).Select(item => new Suggestion(item.Tag, $"{item.Tag}  ·  {item.Count}")).ToList();
        if (typed.Length > 0 && !vaultTags.Any(item => item.Tag.Equals(typed, StringComparison.OrdinalIgnoreCase)) &&
            !tags.Contains(typed, StringComparer.OrdinalIgnoreCase))
            matches.Add(new Suggestion(typed, $"Create tag “{typed}”"));
        input.ItemsSource = matches.Count == 0 ? null : matches;
        input.IsSuggestionListOpen = matches.Count != 0 && input.FocusState != FocusState.Unfocused;
    }

    private void Render()
    {
        chips.Children.Clear();
        foreach (var tag in tags.ToArray())
            chips.Children.Add(TagChips.Removable(tag, () => { tags.Remove(tag); Render(); }));
        chips.Visibility = tags.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }
}

/// <summary>1.1.6: tag chips shared by the entry editor, the entry view and the search filters.</summary>
internal static class TagChips
{
    internal static FrameworkElement Removable(string tag, Action remove)
    {
        var close = new Button { Content = new FontIcon { Glyph = "\uE711", FontSize = 9 }, Padding = new Thickness(4),
            MinWidth = 0, MinHeight = 0, Background = null, BorderThickness = new Thickness(0), VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(close, $"Remove tag {tag}");
        ToolTipService.SetToolTip(close, $"Remove tag {tag}");
        close.Click += (_, _) => remove();
        return new Border
        {
            Style = (Style)Application.Current.Resources["SpartaTagChip"],
            Child = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, Children =
            {
                new TextBlock { Text = tag, FontSize = 12, VerticalAlignment = VerticalAlignment.Center },
                close
            } }
        };
    }
}
