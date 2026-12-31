using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;
using Sparta.Import;

namespace SpartaVault;

// MainWindow, part (1.1.6): 1Password import into the open vault, its report and the review of potential duplicates.
public sealed partial class MainWindow
{
    private async void ReturnToDuplicateReview(object sender, RoutedEventArgs args) => await Execute(ReviewImportDuplicates);

    private async Task ImportIntoOpenVault(string source, IReadOnlyList<ImportedVault> content, bool groupPerVault, Guid? destination = null,
        string kind = "1Password", string modification = "onepassword_import", string? notImported = null)
    {
        if (lockRequested || !model.CanEditVault) return;
        model.SetStatus("Importing…");
        VaultImportResult result;
        try { result = await model.Session.ImportIntoAsync(content, groupPerVault, destination, modification, shutdown.Token); }
        catch
        {
            await ReportImportFailure();
            throw;
        }
        await FinishImport(result.Save, result.Duplicates);
        var duplicates = result.Duplicates.Count;
        var summary = $"{Count(result.Imported, "entry", "entries")} imported · {Count(duplicates, "potential duplicate", "potential duplicates")}";
        model.Report($"{kind} import complete", summary, InfoBarSeverity.Success);

        var review = IconAction("Review duplicates", "\uE8FD", primary: true);
        review.Visibility = duplicates == 0 ? Visibility.Collapsed : Visibility.Visible;
        var reviewRequested = false;
        var report = Panel();
        report.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Success, Title = "Import complete",
            Message = $"{summary}. The vault was saved and verified in one step; existing entries were not changed." });
        report.Children.Add(SupportingText(duplicates == 0
            ? "No imported item matched an existing entry."
            : "A potential duplicate has the same title, username and website as an existing entry or another item of this " +
              "import. It was added as a separate entry with “(Imported " +
              "Duplicate)” after its title. Review them now, or later by searching for “Imported Duplicate”."));
        if (notImported is not null) report.Children.Add(SupportingText(notImported));
        report.Children.Add(SupportingText("Every imported entry has the tag “imported”. The vault as it was before the import is in " +
            "Recovery Center as “Before import”."));
        report.Children.Add(SupportingText($"Now delete {Path.GetFileName(source)}: it is not encrypted."));
        review.Click += (_, _) => { reviewRequested = true; activeDialog?.Hide(); };
        report.Children.Add(review);
        await Show($"{kind} import", report, close: "Close");
        if (reviewRequested && !lockRequested) await ReviewImportDuplicates();
    }

    private async Task ReportImportFailure()
    {
        var editable = await model.Session.CanModifyAsync(shutdown.Token);
        model.SetRemoteWritable(editable);
        model.SetStatus(editable ? "Import not saved: the vault is unchanged" : "Import not saved · Review Recovery Options");
    }

    // An import is in the open vault and saved: synchronize it, list its possible duplicates and show the entries.
    private async Task FinishImport(LocalSaveReceipt save, IReadOnlyList<ImportedDuplicate> duplicates)
    {
        model.SetStatus("Saved locally");
        QueueAutomaticSync(trigger: "save", save: save);
        await UpdateProfileStatus(saved: true, verified: false, model.SyncStatus);
        // Pairs of an earlier import still under review (an entry from it is open) stay in the list.
        var earlier = model.DuplicateReview is { Viewing: true } open ? open.Pending : [];
        model.SetDuplicateReview(duplicates.Count + earlier.Count == 0 ? null : new DuplicateReview([.. earlier, .. duplicates]) { Viewing = earlier.Count > 0 });
        SearchBox.Text = "";
        model.TagFilters.Clear();
        await RefreshWorkspace();
    }

    private static string Count(int count, string one, string many) => count == 1 ? $"1 {one}" : $"{count:N0} {many}";

    /// <summary>Each potential duplicate beside the entry it matches: view either, move the imported one to the recycle bin,
    /// or keep both. Nothing is changed without a choice. Viewing an entry keeps the review (pairs left, decisions made,
    /// position); "Back to duplicate review" above the entry returns to it. Closing the review ends it.</summary>
    private async Task ReviewImportDuplicates()
    {
        if (model.DuplicateReview is not { } review) return;
        Guid? target = null;
        ScrollViewer? scroller = null;
        Button? opened = null;
        var table = new StackPanel();
        AutomationProperties.SetName(table, "Potential duplicates");
        var heading = new TextBlock { Style = SpartaStyle("SpartaSectionTitle") };
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };

        async Task Render()
        {
            var rows = new List<Border>();
            foreach (var duplicate in review.Pending.ToArray())
            {
                EntryDetails imported, existing;
                try
                {
                    imported = await model.Session.DetailsAsync(duplicate.Imported, shutdown.Token);
                    existing = await model.Session.DetailsAsync(duplicate.Existing, shutdown.Token);
                }
                catch (VaultOperationException) { review.Resolve(duplicate); continue; }
                // Either one was moved to the recycle bin, here or in the entry view: decided.
                if (imported.InRecycleBin || existing.InRecycleBin) { review.Resolve(duplicate); continue; }
                rows.Add(Row(duplicate, imported, existing));
            }
            table.Children.Clear();
            foreach (var row in rows) table.Children.Add(row);
            heading.Text = (review.Pending.Count == 0 ? "No duplicates left to review"
                : $"{Count(review.Pending.Count, "potential duplicate", "potential duplicates")} to review") +
                (review.Decided == 0 ? "" : $" · {review.Decided:N0} decided");
        }

        void View(ImportedDuplicate duplicate, bool existingSide)
        {
            review.Selected = (duplicate, existingSide);
            review.ScrollOffset = scroller?.VerticalOffset ?? 0;
            target = existingSide ? duplicate.Existing : duplicate.Imported;
            CompleteScreen(ContentDialogResult.Secondary);
        }

        Border Row(ImportedDuplicate duplicate, EntryDetails imported, EntryDetails existing)
        {
            StackPanel Side(string label, EntryDetails entry) => new() { Spacing = 1, Children =
            {
                SupportingText(label),
                new TextBlock { Text = Untitled(entry.Summary.Title), TextTrimming = TextTrimming.CharacterEllipsis },
                SupportingText(entry.Summary.Secondary)
            } };
            var viewImported = IconButton("\uE8A7", $"View imported {imported.Summary.Title}");
            viewImported.Click += (_, _) => View(duplicate, existingSide: false);
            var viewExisting = IconButton("\uE8A7", $"View existing {existing.Summary.Title}");
            viewExisting.Click += (_, _) => View(duplicate, existingSide: true);
            if (review.Selected is { } last && last.Pair == duplicate) opened = last.ExistingSide ? viewExisting : viewImported;
            var remove = new Button { Content = imported.DeleteToRecycleBin ? "Move imported to recycle bin" : "Delete imported permanently" };
            remove.IsEnabled = model.CanEditVault;
            var keep = new Button { Content = "Keep both" };
            keep.Click += async (_, _) => { review.Resolve(duplicate); await Render(); };
            var confirmed = imported.DeleteToRecycleBin;
            remove.Click += async (_, _) =>
            {
                if (lockRequested || !model.CanEditVault) return;
                // The recycle bin is off: a permanent delete needs a second, explicit click.
                if (!confirmed)
                {
                    confirmed = true;
                    remove.Content = "Confirm: delete permanently, cannot be undone";
                    return;
                }
                remove.IsEnabled = false;
                try
                {
                    await model.Session.DeleteEntryAsync(duplicate.Imported, shutdown.Token, allowPermanent: !imported.DeleteToRecycleBin);
                    await SaveAndRefresh("Entry removed");
                    review.Resolve(duplicate);
                    status.Text = imported.DeleteToRecycleBin ? $"“{imported.Summary.Title}” is in the recycle bin." : $"“{imported.Summary.Title}” was deleted.";
                }
                catch (Exception failure) when (failure is VaultOperationException or InvalidOperationException or IOException)
                {
                    RecordWorkspaceFailure(nameof(ReviewImportDuplicates), failure);
                    status.Text = "The entry could not be removed. " + failure.Message;
                }
                status.Visibility = Visibility.Visible;
                await Render();
            };
            var grid = new Grid { ColumnSpacing = 12, Padding = new Thickness(12, 8, 8, 8) };
            grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center,
                Children = { remove, keep } };
            foreach (var (cell, column) in new (FrameworkElement, int)[]
            {
                (WithActions(Side("Imported", imported), viewImported), 0), (WithActions(Side(duplicate.WithinImport ? "Imported earlier" : "Existing", existing), viewExisting), 2), (actions, 3)
            })
            {
                Grid.SetColumn(cell, column);
                grid.Children.Add(cell);
            }
            var line = new Border { Style = SpartaStyle("SpartaTableRow"), Child = grid };
            AutomationProperties.SetName(line, $"Imported {imported.Summary.Title}, existing {existing.Summary.Title}");
            return line;
        }

        await Render();
        var body = new StackPanel { Spacing = 14, Children =
        {
            new Border { Style = SpartaStyle("SpartaCard"), Child = SupportingText("Each imported entry is shown beside the existing entry " +
                "with the same title, username and website. Open either to compare them, then choose Back to duplicate review above the entry. Keep both, or move the imported one to the " +
                "recycle bin. To keep the imported one instead, edit or remove the existing entry yourself.") },
            new Border { Style = SpartaStyle("SpartaCard"), Child = new StackPanel { Spacing = 10, Children = { heading, table, status } } }
        } };
        // Back at the same place: the scroll position, then the button used last.
        body.Loaded += (_, _) =>
        {
            for (DependencyObject? node = body; node is not null && scroller is null; node = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(node))
                scroller = node as ScrollViewer;
            scroller?.UpdateLayout();
            scroller?.ChangeView(null, review.ScrollOffset, null, disableAnimation: true);
        };
        await ShowScreen("Review imported duplicates", model.VaultName, body, backLabel: "Close", popup: true, popupSize: new(980, 720),
            initialFocus: opened);
        // Locking (or another vault) has already ended this review.
        if (lockRequested || model.DuplicateReview != review) return;
        if (target is not { } id)
        {
            model.SetDuplicateReview(null);
            return;
        }
        review.Viewing = true;
        model.SetDuplicateReview(review);
        await GoToEntry(id);
        DispatcherQueue.TryEnqueue(() => { if (!lockRequested && currentScreen is null) BackToDuplicateReview.Focus(FocusState.Programmatic); });
    }
}
