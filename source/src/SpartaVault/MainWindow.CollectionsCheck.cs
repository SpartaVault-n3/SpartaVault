using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: the packaged check of the Archive (1.1.6, Security card since 1.1.8) and Recycle bin sidebar items and tag filters
// (synthetic entries in the check's disposable vault only).
public sealed partial class MainWindow
{
    private async Task<bool> CheckCollections115(Guid group, Guid item, string log)
    {
        var parsed = SearchQuery.Parse("mail #work tag:\"two words\" #");
        var typing = SearchQuery.TypingTag("mail #wo");
        var parsing = parsed.Text == "mail" && parsed.Tags.SequenceEqual(["work", "two words"]) && typing == ("mail", "wo") &&
            SearchQuery.TypingTag("mail wo") is null;
        var editor = new TagEditor("Synthetic red; Synthetic blue", () => Task.FromResult<IReadOnlyList<(string, int)>>([]));
        var kept = editor.Text == "Synthetic red; Synthetic blue";
        editor.Text = "Synthetic red;Synthetic green";
        var rewritten = editor.Text == "Synthetic red;Synthetic green";

        var red = await model.Session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic red one", "", "", "", null, "Synthetic red;Synthetic blue"), shutdown.Token);
        var other = await model.Session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic red two", "", "", "", null, "Synthetic red;Favorite"), shutdown.Token);
        var plain = await model.Session.UpdateEntryAsync(new EntryEdit(null, group, "Synthetic plain", "", "", "", null), shutdown.Token);
        await SaveAndRefresh("Entry saved");

        // Archive: a favorite leaves All entries and Favorites with its tags kept, is counted on the Security card, listed
        // by it and read-only; Unarchive in its right-click menu returns it to its group, where it can be edited again.
        async Task<bool> Favorite()
        {
            model.Collection = "favorites";
            await RefreshWorkspace();
            return model.Entries.Any(entry => entry.Id == other);
        }
        var favorite = await Favorite();
        var before = (await model.Session.SearchAsync(cancellationToken: shutdown.Token, archived: true)).Count;
        var counted = ArchiveSummary.Text == ArchiveCount(before);
        model.Collection = "all";
        await model.Session.ArchiveEntryAsync(other, shutdown.Token);
        await SaveAndRefresh("Entry archived");
        var hiddenFromAll = model.Entries.All(entry => entry.Id != other);
        counted &= ArchiveSummary.Text == ArchiveCount(before + 1);
        favorite &= !await Favorite();
        InvokeControl(ArchiveButton);
        await WaitFor(() => !busy && model.Collection == "archive" && model.Entries.Any(entry => entry.Id == other), "Archive card");
        var inArchive = model.Entries.Any(entry => entry.Id == other) && model.Entries.All(entry => entry.Archived);
        await model.SelectEntry(other);
        var canUnarchive = model.CanUnarchiveEntry && !model.CanArchiveEntry;
        var row = model.Entries.First(entry => entry.Id == other);
        var menu = BuildEntryMenu(row, model.Active!);
        MenuFlyoutItem Command(MenuFlyout from, string label) => from.Items.OfType<MenuFlyoutItem>().Single(command => command.Text == label);
        var readOnly = row.Tags == "Synthetic red;Favorite" && !model.CanEditEntry && model.CanRemoveEntry && !Command(menu, "Edit entry").IsEnabled &&
            Command(menu, "Copy password").IsEnabled && Command(menu, "Remove entry").IsEnabled;
        await BeginEntryEditor(model.Detail);
        readOnly &= !model.IsEditingEntry;
        try { await model.Session.ToggleFavoriteAsync(other, shutdown.Token); readOnly = false; }
        catch (VaultOperationException refused) { readOnly &= refused.Code == "entry_archived_read_only"; }
        menu.ShowAt(ArchiveButton);
        ((IInvokeProvider)new MenuFlyoutItemAutomationPeer(Command(menu, "Unarchive"))).Invoke();
        await WaitFor(() => !busy && model.StatusTitle == "Entry unarchived", "Unarchive in the entry menu");
        menu.Hide();
        counted &= ArchiveSummary.Text == ArchiveCount(before);
        favorite &= await Favorite();
        model.Collection = "all";
        await model.Session.ToggleFavoriteAsync(other, shutdown.Token);   // Saved with the next change below.
        CollectionList.SelectedIndex = 0;
        var restored = (await model.Session.DetailsAsync(other, shutdown.Token)).Summary;
        var back = restored.GroupId == group && restored.Tags == "Synthetic red" &&
            BuildEntryMenu(restored, model.Active!).Items.OfType<MenuFlyoutItem>().All(command => command.Text != "Unarchive" && command.IsEnabled);

        // Tag filter chip: only entries with the tag; the chip is drawn above the list.
        model.TagFilters.Add("Synthetic red");
        await RefreshWorkspace();
        var filtered = model.Entries.Select(entry => entry.Id).Order().SequenceEqual(new[] { red, other }.Order());
        await WaitFor(() => VisibleElements(TagFilterBar).OfType<Button>().Any(), "tag filter chip");
        var chip = VisibleElements(TagFilterBar).OfType<Button>().Count() == 1;
        // The entry view lists the tags as chips.
        await model.SelectEntry(red);
        await WaitFor(() => VisibleElements(DetailTagChips).OfType<Button>().Count() == 2, "entry tag chips");
        model.TagFilters.Clear();

        // Recycle bin: not in the Groups tree; its sidebar item counts what is in it.
        await model.Session.DeleteEntryAsync(plain, shutdown.Token);
        await SaveAndRefresh("Entry removed");
        var binCount = (await model.Session.RecycleBinAsync(shutdown.Token)).Count;
        var treeClean = GroupsList.RootNodes.SelectMany(Flatten).All(node => node.Content is VaultGroup { IsRecycleBin: false, InRecycleBin: false });
        var summary = RecycleBinSummary.Text == RecycleCount(binCount);
        await model.Session.RestoreFromRecycleAsync(plain, false, shutdown.Token);
        await SaveAndRefresh("Entry restored");

        // 1.1.6 import into the open vault: new entries only, the duplicate marked, the workspace refreshed.
        var import = await model.Session.ImportIntoAsync([new Sparta.Import.ImportedVault("Synthetic", "Synthetic export", "",
            [new Sparta.Import.ImportedItem { Title = "Synthetic red one", Password = "synthetic" },
             new Sparta.Import.ImportedItem { Title = "Synthetic imported", Password = "synthetic" }])], true, shutdown.Token);
        QueueAutomaticSync(trigger: "save", save: import.Save);
        await RefreshWorkspace();
        var importedOk = import.Imported == 2 && import.Duplicates.Count == 1 && import.Duplicates[0].Existing == red &&
            model.Entries.Count(entry => entry.Title == "Synthetic red one (Imported Duplicate)") == 1 &&
            (await model.Session.DetailsAsync(red, shutdown.Token)).Summary.Title == "Synthetic red one" &&
            (await model.Session.RecoveryAsync(shutdown.Token)).Any(copy => copy.Origin == VaultSession.ImportSnapshotRole);
        await File.AppendAllTextAsync(log, $"v115_import_into_vault imported={import.Imported} duplicates={import.Duplicates.Count} ok={importedOk}\n");

        await File.AppendAllTextAsync(log, $"v115_collections parsing={parsing} tags_kept={kept} tags_rewritten={rewritten} " +
            $"archive_hidden={hiddenFromAll} archive_listed={inArchive} unarchive_offered={canUnarchive} unarchived={back} archive_count={counted} archive_read_only={readOnly} archive_favorite={favorite} " +
            $"tag_filter={filtered} tag_chip={chip} tree_without_bin={treeClean} bin_summary={summary}\n");
        await model.SelectEntry(item);
        return importedOk && parsing && kept && rewritten && hiddenFromAll && inArchive && canUnarchive && back && counted && readOnly && favorite && filtered && chip && treeClean && summary;
    }
}
