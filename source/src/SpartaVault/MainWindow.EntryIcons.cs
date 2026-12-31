using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Networking.Connectivity;
using Windows.Storage.Streams;
using Sparta.Core;
using Windows.UI;

namespace SpartaVault;

// MainWindow, part: entry tiles (initials, standard and custom icons) and fetching website icons into entries.
public sealed partial class MainWindow
{
    // Every tint has at least 4.5:1 contrast against white.
    private static readonly uint[] EntryTints = [0x275e68, 0x484e91, 0x813b54, 0x376143, 0x774a27];
    private CancellationTokenSource websiteIcons = new();
    private readonly Dictionary<string, Task<byte[]?>> customIcons = new(StringComparer.Ordinal);
    // Website icons fetched in this unlocked session, by host; null marks a site that offered none.
    private readonly Dictionary<string, byte[]?> fetchedIcons = new(StringComparer.OrdinalIgnoreCase);
    // Key: the entry and icon the tile shows or is loading (1.1.6), so a redraw of a shown icon for the same entry keeps it.
    // 1.1.6 fix (Product Owner test: after a search, entries showed the icon of the entries their rows had shown before):
    // the state was kept in a ConditionalWeakTable keyed by the tile's managed wrapper. WinUI may collect that wrapper and
    // later return a new one for the same tile; the table then made a new state while the tile showed an icon, found no
    // initials label, and every later draw of that tile returned early, so a recycled row kept the old entry's icon.
    // The state now lives on the tile itself (Tag), for the tile's whole lifetime.
    private static TileIcon IconState(Border tile)
    {
        if (tile.Tag is TileIcon state) return state;
        tile.Tag = state = new TileIcon();
        return state;
    }

    /// <summary>What a tile currently shows, and the number of its latest drawing.</summary>
    private sealed class TileIcon { public TextBlock? Label; public int Generation; public VaultEntry? Entry; public string? Key; }

    private static readonly SolidColorBrush IconWhite = new(Color.FromArgb(255, 255, 255, 255));

    private void SetListIcon(object sender, RoutedEventArgs args)
    {
        if (sender is not Border tile) return;
        void Render() => RenderIcon(tile, tile.DataContext as VaultEntry);
        // A virtualized row can change its entry without loading a new element.
        tile.DataContextChanged -= ListIconChanged;
        tile.DataContextChanged += ListIconChanged;
        Render();
    }

    private void ListIconChanged(FrameworkElement sender, DataContextChangedEventArgs args) =>
        RenderIcon((Border)sender, args.NewValue as VaultEntry);

    // 1.1 A3: the list tells each recycled row which entry it now shows; the tile is drawn for that entry here too, so a
    // row never keeps the icon of the entry (or vault) it showed before, whether or not the tile saw a DataContext change.
    private void EntryContainerChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (args.ItemContainer?.ContentTemplateRoot is not FrameworkElement root) return;
        // 1.2.0: a row waiting to be used again is hidden, and keeps no title or username, also not after a lock.
        if (args.InRecycleQueue) ClearRowTexts(root);
        if (FindTile(root) is not { } tile) return;
        RenderIcon(tile, args.InRecycleQueue ? null : args.Item as VaultEntry);
    }

    private static void ClearRowTexts(DependencyObject root)
    {
        if (root is TextBlock text) text.Text = "";
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++) ClearRowTexts(VisualTreeHelper.GetChild(root, index));
    }

    private static Border? FindTile(DependencyObject root)
    {
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            if (child is Border { Width: 36 } tile) return tile;
            if (FindTile(child) is { } found) return found;
        }
        return null;
    }

    private void UpdateDetailIcon() => RenderIcon(DetailIcon, model.Detail?.Summary);

    private void StopWebsiteIcons()
    {
        websiteIcons.Cancel();
        websiteIcons.Dispose();
        websiteIcons = new();
        fetchedIcons.Clear();
        customIcons.Clear();
    }

    /// <summary>
    /// Draws an entry's tile: initials at once, then the website icon when it has loaded. List tiles are reused for
    /// other entries while scrolling, so each drawing gets a number and a late icon for an earlier one is ignored.
    /// </summary>
    private void RenderIcon(Border tile, VaultEntry? entry)
    {
        var state = IconState(tile);
        state.Label ??= tile.Child as TextBlock;
        if (state.Label is not { } text) return;
        var highContrast = new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast;
        // 1.1.6 (Product Owner decision): a custom icon is displayed only when Sparta downloaded it for the entry's current
        // website and recorded it in the entry (IconRecorded). Any other icon (imported, set by another app, from before
        // 1.1.3, or recorded for a former website) stays in the vault for other apps, and Sparta shows initials.
        var key = entry is { IconRecorded: true } && HasCustomIcon(entry) && !highContrast ? $"{entry.Id:N} {entry.CustomIcon}" : null;
        // 1.1.6: the entry view is redrawn on every workspace change; redrawing the same entry and icon used to put the
        // initials back and restart the load each time, so the header could keep showing initials while the list showed
        // the icon. A tile already showing this entry's icon keeps it; one still loading draws again as before.
        if (key is not null && key == state.Key && state.Entry?.Id == entry!.Id && tile.Child is Image)
        {
            state.Entry = entry;
            return;
        }
        state.Key = key;
        var generation = ++state.Generation;
        state.Entry = entry;
        if (!ReferenceEquals(tile.Child, text)) tile.Child = text;

        if (entry is null || highContrast)
        {
            tile.ClearValue(Border.BackgroundProperty);
            text.ClearValue(TextBlock.ForegroundProperty);
            return;
        }
        var color = EntryTints[entry.IconTint];
        tile.Background = new SolidColorBrush(Color.FromArgb(255, (byte)(color >> 16), (byte)(color >> 8), (byte)color));
        text.Foreground = IconWhite;

        if (key is not null && entry.CustomIcon is { } custom)
        {
            if (!customIcons.TryGetValue(custom, out var fetch) && customIcons.Count < 64)
                customIcons[custom] = fetch = model.Session.ReadCustomIconAsync(custom, websiteIcons.Token);
            if (fetch is not null) _ = UseWebsiteIcon(tile, state, generation, custom, fetch, websiteIcons.Token);
            return;
        }

        if (entry.StandardIcon is >= 1 and <= 68)
        {
            var symbol = entry.StandardIcon switch
            {
                1 or 38 => Symbol.World, 3 or 7 or 12 or 19 => Symbol.Mail,
                4 or 29 or 30 => Symbol.Folder, 9 or 10 => Symbol.Edit,
                23 or 37 => Symbol.Calendar, 25 or 26 or 66 => Symbol.Contact,
                28 or 33 => Symbol.Home, 48 => Symbol.Camera, 61 => Symbol.Phone, _ => Symbol.Tag
            };
            tile.Child = new SymbolIcon(symbol) { Foreground = IconWhite };
        }
    }

    // x:Bind function for the entry list's archive badge (A1): entries in an Archive group carry a box marker.
    public static Visibility ArchiveBadge(bool archived) => archived ? Visibility.Visible : Visibility.Collapsed;

    // 1.1.2 P2: the host an icon belongs to; Core saves a fetched icon only while the entry's website is still that host.
    private static string? IconHost(string website) => WebsiteIconStore.GetOrigin(website)?.Host;

    private static bool HasCustomIcon(VaultEntry entry) => entry.CustomIcon is { Length: 24 } custom && custom != "AAAAAAAAAAAAAAAAAAAAAA==";

    private bool websiteIconsHintShown;

    // After an entry with a website is saved (new or edited), its icon is looked after in the background, so saving never
    // waits on the network. 1.1.3 (Product Owner decision, replacing the D-095-04 sweep): this is the only automatic icon
    // work. Opening, unlocking or refreshing a vault downloads nothing. 1.1.6 (Product Owner decision): this is the only
    // way an icon is downloaded (Download website icon and Refresh website icons were removed); Remove website icon
    // remains. Only recorded icons are displayed (RenderIcon). Each icon Sparta saves records its website in the entry, so:
    // - an entry whose icon is recorded for its own website needs no download when it is saved again;
    // - otherwise (no icon, a website change, an icon recorded for another website, or one from before 1.1.3 or from
    //   another app) the website is asked once: its icon replaces the old one (or, when equal, is recorded as its own);
    // - when the website offers no icon, an icon known to belong elsewhere (the website changed, the icon is recorded for
    //   another website, here or on another entry with the same image) is removed and the entry shows its initials; an
    //   icon of unknown origin is kept.
    // With "Show website icons beside entries" off (the default) nothing is downloaded; the first such save of the session
    // says how to turn icons on.
    private async void IconAfterSave(Guid id, bool siteChanged)
    {
        var vault = model.Active;
        if (!preferences.WebsiteIcons)
        {
            VaultDiagnostics.RecordWebsiteIcons("after_save", "setting_off");
            if (!websiteIconsHintShown)
            {
                websiteIconsHintShown = true;
                model.Report("Website icons are off", "To show this site's icon, turn on \"Show website icons beside entries\" in " +
                    "Settings > Appearance, then save the entry again.", InfoBarSeverity.Informational);
            }
            return;
        }
        try
        {
            var entry = (await model.Session.DetailsAsync(id, websiteIcons.Token)).Summary;
            if (WebsiteIconStore.GetOrigin(entry.Website) is not { } origin)
            {
                VaultDiagnostics.RecordWebsiteIcons("after_save", "address_not_eligible");
                return;
            }
            var hasIcon = HasCustomIcon(entry);
            var foreign = false;
            if (hasIcon)
            {
                var (source, otherWebsite) = await model.Session.WebsiteIconSourceAsync(id, IconHost, websiteIcons.Token);
                if (string.Equals(source, origin.Host, StringComparison.OrdinalIgnoreCase))
                {
                    VaultDiagnostics.RecordWebsiteIcons("after_save", "icon_recorded");
                    return;
                }
                foreign = siteChanged || source is not null || otherWebsite;
            }
            var png = await WebsiteIconStore.ReadAsync(origin, websiteIcons.Token);
            fetchedIcons[origin.Host] = png;
            if (png is null)
            {
                VaultDiagnostics.RecordWebsiteIcons("after_save", "no_icon_available");
                // 1.1.3: the icon belongs to another website (a sign-in entry showing a shop's icon) and the
                // entry's own website offers none: it is removed and the entry shows its initials.
                if (hasIcon && foreign) await RemoveStaleIconAfterSave(id, origin.Host, entry.CustomIcon!, vault);
                return;
            }
            // Execute refuses while another operation runs (the save that started this may still be finishing).
            for (var wait = 0; busy && wait < 100; wait++) await Task.Delay(100, websiteIcons.Token);
            if (busy || !ReferenceEquals(model.Active, vault) || !model.CanEditVault || lockRequested || model.IsEditingEntry)
            {
                VaultDiagnostics.RecordWebsiteIcons("after_save", "workspace_busy");
                return;
            }
            await Execute(async () =>
            {
                var saved = await model.Session.SetWebsiteIconsAsync([(id, png, origin.Host)], IconHost, shutdown.Token, replace: hasIcon);
                // The entry already shows this website's image: record it as the website's own, so later saves need no download.
                var recorded = saved == 0 ? await model.Session.RecordWebsiteIconSourcesAsync([(id, png, origin.Host)], IconHost, shutdown.Token) : 0;
                VaultDiagnostics.RecordWebsiteIcons("after_save", saved > 0 ? "saved" : recorded > 0 ? "recorded" : "unchanged", saved + recorded);
                if (saved + recorded > 0) await SaveIconChanges(id);
            });
        }
        catch (Exception error) when (error is VaultOperationException or OperationCanceledException or IOException) { }
    }
    private async Task RemoveStaleIconAfterSave(Guid id, string host, string icon, VaultSummary? vault)
    {
        for (var wait = 0; busy && wait < 100; wait++) await Task.Delay(100, websiteIcons.Token);
        if (busy || !ReferenceEquals(model.Active, vault) || !model.CanEditVault || lockRequested || model.IsEditingEntry) return;
        await Execute(async () =>
        {
            var removed = await model.Session.RemoveWebsiteIconsAsync([(id, host, icon)], IconHost, shutdown.Token);
            VaultDiagnostics.RecordWebsiteIcons("after_save", removed == 0 ? "unchanged" : "stale_icon_removed", removed);
            if (removed > 0) await SaveIconChanges(id);
        });
    }

    // Saves an icon change like any other edit and redraws the list and the entry view.
    private async Task SaveIconChanges(Guid? shown = null)
    {
        var save = await model.Session.CommitChangesAsync("website_icons_saved", shutdown.Token);
        QueueAutomaticSync(trigger: "save", save: save);
        await UpdateProfileStatus(saved: true, verified: false, model.SyncStatus);
        customIcons.Clear();
        await model.Refresh(SearchBox.Text);
        if (shown is { } id && model.Detail?.Summary.Id == id) await model.SelectEntry(id, recordView: false);
        UpdateDetailIcon();
    }

    // 1.1.3: the entry menu's "Remove website icon": the entry shows its initials again (an ordinary edit with a history
    // revision that saves and syncs). Nothing is downloaded.
    private async void RemoveEntryIcon(object sender, RoutedEventArgs args) => await Execute(async () =>
    {
        if (model.Detail?.Summary is not { } entry || !model.CanEditEntry) return;
        if (!HasCustomIcon(entry))
        {
            model.Report("No icon to remove", "This entry already shows its initials.", InfoBarSeverity.Informational);
            return;
        }
        if (await model.Session.RemoveWebsiteIconsAsync([(entry.Id, null, entry.CustomIcon!)], IconHost, shutdown.Token) == 0) return;
        VaultDiagnostics.RecordWebsiteIcons("on_request", "removed", 1);
        await SaveIconChanges(entry.Id);
        model.Report("Website icon removed", "The entry shows its initials. Saving the entry with website icons on adds its website's icon again.", InfoBarSeverity.Success);
    });

    // An icon is drawn only while the tile still shows the entry that asked for it, and that entry still names this icon
    // (1.1 A3): the generation guards against a later render of the same tile, and the entry check against a tile that
    // now belongs to another row, entry or vault.
    private bool StillShows(Border tile, TileIcon state, int generation, string uuid) =>
        state.Generation == generation && state.Entry?.CustomIcon == uuid &&
        (ReferenceEquals(tile, DetailIcon) ? model.Detail?.Summary.Id == state.Entry.Id : (tile.DataContext as VaultEntry)?.Id == state.Entry.Id);

    private async Task UseWebsiteIcon(Border tile, TileIcon state, int generation, string uuid, Task<byte[]?> fetch, CancellationToken token)
    {
        try
        {
            if (await fetch is not { } bytes || !WebsiteIconStore.DisplayableIcon(bytes) ||
                token.IsCancellationRequested || !StillShows(tile, state, generation, uuid)) return;
            using var stream = new InMemoryRandomAccessStream();
            using (var writer = new DataWriter(stream))
            {
                writer.WriteBytes(bytes);
                await writer.StoreAsync();
                writer.DetachStream();
            }
            stream.Seek(0);
            var bitmap = new BitmapImage { DecodePixelWidth = 24, DecodePixelHeight = 24 };
            await bitmap.SetSourceAsync(stream);
            if (token.IsCancellationRequested || !StillShows(tile, state, generation, uuid)) return;
            // A site icon carries its own colours, so it sits on a neutral tile instead of the initials tint.
            tile.Background = (Brush)Application.Current.Resources["ControlFillColorDefaultBrush"];
            tile.Child = new Image { Source = bitmap, Width = 24, Height = 24 };
        }
        catch (Exception error) when (error is IOException or System.Runtime.InteropServices.COMException or OperationCanceledException or VaultOperationException) { }
    }
}
