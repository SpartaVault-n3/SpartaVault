using System.Collections.ObjectModel;
using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

/// <summary>
/// The workspace's bindable state: entries, groups, the selected entry, status and sync text. Bound by MainWindow.xaml;
/// it holds no vault logic.
/// </summary>
internal sealed class WorkspaceViewModel : INotifyPropertyChanged
{
    private readonly List<Guid> recentlyViewed = [];
    private string? profileName;
    private bool isBusy;
    internal VaultSession Session { get; } = new(protectLocalArtifacts: true);
    internal VaultSummary? Active { get; private set; }
    internal Guid? Group { get; set; }
    internal EntryDetails? Detail { get; private set; }
    internal SyncReview? Review { get; private set; }
    internal string Collection { get; set; } = "all";
    internal EntrySort Sort { get; set; }
    internal bool SortDescending { get; set; }
    private readonly Dictionary<Guid, (long Last, int Count)> usage = [];
    internal bool PersistUsage { get; set; } = true;
    /// <summary>1.1.8: the import duplicate review in progress; it ends with the vault it belongs to.</summary>
    internal DuplicateReview? DuplicateReview { get; private set; }
    public Visibility DuplicateReviewVisibility => Visible(DuplicateReview is { Viewing: true } && Active is not null);
    public string DuplicateReviewText => DuplicateReview is not { } review ? "" : review.Pending.Count == 1
        ? "1 potential duplicate left to review" : $"{review.Pending.Count:N0} potential duplicates left to review";
    internal void SetDuplicateReview(DuplicateReview? review)
    {
        DuplicateReview = review;
        Changed();
    }

    public ObservableCollection<VaultGroup> Groups { get; } = [];
    public ObservableCollection<VaultEntry> Entries { get; } = [];
    public ObservableCollection<AttachmentInfo> Attachments { get; } = [];
    /// <summary>1.1.6: the tag filters shown as removable chips below the list title; an entry must carry all of them.</summary>
    public ObservableCollection<string> TagFilters { get; } = [];
    public Visibility TagFilterVisibility => Visible(TagFilters.Count != 0);

    public bool IsUnlocked => Active is not null;
    private bool remoteWritable = true;
    public bool CanEditVault => Active?.CanEdit == true && remoteWritable && !Session.Restrictions.ReadOnly;
    /// <summary>1.1.8: the session options chosen on Open Vault (Core enforces them; this only shows them).</summary>
    public string SessionModeLabel => Session.Restrictions switch
    {
        { ReadOnly: true, LocalOnly: true } => "Read-only · Local copy only",
        { ReadOnly: true } => "Read-only session",
        { LocalOnly: true } => "Local copy only",
        _ => ""
    };
    public Visibility SessionModeVisibility => Visible(IsUnlocked && SessionModeLabel.Length != 0);
    public string SessionModeHelp => Session.Restrictions switch
    {
        { ReadOnly: true, LocalOnly: true } => "Opened read-only from the encrypted local copy: no changes, and no connection to the WebDAV server, during this session.",
        { ReadOnly: true } => "Opened read-only: Sparta saves no changes and uploads nothing to WebDAV during this session. This is a Sparta session setting, not a property of the vault file.",
        { LocalOnly: true } => "Opened from the encrypted local copy: Sparta makes no connection to the WebDAV server during this session. Changes are saved locally and synchronize when you next open the vault normally.",
        _ => ""
    };
    internal void SetRemoteWritable(bool writable)
    {
        if (remoteWritable == writable) return;
        remoteWritable = writable;
        Changed();
    }
    public bool HasEditableGroup => CanSaveVault && Group is not null && Group != Active!.RootGroup &&
        Groups.Any(group => group.Id == Group && !group.IsRecycleBin);
    /// <summary>1.1.8: any listed group, including read-only sessions; the group menu enables only what Core allows.</summary>
    public bool HasSelectedGroup => IsUnlocked && Group is not null && Groups.Any(group => group.Id == Group);
    public bool HasEntry => Detail is not null;
    /// <summary>1.1.8: an archived entry is read-only (Core refuses the change); it can still be removed or unarchived.</summary>
    public bool CanEditEntry => CanRemoveEntry && Detail is { Summary.Archived: false };
    public bool CanRemoveEntry => CanEditVault && Detail is { InRecycleBin: false };
    public bool CanRestoreEntry => CanEditVault && Detail is { InRecycleBin: true };
    public bool CanArchiveEntry => CanEditEntry;
    public bool CanUnarchiveEntry => CanRemoveEntry && Detail is { Summary.Archived: true };
    private volatile bool isEditingEntry;
    public bool IsEditingEntry => isEditingEntry;
    public bool CanNavigate => IsUnlocked && !IsEditingEntry;
    public Visibility EditorVisibility => Visible(IsEditingEntry);
    public Visibility EntryViewVisibility => Visible(!IsEditingEntry);
    public bool IsIdle => !isBusy && !IsEditingEntry;

    internal void SetEditingEntry(bool active)
    {
        isEditingEntry = active;
        Changed();
    }
    public bool CanUseVault => IsIdle && IsUnlocked;
    public bool CanSynchronize => CanUseVault && !localOnlySession && !Session.Restrictions.Any;
    internal bool CanReconnect => IsUnlocked && !localOnlySession && !Session.Restrictions.Any;
    private bool localOnlySession;

    internal void UseLocalOnlySession()
    {
        localOnlySession = true;
        SetStatus("Opened as local-only");
    }
    public bool CanSaveVault => IsIdle && CanEditVault;

    public string VaultName
    {
        get
        {
            if (Active is not { } vault) return "Vault locked";
            if (!string.IsNullOrWhiteSpace(profileName)) return profileName;
            return string.IsNullOrWhiteSpace(vault.Name) ? Path.GetFileName(vault.Path) : vault.Name;
        }
    }

    internal void SetProfileName(string? name)
    {
        if (profileName == name) return;
        profileName = name;
        Changed();
    }
    public string CollectionTitle => Group is not null ? Groups.FirstOrDefault(group => group.Id == Group)?.Name ?? "Groups" :
        Collection switch { "favorites" => "Favorites", "recent" => "Recently viewed", "archive" => "Archive", _ => "All entries" };
    public string EntryCount => Entries.Count == 1 ? "1 entry" : $"{Entries.Count} entries";
    public string DetailInitial => Detail?.Summary.Initial ?? "◆";
    public Visibility DetailArchivedVisibility => Visible(Detail?.Summary.Archived == true);
    public string DetailHeading => Detail?.Summary.Title ?? (Active is null ? "Open or create a vault" : "Select an entry");
    public string DetailLocation => Detail is null ? "" :
        (Groups.FirstOrDefault(group => group.Id == Detail.Summary.GroupId)?.Name ?? "") + (Detail.Summary.Archived ? " · Archived" : "");
    public string UserName => Detail?.Summary.UserName ?? "";
    public string Website => Detail?.Summary.Website ?? "";
    // 1.1.1: one list per shown entry. ViewFields builds a new array on every read, and every state change re-reads all
    // bindings, so the entry view's field rows were rebuilt as soon as Reveal finished and a revealed protected value
    // was replaced by a new masked row. The same list keeps the rows (and a revealed value) until the entry changes.
    private EntryDetails? fieldsSource;
    private IReadOnlyList<EntryTemplateValue> fields = [];
    public IReadOnlyList<EntryTemplateValue> Fields
    {
        get
        {
            if (!ReferenceEquals(fieldsSource, Detail)) (fieldsSource, fields) = (Detail, Detail?.ViewFields ?? []);
            return fields;
        }
    }
    public string Notes => Detail?.Notes ?? "";
    public string PasswordLabel => Detail?.HasPassword == true ? "••••••••••••" : "No password";
    public string TagLabel => Detail?.Summary.Tags is { Length: > 0 } tags ? $"Tags  {tags}" : "";
    /// <summary>1.1.6: the entry's tags as chips in the entry view; selecting one filters the list by it.</summary>
    public IReadOnlyList<string> DetailTags => VaultSession.SplitTags(Detail?.Summary.Tags).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    public string HistoryLabel => Detail?.HistoryCount is > 0 and var count ? $"Entry history  ·  {count} {(count == 1 ? "revision" : "revisions")}" : "Entry history";
    public Visibility DetailVisibility => Visible(HasEntry);
    public Visibility EmptyDetailVisibility => Visible(!HasEntry && Active is not null);
    public string EmptyDetailText => Entries.Count == 0
        ? Collection == "archive" && Group is null
            ? "No archived entries. Archive an entry from its More actions menu to keep it out of All entries and search."
            : "This view has no entries yet. Choose New Entry to add one, or pick another group or collection."
        : "Choose an entry on the left to see its details, or search the vault above.";
    public Visibility UserVisibility => Visible(UserName.Length != 0);
    public Visibility PasswordVisibility => Visible(Detail?.HasPassword == true);
    public Visibility WebVisibility => Visible(Website.Length != 0);
    public Visibility TagVisibility => Visible(TagLabel.Length != 0);
    public Visibility TotpVisibility => Visible(Detail?.HasTotp == true);
    public Visibility ReviewVisibility => Visible(Review is not null);
    // Automatic sync found no remembered WebDAV password: offer the way to enter it (Current Vault Settings).
    public Visibility SignInVisibility => Visible(IsUnlocked && Review is null && SyncStatus.StartsWith("WebDAV sign-in required", StringComparison.Ordinal));
    public string ReviewActionLabel => Review?.Reason == SyncReviewReason.CompetingChanges ? "Conflict review" : "Review Recovery Options";
    public Visibility RecoveryActionVisibility => Visible(IsUnlocked && (Review is not null || Severity == InfoBarSeverity.Error));
    public Visibility BusyVisibility { get; private set; } = Visibility.Collapsed;
    public string SyncStatus { get; private set; } = "Vault locked";
    public string StatusTitle { get; private set; } = "";
    public string StatusMessage { get; private set; } = "";
    public bool HasStatus => StatusTitle.Length != 0;
    public InfoBarSeverity Severity { get; private set; }
    public event PropertyChangedEventHandler? PropertyChanged;

    internal void Attach(VaultSummary? summary)
    {
        Active = summary;
        remoteWritable = true;
        profileName = null;
        localOnlySession = false;
        Group = null;
        Collection = "all";
        DuplicateReview = null;
        TagFilters.Clear();
        recentlyViewed.Clear();
        Review = null;
        usage.Clear();
        recentlyViewed.Clear();
        if (PersistUsage && summary is not null)
            foreach (var pair in EntryUsage.Load(summary.RootGroup)) usage[pair.Key] = pair.Value;
        recentlyViewed.AddRange(usage.OrderByDescending(item => item.Value.Last).Take(40).Select(item => item.Key));
        SyncStatus = summary is null ? "Vault locked" : "Vault open locally";
        Groups.Clear();
        Entries.Clear();
        SetDetails(null);
    }

    internal async Task Refresh(string query)
    {
        if (Active is null)
            return;
        var groups = await Session.GroupsAsync();
        if (!Groups.SequenceEqual(groups))
        {
            Groups.Clear();
            foreach (var group in groups)
                Groups.Add(group);
        }
        if (Group is not null && !groups.Any(group => group.Id == Group))
            Group = null;
        // 1.1.6: #tag and tag:name words in the search box filter by tag like the chips; the rest is searched as text.
        var search = SearchQuery.Parse(query);
        var entries = await Session.SearchAsync(search.Text, Group, archived: Group is null && Collection == "archive");
        var current = Detail?.Summary.Id;
        // Chips match a whole tag; a tag being typed matches the tags that start with it.
        var filtered = entries.Where(entry => TagFilters.All(tag => Tags(entry).Contains(tag, StringComparer.OrdinalIgnoreCase)) &&
            search.Tags.All(typed => Tags(entry).Any(tag => tag.StartsWith(typed, StringComparison.OrdinalIgnoreCase)))).Where(entry => Collection switch
        {
            "favorites" => !entry.Archived && Tags(entry).Contains("Favorite", StringComparer.OrdinalIgnoreCase),
            "recent" => recentlyViewed.Contains(entry.Id),
            _ => true
        });
        IEnumerable<VaultEntry> Order<T>(Func<VaultEntry, T> key, IComparer<T>? comparer = null) =>
            SortDescending ? filtered.OrderByDescending(key, comparer) : filtered.OrderBy(key, comparer);

        var sorted = Sort switch
        {
            EntrySort.Username => Order(entry => entry.UserName, StringComparer.CurrentCultureIgnoreCase),
            EntrySort.Created => Order(entry => entry.Created),
            EntrySort.Modified => Order(entry => entry.Modified),
            EntrySort.RecentlyUsed => Order(entry => usage.GetValueOrDefault(entry.Id).Last),
            EntrySort.FrequentlyUsed => Order(entry => usage.GetValueOrDefault(entry.Id).Count),
            _ => Order(entry => entry.Title, StringComparer.CurrentCultureIgnoreCase)
        };
        Entries.Clear();
        foreach (var entry in sorted)
            Entries.Add(entry);
        if (current is Guid id && Entries.Any(entry => entry.Id == id))
            await SelectEntry(id, recordView: false);
        Changed();
    }

    internal static IEnumerable<string> Tags(VaultEntry entry) => VaultSession.SplitTags(entry.Tags);

    internal async Task SelectEntry(Guid id, bool recordView = true)
    {
        var details = await Session.DetailsAsync(id);
        var attachments = await Session.AttachmentsAsync(id);
        if (recordView)
        {
            var views = usage.GetValueOrDefault(id);
            usage[id] = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), Math.Min(views.Count, int.MaxValue - 1) + 1);
            if (PersistUsage && Active is { } vault) EntryUsage.Save(vault.RootGroup, usage);
            recentlyViewed.Remove(id);
            recentlyViewed.Insert(0, id);
            if (recentlyViewed.Count > 40)
                recentlyViewed.RemoveAt(40);
        }
        SetDetails(details, attachments);
    }

    internal void SetDetails(EntryDetails? value, IReadOnlyList<AttachmentInfo>? attachments = null)
    {
        Detail = value;
        Attachments.Clear();
        if (attachments is not null)
            foreach (var attachment in attachments)
                Attachments.Add(attachment);
        Changed();
    }

    internal void SetSynchronization(SyncOutcome result)
    {
        Review = result.Review;
        SyncStatus = result.Description;
        Changed();
    }

    internal void ClearSynchronizationReview()
    {
        Review = null;
        Changed();
    }

    public Visibility SyncVerifiedTone => Visible(SyncStatus is "All changes synchronized." or "Synchronized using optimistic publication.");
    public Visibility SyncAttentionTone => Visible(SyncStatus.StartsWith("Authorization required", StringComparison.Ordinal) ||
        SyncStatus.StartsWith("WebDAV sign-in required", StringComparison.Ordinal) ||
        SyncStatus.StartsWith("Offline", StringComparison.Ordinal) || SyncStatus.Contains("attention", StringComparison.OrdinalIgnoreCase));

    public string SyncStatusIcon => SyncStatus switch
    {
        "All changes synchronized." or "Synchronized using optimistic publication." => "\uE73E",
        var value when value.StartsWith("Offline", StringComparison.Ordinal) => "\uE871",
        var value when value.StartsWith("Authorization required", StringComparison.Ordinal) => "\uE72E",
        var value when value.Contains("review", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("attention", StringComparison.OrdinalIgnoreCase) => "\uE7BA",
        _ => "\uE895"
    };

    internal void SetStatus(string value)
    {
        SyncStatus = value;
        Changed();
    }

    internal void SetBusy(bool busy)
    {
        isBusy = busy;
        BusyVisibility = Visible(busy);
        Changed();
    }

    internal void Report(string title, string text, InfoBarSeverity severity = InfoBarSeverity.Informational)
    {
        StatusTitle = title;
        StatusMessage = text;
        Severity = severity;
        Changed();
    }

    private static Visibility Visible(bool value) => value ? Visibility.Visible : Visibility.Collapsed;
    private void Changed() => PropertyChanged?.Invoke(this, new(null));
}
