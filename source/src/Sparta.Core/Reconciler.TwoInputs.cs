using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

// Reconciler, part: the R3 two-input merge of the active vault and a fresh peer copy (entries, groups, history,
// tombstones, metadata).
internal static partial class Reconciler
{
    /// <summary>
    /// Merges two copies that share no known common ancestor. First a plan: for every UUID in either copy, which
    /// revision, which group and whether a deletion applies. All conflicts are collected before the merge stops, so the
    /// user sees them together. Then a new model is built from the plan (history, tombstones and icons included) and
    /// checked by VerifyTwoInputs before it is returned. The inputs are never changed.
    /// </summary>
    internal static KdbxDocument MergeTwoInputs(KdbxDocument local, KdbxDocument remote, DateTimeOffset now,
        bool localPreviouslyVerified = false, bool remotePreviouslyVerified = false, PilotOperation? log = null,
        IReadOnlyDictionary<Guid, bool>? decisions = null)
    {
        RequireCompatibleInputs(local, remote);
        var left = Index(local);
        var right = Index(remote);
        var metadata = TwoInputMetadata(local, remote, now, localPreviouslyVerified, remotePreviouslyVerified);
        var deleted = MergeDeletionRecords(local, remote, now);
        var choices = new Dictionary<Guid, Choice>();
        var direct = new List<Guid>();
        PilotFailure? firstFailure = null;
        var entries = 0;
        var representationChanges = 0;
        var conflicts = 0;
        var duplicates = 0;
        var pruned = 0;
        var identical = 0;
        var localOnly = 0;
        var remoteOnly = 0;
        var localSelected = 0;
        var remoteSelected = 0;
        var added = 0;
        var modified = 0;
        var removed = 0;
        var moved = 0;
        var verbose = log is not null && PilotLog.EffectiveLevel == DiagnosticLevel.Verbose;
        foreach (var id in left.Keys.Union(right.Keys))
        {
            var one = left.GetValueOrDefault(id);
            var two = right.GetValueOrDefault(id);
            var entryPair = one?.Node.Name == "Entry" && two?.Node.Name == "Entry";
            var isEntry = one?.Node.Name == "Entry" || two?.Node.Name == "Entry";
            if (entryPair) entries++;
            if (isEntry && one is null) remoteOnly++;
            if (isEntry && two is null) localOnly++;
            try
            {
                var selected = SelectForPlan(id, one, two, deleted.GetValueOrDefault(id), now,
                    localPreviouslyVerified, remotePreviouslyVerified, decisions);
                if (selected is null)
                {
                    if (isEntry && one is not null) removed++;
                    if (isEntry) RecordEntry(id, one, two, "valid_deletion_record");
                    continue;
                }
                var location = SelectLocation(one, two, now);
                choices.Add(id, new(selected, location.Parent, location));
                if (isEntry)
                {
                    var equal = entryPair && CurrentEqual(one!, two!);
                    if (equal) identical++;
                    var representationChanged = equal && (!ValueEqual(one, two) ||
                        (string?)one!.Node.Element("Tags") != (string?)two!.Node.Element("Tags"));
                    if (representationChanged) representationChanges++;
                    if (ReferenceEquals(selected, one)) localSelected++;
                    else remoteSelected++;
                    if (one is null) added++;
                    else if (!CurrentEqual(one, selected)) modified++;
                    var movement = one is not null && location.Parent != one.Parent;
                    if (movement) moved++;
                    if (!equal || representationChanged || movement)
                        RecordEntry(id, one, two, movement ? "group_movement" : one is null ? "remote_only_entry" :
                            two is null ? "local_only_entry" : representationChanged ? "equivalent_representation" :
                            decisions?.ContainsKey(id) == true ? "approved_entry_revision" :
                            ReferenceEquals(selected, one) ? "local_revision_selected" : "remote_revision_selected");
                }
            }
            catch (PilotFailure failure)
            {
                if (failure.Stage == "competing_substantive_changes" && entryPair && one!.Parent == two!.Parent)
                    direct.Add(id);
                else
                    firstFailure ??= failure;
                if (isEntry)
                {
                    conflicts++;
                    RecordEntry(id, one, two, failure.Stage ?? "insufficient_reconciliation_evidence");
                }
            }
        }
        log?.Write("two_input_entry_comparison", ("entry_count", entries),
            ("representation_count", representationChanges), ("conflict_count", conflicts),
            ("local_entry_count", left.Values.Count(item => item.Node.Name == "Entry")),
            ("remote_entry_count", right.Values.Count(item => item.Node.Name == "Entry")),
            ("shared_entry_count", entries), ("deletion_count", deleted.Count), ("identical_count", identical),
            ("local_only_count", localOnly), ("remote_only_count", remoteOnly), ("local_selected_count", localSelected),
            ("remote_selected_count", remoteSelected), ("added_count", added), ("modified_count", modified),
            ("deleted_count", removed), ("moved_count", moved));
        if (log is not null) log.Conflicts = conflicts;
        if (firstFailure is not null) throw firstFailure;
        if (direct.Count != 0)
            throw new PilotFailure("semantic_integrity", "Competing entry revisions need decisions.", "competing_substantive_changes")
            {
                ConflictEntries = direct.AsReadOnly()
            };

        var output = local.Clone(R3OutputVersion(local, remote));
        try
        {
            output.Metadata.ReplaceWith(metadata);
            var nodes = choices.ToDictionary(pair => pair.Key, pair =>
            {
                var choice = pair.Value;
                if (decisions?.TryGetValue(pair.Key, out var keepRemote) == true)
                {
                    var resolved = ResolveEntryChoice(left[pair.Key], right[pair.Key], output, keepRemote, now);
                    SettleIconSource(resolved, left[pair.Key], right[pair.Key]);
                    return resolved;
                }
                var node = CopyWithLocation(choice, output);
                if (node.Name == "Entry")
                {
                    var one = left.GetValueOrDefault(pair.Key);
                    var two = right.GetValueOrDefault(pair.Key);
                    SettleIconSource(node, one, two);
                    if (!node.Elements("String").Any(field => field.Element("Key")?.Value == "Password") &&
                        PasswordPlaceholder(choice.Item, one, two) is { } placeholder)
                        node.Add(new XElement(placeholder));
                    var required = RequiredHistory(one, two, choice.Item, localPreviouslyVerified, remotePreviouslyVerified, out var repeated);
                    var history = RetainedHistory(output.Metadata, required);
                    pruned += required.Count - history.Length;
                    duplicates += repeated;
                    node.Element("History")?.Remove();
                    if (history.Length != 0)
                        node.Add(new XElement("History", history.OrderBy(Modified).Select(revision =>
                        {
                            var entry = ImportEntry(revision, output);
                            entry.Element("History")?.Remove();
                            return entry;
                        })));
                }
                return node;
            });
            if (!nodes.TryGetValue(local.Identity, out var root) || choices[local.Identity].Parent is not null)
                throw Review("root_group_changed");
            foreach (var (id, choice) in choices)
            {
                if (id == local.Identity) continue;
                if (choice.Parent is not { } parent || !nodes.TryGetValue(parent, out var target) ||
                    target.Name != "Group" || !Rooted(id, choices, local.Identity))
                    throw Review("invalid_group_move");
                target.Add(nodes[id]);
            }
            output.RootGroup.ReplaceWith(root);
            output.DatabaseRoot.Element("DeletedObjects")?.Remove();
            output.DatabaseRoot.Add(new XElement("DeletedObjects", deleted.Values));
            VerifyTwoInputs(local, remote, output, now, localPreviouslyVerified, remotePreviouslyVerified, decisions);
            if (log is not null) log.Pruned += pruned;
            log?.Write("two_input_history_retention", ("local_history_count", HistoryRetention.CountIn(local)),
                ("remote_history_count", HistoryRetention.CountIn(remote)), ("retained_history_count", HistoryRetention.CountIn(output)),
                ("duplicate_history_count", duplicates), ("pruned_history_count", pruned));
            return output;
        }
        catch { output.Dispose(); throw; }

        void RecordEntry(Guid id, Item? one, Item? two, string reason)
        {
            if (!verbose) return;
            log!.Write("two_input_entry_decision", ("entry_id", Snapshot.ComputeHash(id.ToByteArray())), ("reason", reason),
                ("local_modified_utc", one is null ? null : Modified(one)?.ToUniversalTime().ToString("O")),
                ("remote_modified_utc", two is null ? null : Modified(two)?.ToUniversalTime().ToString("O")));
        }
    }

    /// <summary>
    /// Proves that a merged model is exactly what its inputs call for: every object, revision, group, history entry and
    /// deletion, and nothing else. It runs on the model in memory and again on the encrypted candidate after it has
    /// been read back, so an error in building or writing it cannot reach the vault.
    /// </summary>
    internal static void VerifyTwoInputs(KdbxDocument local, KdbxDocument remote, KdbxDocument candidate, DateTimeOffset now,
        bool localPreviouslyVerified = false, bool remotePreviouslyVerified = false, IReadOnlyDictionary<Guid, bool>? decisions = null)
    {
        RequireCompatibleInputs(local, remote);
        RequireCompatibleInputs(local, candidate);
        if (candidate.FormatVersion < R3OutputVersion(local, remote))
            throw Review("candidate_format_would_lose_features");
        if (candidate.FormatVersion != R3OutputVersion(local, remote) ||
            candidate.ProtectedAlgorithm != local.ProtectedAlgorithm || candidate.Settings.Compressed != local.Settings.Compressed)
            throw Review("candidate_serialization_policy_changed");
        if (!KdbxXml.Validate(candidate)) throw Review("invalid_reconciled_structure");
        var source = Index(local);
        var peer = Index(remote);
        var output = Index(candidate);
        var deletions = MergeDeletionRecords(local, remote, now);
        var actual = Tombstones(candidate);
        if (deletions.Count != actual.Count ||
            deletions.Any(pair => !XmlEqual(pair.Value, actual.GetValueOrDefault(pair.Key))) ||
            !MetadataEqual(TwoInputMetadata(local, remote, now, localPreviouslyVerified, remotePreviouslyVerified), candidate.Metadata))
            throw Review("candidate_metadata_or_deletions_changed");

        foreach (var id in source.Keys.Union(peer.Keys).Union(output.Keys))
        {
            var one = source.GetValueOrDefault(id);
            var two = peer.GetValueOrDefault(id);
            var selected = SelectForPlan(id, one, two, deletions.GetValueOrDefault(id), now, localPreviouslyVerified, remotePreviouslyVerified, decisions);
            var resolved = decisions?.ContainsKey(id) == true;
            if (!output.TryGetValue(id, out var found))
            {
                if (selected is not null) throw Review("candidate_missing_object");
                continue;
            }
            if (selected is null || !CurrentEqual(selected, found) ||
                (resolved ? ResolutionTime(one!, two!, now) != Modified(found)
                    : (one is null || two is null || !CurrentEqual(one, two)) && Modified(selected) != Modified(found)))
                throw Review("candidate_unexpected_object_or_revision");
            if (PasswordPlaceholder(selected, one, two) is not null && !HasExplicitPasswordPlaceholder(found))
                throw Review("candidate_lost_protected_field");
            if (found.Node.Name == "Entry" && !IconSourcePermitted(found.Node, one, two))
                throw Review("candidate_unexpected_icon_source");
            var location = resolved ? selected : SelectLocation(one, two, now);
            if (found.Parent != location.Parent || LocationTime(found) != LocationTime(location) ||
                PreviousParent(found) != PreviousParent(location))
                throw Review("candidate_lost_group_movement");
            var requiredHistory = resolved ? ResolutionHistory(one!, two!) :
                RequiredHistory(one, two, selected, localPreviouslyVerified, remotePreviouslyVerified, out _);
            var expectedHistory = RetainedHistory(candidate.Metadata, requiredHistory);
            var recordedHistory = History(found).ToArray();
            if (expectedHistory.Length != recordedHistory.Length ||
                !expectedHistory.Zip(recordedHistory).All(pair => SameRevision(pair.First, pair.Second) &&
                    (!HasExplicitPasswordPlaceholder(pair.First) || HasExplicitPasswordPlaceholder(pair.Second))))
                throw Review("candidate_lost_current_value_or_history");
        }
    }

    internal static bool TwoInputEquivalent(KdbxDocument left, KdbxDocument right)
    {
        if (R3CompatibilityIssue(left, right) is not null || !MetadataEqual(left.Metadata, right.Metadata)) return false;
        var a = Index(left);
        var b = Index(right);
        var gone = Tombstones(left);
        var goneRight = Tombstones(right);
        return a.Count == b.Count && gone.Count == goneRight.Count &&
            gone.All(pair => XmlEqual(pair.Value, goneRight.GetValueOrDefault(pair.Key))) &&
            a.All(pair => b.TryGetValue(pair.Key, out var other) && pair.Value.Parent == other.Parent &&
                CurrentEqual(pair.Value, other) && LocationTime(pair.Value) == LocationTime(other) &&
                PreviousParent(pair.Value) == PreviousParent(other) &&
                History(pair.Value).All(item => History(other).Any(match => SameRevision(item, match))) &&
                History(other).All(item => History(pair.Value).Any(match => SameRevision(item, match))));
    }

    internal static bool IsDirectEntryConflict(Item? local, Item? peer)
    {
        if (local?.Node.Name != "Entry" || peer?.Node.Name != "Entry" || local.Parent != peer.Parent ||
            R3CompatibilityIssue(local.Source, peer.Source) is not null ||
            CurrentEqual(local, peer)) return false;
        return !History(local).Any(item => Modified(item) == Modified(peer) && CurrentEqual(item, peer)) &&
            !History(peer).Any(item => Modified(item) == Modified(local) && CurrentEqual(item, local));
    }

    internal static XElement ResolveEntryChoice(Item local, Item peer, KdbxDocument target, bool useRemote, DateTimeOffset now)
    {
        var time = ResolutionTime(local, peer, now);
        var history = RetainedHistory(target.Metadata, ResolutionHistory(local, peer));
        var entry = ImportEntry(useRemote ? peer : local, target);
        entry.Element("History")?.Remove();
        entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(time));
        entry.Add(new XElement("History", history.OrderBy(Modified).Select(item =>
        {
            var revision = ImportEntry(item, target);
            revision.Element("History")?.Remove();
            return revision;
        })));
        return entry;
    }

    private static Item? SelectForPlan(Guid id, Item? local, Item? peer, XElement? deletion, DateTimeOffset now,
        bool localVerified, bool peerVerified, IReadOnlyDictionary<Guid, bool>? decisions)
    {
        bool keepRemote = false;
        var approved = decisions?.TryGetValue(id, out keepRemote) == true;
        try
        {
            var choice = SelectCurrent(local, peer, deletion, now, localVerified, peerVerified);
            if (approved) throw Review("stale_conflict_decision");
            return choice;
        }
        catch (PilotFailure failure) when (approved && failure.Stage == "competing_substantive_changes" &&
            local?.Node.Name == "Entry" && peer?.Node.Name == "Entry" && local.Parent == peer.Parent)
        {
            return keepRemote ? peer : local;
        }
    }

    private static DateTimeOffset ResolutionTime(Item local, Item peer, DateTimeOffset now)
    {
        if (Modified(local) is not { } a || Modified(peer) is not { } b)
            throw Review("entry_resolution_requires_valid_chronology");
        var second = Math.Max(now.ToUnixTimeSeconds(), Math.Max(a.ToUnixTimeSeconds(), b.ToUnixTimeSeconds()) + 1);
        var result = DateTimeOffset.FromUnixTimeSeconds(second);
        if (result > now.AddMinutes(5)) throw Review("entry_resolution_requires_valid_chronology");
        return result;
    }

    private static List<Item> ResolutionHistory(Item local, Item peer)
    {
        var history = DistinctHistory(local, peer);
        foreach (var input in new[] { local, peer })
        {
            var index = history.FindIndex(item => SameRevision(item, input));
            if (index < 0) history.Add(input);
            else if (HasExplicitPasswordPlaceholder(input) && !HasExplicitPasswordPlaceholder(history[index])) history[index] = input;
        }
        return history;
    }

    private static void RequireCompatibleInputs(KdbxDocument local, KdbxDocument peer)
    {
        if (R3CompatibilityIssue(local, peer) is { } issue) throw Review(issue);
    }

    /// <summary>
    /// Chooses the current revision of one object, or null when it is deleted. A newer date alone is not proof. One
    /// side wins when its history contains the other side's revision, or when the other side is the last verified copy
    /// and so did not change. A deletion wins only over a revision known to be older and unchanged. Dates more than
    /// five minutes ahead of this computer are not trusted. Anything undecided goes to the user.
    /// </summary>
    private static Item? SelectCurrent(Item? one, Item? two, XElement? deletion, DateTimeOffset now,
        bool localPreviouslyVerified, bool remotePreviouslyVerified)
    {
        if (one is null && two is null) return null;
        var available = one ?? two!;
        if (deletion is not null)
        {
            // A previously verified exact input establishes that the surviving revision
            // has not changed. A later tombstone alone cannot establish that fact.
            if (one is not null && two is not null || !(one is null ? remotePreviouslyVerified : localPreviouslyVerified) ||
                Modified(available) is not { } revision ||
                revision >= DeletionTime(deletion)) throw Review("delete_versus_edit");
            if (History(available).Any(item => Modified(item) > revision))
                throw Review("delete_history_requires_review");
            return null;
        }

        if (one is null || two is null)
        {
            if (Modified(available) > now.AddMinutes(5)) throw Review("future_dated_edit");
            return available;
        }
        if (one.Node.Name != two.Node.Name) throw Review("object_kind_conflict");
        if (CurrentEqual(one, two))
        {
            if (Modified(one) == Modified(two)) return one;
            if (Modified(one) > now.AddMinutes(5)) return two;
            if (Modified(two) > now.AddMinutes(5)) return one;
            return Modified(two) > Modified(one) ? two : one;
        }
        if (Modified(one) is not { } a || Modified(two) is not { } b ||
            a > now.AddMinutes(5) || b > now.AddMinutes(5))
            throw Review("untrusted_revision_chronology");
        var leftSuccessor = a >= b && History(one).Any(revision => Modified(revision) == b && CurrentEqual(revision, two));
        var rightSuccessor = b >= a && History(two).Any(revision => Modified(revision) == a && CurrentEqual(revision, one));
        if (localPreviouslyVerified != remotePreviouslyVerified)
        {
            var unchanged = localPreviouslyVerified ? one : two;
            var changed = localPreviouslyVerified ? two : one;
            var reversed = localPreviouslyVerified ? leftSuccessor : rightSuccessor;
            var verifiedSuccessor = localPreviouslyVerified ? rightSuccessor : leftSuccessor;
            // A peer that was already verified may itself prove it supersedes this local revision.
            // The reverse direction must still refuse a remote rollback.
            if (remotePreviouslyVerified && reversed && !verifiedSuccessor) return two;
            if (localPreviouslyVerified && reversed && !verifiedSuccessor) throw Review("verified_remote_revision_older");
            var knownOlderRevision = !verifiedSuccessor && History(unchanged).Any(item => CurrentEqual(item, changed));
            if (Modified(changed) < Modified(unchanged) || reversed || knownOlderRevision)
                throw Review("untrusted_revision_chronology");
            if (changed.Node.Name == "Group" ||
                Modified(changed) > Modified(unchanged) && SharedFieldProtectionMatches(unchanged, changed))
                return changed;
        }
        if (leftSuccessor == rightSuccessor) throw Review("competing_substantive_changes");
        return leftSuccessor ? one : two;
    }

    private static Item SelectLocation(Item? one, Item? two, DateTimeOffset now)
    {
        if (one is null || two is null) return one ?? two!;
        var a = LocationTime(one);
        var b = LocationTime(two);
        if (one.Parent == two.Parent)
            return b > a && b <= now.AddMinutes(5) ? two : one;
        var moved = a > b ? one : two;
        var prior = a > b ? two : one;
        if (a is null || b is null || a == b || LocationTime(moved) > now.AddMinutes(5) ||
            prior.Parent is not { } parent ||
            (string?)moved.Node.Element("PreviousParentGroup") != KdbxDocument.Pack(parent) ||
            (string?)prior.Node.Element("PreviousParentGroup") == KdbxDocument.Pack(moved.Parent ?? Guid.Empty))
            throw Review("competing_group_movements");
        return moved;
    }

    private static Dictionary<Guid, XElement> MergeDeletionRecords(KdbxDocument left, KdbxDocument right, DateTimeOffset now)
    {
        var first = Tombstones(left);
        var second = Tombstones(right);
        var merged = new Dictionary<Guid, XElement>();
        foreach (var id in first.Keys.Union(second.Keys))
        {
            var a = first.GetValueOrDefault(id);
            var b = second.GetValueOrDefault(id);
            if (new[] { a, b }.Any(record => record is not null &&
                (DeletionTime(record) == DateTimeOffset.MinValue || DeletionTime(record) > now.AddMinutes(5))))
                throw Review("untrusted_deletion_history");
            var selected = DeletionTime(a) >= DeletionTime(b) ? a : b;
            if (selected is not null) merged.Add(id, new XElement(selected));
        }
        return merged;
    }

    private static DateTimeOffset? Modified(Item item) =>
        KdbxDocument.ReadTime(item.Node.Element("Times")?.Element("LastModificationTime"));

    private static DateTimeOffset? LocationTime(Item item) =>
        KdbxDocument.ReadTime(item.Node.Element("Times")?.Element("LocationChanged"));

    private static bool CurrentEqual(Item left, Item right) =>
        XmlEqual(CurrentProjection(left), CurrentProjection(right));

    private static XElement CurrentProjection(Item item)
    {
        var copy = ForIntent(item);
        copy.Element("History")?.Remove();
        if (copy.Name == "Group")
        {
            copy.Element("IsExpanded")?.Remove();
            copy.Element("LastTopVisibleEntry")?.Remove();
        }
        var protectedPasswordDefault = Is(item.Source.Metadata.Element("MemoryProtection")?.Element("ProtectPassword"), "True");
        NormalizeR3Node(copy, protectedPasswordDefault);
        if (copy.Name == "Entry") UnifyNotesLineBreaks(copy);
        if (copy.Name == "Entry") WriteIconSource(copy, null);
        return copy;
    }

    /// <summary>
    /// Issue #10: the WinUI editor stores a line break in Notes as CR, other clients as LF or CRLF. R3 compares the Notes
    /// field of an entry with CRLF and lone CR read as LF. Only this comparison projection changes: stored values, other
    /// fields, protection flags, blank lines and other whitespace remain exact.
    /// </summary>
    private static void UnifyNotesLineBreaks(XElement entry)
    {
        foreach (var value in entry.Elements("String").Where(field => (string?)field.Element("Key") == "Notes")
            .Select(field => field.Element("Value")).OfType<XElement>())
        {
            if (KdbxDocument.IsProtected(value))
            {
                if (MemorySecret.SealWithUnifiedLineBreaks(value.Value) is { } sealedValue) value.Value = sealedValue;
            }
            else if (value.Value.Contains('\r'))
                value.Value = value.Value.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        }
    }

    /// <summary>Entries whose current revision or placement differs, or that were added or removed.</summary>
    internal static IReadOnlySet<Guid> ChangedEntryIds(KdbxDocument before, KdbxDocument after)
    {
        var oldEntries = Index(before);
        var newEntries = Index(after);
        var changed = new HashSet<Guid>();
        foreach (var (id, item) in newEntries)
            if (item.Node.Name == "Entry" && (!oldEntries.TryGetValue(id, out var previous) ||
                !CurrentEqual(previous, item) || previous.Parent != item.Parent))
                changed.Add(id);
        foreach (var (id, item) in oldEntries)
            if (item.Node.Name == "Entry" && !newEntries.ContainsKey(id))
                changed.Add(id);
        return changed;
    }

    internal static (int Added, int Modified, int Deleted) InstalledEntryChanges(KdbxDocument before, KdbxDocument after)
    {
        var oldEntries = Index(before);
        var newEntries = Index(after);
        var added = newEntries.Count(pair => pair.Value.Node.Name == "Entry" && !oldEntries.ContainsKey(pair.Key));
        var modified = newEntries.Count(pair => pair.Value.Node.Name == "Entry" &&
            oldEntries.TryGetValue(pair.Key, out var previous) && (!CurrentEqual(previous, pair.Value) || previous.Parent != pair.Value.Parent));
        var deleted = oldEntries.Count(pair => pair.Value.Node.Name == "Entry" && !newEntries.ContainsKey(pair.Key));
        return (added, modified, deleted);
    }

    private static bool SharedFieldProtectionMatches(Item previous, Item changed)
    {
        var fields = changed.Node.Elements("String").ToDictionary(field => field.Element("Key")!.Value, StringComparer.Ordinal);
        return previous.Node.Elements("String").All(field =>
        {
            var wasProtected = KdbxDocument.IsProtected(field.Element("Value")!);
            return fields.TryGetValue(field.Element("Key")!.Value, out var replacement)
                ? wasProtected == KdbxDocument.IsProtected(replacement.Element("Value")!)
                : !wasProtected;
        });
    }

    // 1.1.4 (December 20 pilot conflict): SpartaVault.WebsiteIcon (1.1.3) records which website an entry's icon came from.
    // It is derived presentation information, not a credential change: another client may drop it while keeping the
    // entry's modification time and history, which left two revisions with the same time differing only by it
    // (competing_substantive_changes). Revision comparison leaves out this one custom data key (every other key, the icon
    // itself, history and attachments still count); the reconciled entry keeps a record only where it is valid for its
    // own icon and website, taken from either input, and candidate verification checks that independently.
    private static XElement? IconSourceItem(XElement entry) => entry.Element("CustomData")?.Elements("Item")
        .FirstOrDefault(item => (string?)item.Element("Key") == Vault.WebsiteIconKey);

    private static string? IconSourceValue(XElement? entry) => entry is null ? null : (string?)IconSourceItem(entry)?.Element("Value");

    // The website host as Sparta's icon download names it (an address without a scheme is read as https).
    internal static string? WebsiteHost(string? value)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > 2048) return null;
        if (!value.Contains("://", StringComparison.Ordinal)) value = "https://" + value;
        try
        {
            return Uri.TryCreate(value, UriKind.Absolute, out var url) && url.HostNameType == UriHostNameType.Dns
                ? url.IdnHost.TrimEnd('.').ToLowerInvariant() : null;
        }
        catch (Exception error) when (error is UriFormatException or ArgumentException or InvalidOperationException) { return null; }
    }

    private static bool SameIconAndWebsite(XElement one, XElement two) =>
        (string?)one.Element("CustomIconUUID") == (string?)two.Element("CustomIconUUID") &&
        WebsiteHost(KdbxDocument.Field(one, "URL")) == WebsiteHost(KdbxDocument.Field(two, "URL"));

    internal static bool IconSourceValid(XElement entry, string? value) =>
        value?.Split(' ') is [{ Length: > 0 } host, { Length: > 0 } uuid] && uuid != ZeroUuid &&
        (string?)entry.Element("CustomIconUUID") == uuid &&
        string.Equals(WebsiteHost(KdbxDocument.Field(entry, "URL")), host, StringComparison.OrdinalIgnoreCase);

    private static void WriteIconSource(XElement entry, string? value)
    {
        var data = entry.Element("CustomData");
        data?.Elements("Item").Where(item => (string?)item.Element("Key") == Vault.WebsiteIconKey).Remove();
        if (value is not null)
        {
            if (data is null) entry.Add(data = new XElement("CustomData"));
            data.Add(new XElement("Item", new XElement("Key", Vault.WebsiteIconKey), new XElement("Value", value)));
        }
        else if (data is { HasElements: false, HasAttributes: false }) data.Remove();
    }

    // The reconciled entry keeps its own record when valid for its icon and website, otherwise one from either input
    // that is valid for it (a record dropped by another client is restored), otherwise none (a stale record is dropped).
    private static void SettleIconSource(XElement node, Item? one, Item? two)
    {
        var current = IconSourceValue(node);
        var chosen = IconSourceValid(node, current) ? current
            : new[] { one, two }.Select(input => IconSourceValue(input?.Node)).FirstOrDefault(value => IconSourceValid(node, value));
        if (chosen != current) WriteIconSource(node, chosen);
    }

    // Candidate verification: a record is never invented or moved. It must be one an input carries, and either valid for
    // the candidate's icon and website or carried unchanged from an input with the same icon and website.
    private static bool IconSourcePermitted(XElement found, Item? one, Item? two) =>
        IconSourceValue(found) is not { } recorded ||
        new[] { one, two }.Any(input => input is not null && IconSourceValue(input.Node) == recorded &&
            (IconSourceValid(found, recorded) || SameIconAndWebsite(input.Node, found)));

    internal static string EntryRevisionStamp(Item entry)
    {
        var revisions = History(entry).Select(item =>
            $"{Modified(item):O}|{WithoutFormat(CurrentProjection(item)).ToString(SaveOptions.DisableFormatting)}")
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        return Snapshot.ComputeHash(System.Text.Encoding.UTF8.GetBytes(
            $"{entry.Parent:N}|{Modified(entry):O}|{LocationTime(entry):O}|{PreviousParent(entry)}|" +
            WithoutFormat(CurrentProjection(entry)).ToString(SaveOptions.DisableFormatting) + "|" + string.Join("|", revisions)));
    }

    private static string? PreviousParent(Item item) =>
        item.Node.Element("PreviousParentGroup") is { Value: var value } && value.Length > 0 && value != ZeroUuid ? value : null;

    internal static IReadOnlyList<string> R3DifferingFields(Item local, Item remote)
    {
        var x = CurrentProjection(local);
        var y = CurrentProjection(remote);
        var names = DifferentStringKeys(x, y).Select(name => name is "Title" or "UserName" or "Password" or "URL" or "Notes" ? name : "Custom fields")
            .Distinct().ToList();
        x.Elements("String").Remove();
        y.Elements("String").Remove();
        // 1.1.4: the review names each kind of difference instead of "History, attachments or metadata". Only names are
        // returned: no values, so nothing secret reaches the screen or the logs through them.
        if (History(local).Any(item => !History(remote).Any(other => SameRevision(item, other))) ||
            History(remote).Any(item => !History(local).Any(other => SameRevision(item, other))))
            names.Add(ConflictDifferences.EntryHistory);
        Category(ConflictDifferences.Attachments, node => node.Elements("Binary"));
        Category(ConflictDifferences.WebsiteIcon, node => node.Elements().Where(item => item.Name.LocalName is "IconID" or "CustomIconUUID"));
        if (IconSourceValue(local.Node) != IconSourceValue(remote.Node)) names.Add(ConflictDifferences.IconSource);
        Category(ConflictDifferences.Tags, node => node.Elements("Tags"));
        Category(ConflictDifferences.Expiration, node => node.Element("Times")?.Elements()
            .Where(item => item.Name.LocalName is "Expires" or "ExpiryTime") ?? []);
        if (!XmlEqual(x, y)) names.Add(ConflictDifferences.OtherMetadata);
        if (local.Parent != remote.Parent) names.Add("Group");
        return names;

        // Compares one part of both revisions, then leaves it out of the remaining comparison.
        void Category(string name, Func<XElement, IEnumerable<XElement>> part)
        {
            var a = part(x).ToArray();
            var b = part(y).ToArray();
            if (!XmlEqual(new XElement("Part", a.Select(item => new XElement(item))), new XElement("Part", b.Select(item => new XElement(item)))))
                names.Add(name);
            foreach (var item in a.Concat(b)) item.Remove();
        }
    }



    internal static IReadOnlySet<string> R3DifferentStringKeys(Item? local, Item? remote) =>
        DifferentStringKeys(local is null ? null : CurrentProjection(local), remote is null ? null : CurrentProjection(remote));

    private static IReadOnlySet<string> DifferentStringKeys(XElement? local, XElement? remote)
    {
        var a = (local?.Elements("String") ?? []).ToDictionary(field => field.Element("Key")!.Value, StringComparer.Ordinal);
        var b = (remote?.Elements("String") ?? []).ToDictionary(field => field.Element("Key")!.Value, StringComparer.Ordinal);
        return a.Keys.Union(b.Keys).Where(name => !XmlEqual(a.GetValueOrDefault(name), b.GetValueOrDefault(name)))
            .ToHashSet(StringComparer.Ordinal);
    }

    private static bool SameRevision(Item one, Item two) =>
        Modified(one) == Modified(two) && CurrentEqual(one, two);

    private static IEnumerable<Item> History(Item? item) => item is null ? [] :
        (item.Node.Element("History")?.Elements("Entry") ?? []).Select(node => new Item(node, item.Parent, item.Source));

    internal static bool HistoryWasPruned(KdbxDocument original, KdbxDocument candidate)
    {
        var output = Index(candidate);
        return Index(original).Any(pair => output.TryGetValue(pair.Key, out var retained) &&
            History(pair.Value).Any(revision => !History(retained).Any(item => SameRevision(item, revision))));
    }

    private static Item[] RetainedHistory(XElement metadata, IEnumerable<Item> history) =>
        HistoryRetention.From(metadata).Retain(history, item => item.Node, item => item.Source);

    private static List<Item> RequiredHistory(Item? one, Item? two, Item selected,
        bool localPreviouslyVerified, bool remotePreviouslyVerified, out int duplicates)
    {
        var result = DistinctHistory(one, two, out duplicates);
        if (one?.Node.Name != "Entry" || two?.Node.Name != "Entry" ||
            localPreviouslyVerified == remotePreviouslyVerified || CurrentEqual(one, two)) return result;
        var known = localPreviouslyVerified ? one : two;
        if (!ReferenceEquals(selected, known) && !result.Any(previous => SameRevision(previous, known))) result.Add(known);
        return result;
    }

    private static List<Item> DistinctHistory(Item? one, Item? two) => DistinctHistory(one, two, out _);

    /// <summary>
    /// Both histories without repeats, in an order that keeps each side's own sequence even where dates are equal.
    /// </summary>
    private static List<Item> DistinctHistory(Item? one, Item? two, out int duplicates)
    {
        var result = new List<Item>();
        duplicates = 0;
        foreach (var revision in History(one))
        {
            var index = result.FindIndex(previous => SameRevision(previous, revision));
            if (index < 0) result.Add(revision);
            else
            {
                duplicates++;
                PreserveExplicitPassword(revision, index);
            }
        }

        // KDBX timestamps can tie. Preserve the peer sequence before a shared successor so
        // an expired peer-only predecessor cannot be appended after newer local revisions.
        var insertBefore = result.Count;
        foreach (var revision in History(two).Reverse())
        {
            var index = result.FindIndex(previous => SameRevision(previous, revision));
            if (index < 0) result.Insert(insertBefore, revision);
            else
            {
                duplicates++;
                PreserveExplicitPassword(revision, index);
                insertBefore = Math.Min(insertBefore, index);
            }
        }
        return result;

        void PreserveExplicitPassword(Item revision, int index)
        {
            if (HasExplicitPasswordPlaceholder(revision) && !HasExplicitPasswordPlaceholder(result[index]))
                result[index] = revision;
        }
    }

    private static bool MetadataEqual(XElement left, XElement right) =>
        XmlEqual(MetadataProjection(left), MetadataProjection(right));

    private static XElement MetadataProjection(XElement source) => NormalizeR3Metadata(source);

    /// <summary>
    /// Merges the vault's own settings: icons from both sides, the stricter history limits, and a recycle bin created
    /// on one side. Any other difference needs review, and one in protection settings always does.
    /// </summary>
    private static XElement TwoInputMetadata(KdbxDocument left, KdbxDocument right, DateTimeOffset now,
        bool localPreviouslyVerified, bool remotePreviouslyVerified)
    {
        // Icons are content-bearing UUID references like attachments. Retain both
        // sets when they agree on shared UUIDs. Review conflicting database settings.
        var result = new XElement(left.Metadata);
        var rightMeta = right.Metadata;
        var localValues = MetadataProjection(left.Metadata);
        var peerValues = MetadataProjection(rightMeta);
        var newRecycleBin = RecycleBinInitialization(left, right, now, localPreviouslyVerified, remotePreviouslyVerified);
        var binSetting = newRecycleBin is null ? RecycleBinSetting(left, right, now, localPreviouslyVerified, remotePreviouslyVerified) : null;
        foreach (var name in left.Metadata.Elements().Select(item => item.Name).Union(rightMeta.Elements().Select(item => item.Name)))
        {
            if (MetaUi.Contains(name.LocalName)) continue;
            var one = left.Metadata.Element(name);
            var two = rightMeta.Element(name);
            if (name == "CustomIcons")
            {
                var icons = (one?.Elements("Icon") ?? []).Concat(two?.Elements("Icon") ?? []).GroupBy(item => item.Element("UUID")?.Value);
                var group = new XElement("CustomIcons");
                foreach (var icon in icons)
                {
                    var first = icon.First();
                    if (icon.Key is null || icon.Any(item => !XmlEqual(first, item))) throw Review("competing_custom_icons");
                    group.Add(new XElement(first));
                }
                result.Element(name)?.Remove();
                if (group.HasElements) result.Add(group);
            }
            else if (newRecycleBin is not null && name.LocalName is "RecycleBinUUID" or "RecycleBinChanged")
            {
                result.Element(name)?.Remove();
                result.Add(new XElement(newRecycleBin.Metadata.Element(name)!));
            }
            else if (binSetting is not null && name.LocalName is "RecycleBinEnabled" or "RecycleBinChanged")
            {
                result.Element(name)?.Remove();
                if (binSetting.Metadata.Element(name) is { } adopted) result.Add(new XElement(adopted));
            }
            else if (name.LocalName is "HistoryMaxItems" or "HistoryMaxSize" &&
                HistoryRetention.Limit(one) != HistoryRetention.Limit(two))
                result.SetElementValue(name, Math.Min(HistoryRetention.Limit(one), HistoryRetention.Limit(two)));
            else if (name == "CustomData")
            {
                result.Element(name)?.Remove();
                result.Add(MergeDatabaseCustomData(one, two));
            }
            else if (XmlEqual(localValues.Element(name), peerValues.Element(name)) ||
                name.LocalName is "SettingsChanged" or "DatabaseDescriptionChanged" or "DefaultUserNameChanged" or
                    "MasterKeyChanged" or "RecycleBinChanged" or "EntryTemplatesGroupChanged" &&
                (one is null || two is null) && KdbxDocument.ReadTime(one ?? two) is not null)
            {
                if (one is null && two is not null) result.Add(new XElement(two));
            }
            else throw Review(name.LocalName is "MemoryProtection" or "MasterKeyChangeRec" or "MasterKeyChangeForce" or "MasterKeyChangeForceOnce"
                ? "cryptographic_security_mismatch" : "database_metadata_requires_review");
        }
        return result;
    }
}

/// <summary>
/// 1.1.4: the kinds of difference, other than named fields and the group, that the conflict review lists for two entry
/// revisions. Names only, never values.
/// </summary>
public static class ConflictDifferences
{
    public const string EntryHistory = "Entry history";
    public const string Attachments = "Attachments";
    public const string WebsiteIcon = "Website icon";
    public const string IconSource = "Website icon source metadata";
    public const string Tags = "Tags";
    public const string Expiration = "Expiration settings";
    public const string OtherMetadata = "Other entry metadata";

    public static IReadOnlyList<string> Categories { get; } =
        [EntryHistory, Attachments, WebsiteIcon, IconSource, Tags, Expiration, OtherMetadata];
}