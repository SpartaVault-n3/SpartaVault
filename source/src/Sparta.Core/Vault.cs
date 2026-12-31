using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// One open, authenticated vault: its decrypted model, credentials and file location. Saves through encrypted staging,
/// verification and atomic replace. Only VaultSession uses it, one call at a time.
/// </summary>
internal sealed partial class Vault : IDisposable
{
    private KdbxKey key;
    // D-095-11: after a master password change, the key it replaced. It authenticates peer copies (the WebDAV copy,
    // older snapshots) still encrypted with the previous credentials until the change reaches the server. Session-only.
    private KdbxKey? previousKey;
    private KdbxDocument document;
    private string savedHash;
    private bool dirty;
    internal bool HasUnsavedChanges => dirty;
    internal string SavedHash => savedHash;

    private Vault(string file, KdbxKey key, KdbxDocument document, string savedHash, LocalVaultEnvelope? envelope = null)
    {
        Path = file;
        this.key = key;
        this.document = document;
        this.savedHash = savedHash;
        Envelope = envelope;
        WrapsActiveFile = envelope is not null;
    }

    public string Path { get; }
    internal LocalVaultEnvelope? Envelope { get; set; }
    internal bool WrapsActiveFile { get; }
    internal LocalVaultEnvelope? ActiveEnvelope => WrapsActiveFile ? Envelope : null;
    // Preserve the scope of verified state and publication evidence after a physical relocation.
    internal string SyncStatePath { get; set; } = "";
    internal string SyncScope => SyncStatePath.Length == 0 ? Path : SyncStatePath;
    public string Identity => Convert.ToHexString(document.Identity.ToByteArray());
    public string Name => document.Name;
    public bool CanEdit => document.CanWrite;
    private string RecoveryAnchor => Envelope is not null && !WrapsActiveFile
        ? System.IO.Path.Combine(Envelope.Directory, "local.kdbx") : Path;
    public string RecoveryPath => RecoveryAnchor + ".sparta080.previous.kdbx";
    internal VaultRecovery Recovery(PilotOperation? log = null, RecoveryStore store = RecoveryStore.Current) =>
        new(RecoveryAnchor, log, store, Envelope);
    internal VerifiedBaseline Baseline(Uri resource, string? stateRoot, PilotOperation? log) =>
        new(SyncScope, resource, Identity, stateRoot, log, Envelope);
    internal void RotateEnvelope(CancellationToken token)
    {
        if (!WrapsActiveFile || Envelope is null) return;
        var current = ReadActive();
        if (current.Hash != savedHash) throw Integrity("rotation_input_changed");
        Envelope = Envelope.Generations.Rotate(current, document.Identity, token);
        Recovery(store: RecoveryStore.PreviousVersions).PrunePreviousVersions(current.Hash, Identity);
        // D-095-10: five snapshots per vault in total; the envelope keys only removed copies used are retired next.
        Recovery().PruneRecoveryCopies(Identity, [System.IO.Path.GetDirectoryName(Path)!,
            System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080", "sync-state")],
            Recovery(store: RecoveryStore.PreviousVersions));
        Envelope.Generations.RetireUnreferenced(current.Hash);
    }

    private Snapshot ReadActive() => ReadFile(Path, WrapsActiveFile ? Envelope : null, EnvelopePurpose.Active, "active");
    public KdbxDocument Document => document;

    public static Vault Open(string path, KdbxKey key, CancellationToken ct, LocalVaultEnvelope? envelope = null, PilotOperation? log = null)
    {
        var absolute = System.IO.Path.GetFullPath(path);
        var snapshot = ReadFile(absolute, envelope, EnvelopePurpose.Active, "active");
        return new Vault(absolute, key, Authenticate(snapshot, key, ct, log, "local"), snapshot.Hash, envelope);
    }

    internal static Vault InstallNewCopy(string destination, KdbxKey key, Snapshot snapshot, CancellationToken token,
        LocalVaultEnvelope? envelope = null)
    {
        var model = KdbxFile.Open(snapshot.Bytes, key, token);
        try
        {
            model.RequireWritable();
            token.ThrowIfCancellationRequested();
            WriteNewFile(destination, snapshot, envelope, EnvelopePurpose.Active, "active", token);
            return new(destination, key, model, snapshot.Hash, envelope);
        }
        catch { model.Dispose(); throw; }
    }

    public static Vault Create(string path, string name, KdbxKey key, CancellationToken ct, KdbxSettings? settings = null) =>
        Create(path, name, key, ct, settings, null);

    /// <summary><paramref name="seed"/> fills the new model (an import) before the same round-trip check and create-new write.</summary>
    internal static Vault Create(string path, string name, KdbxKey key, CancellationToken ct, KdbxSettings? settings, Action<KdbxDocument>? seed)
    {
        var absolute = System.IO.Path.GetFullPath(path);
        var model = KdbxDocument.Create(name, settings);
        try
        {
            seed?.Invoke(model);
            var encrypted = new Snapshot(KdbxFile.Save(model, key, ct));
            using var reopened = KdbxFile.Open(encrypted.Bytes, key, ct);
            if (!Reconciler.Equivalent(model, reopened))
                throw Integrity("new_vault_round_trip");
            WriteNewFile(absolute, encrypted);
            return new(absolute, key, model, encrypted.Hash);
        }
        catch { model.Dispose(); throw; }
    }

    /// <summary>
    /// Creates or edits one entry. Everything is validated before the first change, and an existing entry's previous
    /// revision is added to its history first.
    /// </summary>
    public Guid SetEntry(EntryEdit edit)
    {
        document.RequireWritable();
        var target = document.FindGroup(edit.GroupId) ?? throw new ArgumentException("Unknown destination group.");
        if (target == RecycleBin || InRecycleBin(target))
            throw new PilotFailure("invalid_group_target", "Choose a destination outside the recycle bin.");
        if (!Enum.IsDefined(edit.Template) || edit.TemplateValues?.Any(field => !EntryTemplates.IsField(field.Key) || field.Value.Length > 4096) == true)
            throw new ArgumentException("Invalid entry template fields.");
        if (edit.CustomFieldChanges is not null)
            foreach (var field in edit.CustomFieldChanges)
                ValidateCustomField(field.Name);
        var now = DateTimeOffset.UtcNow;
        XElement entry;
        if (edit.Id is { } id)
        {
            entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
            if (InRecycleBin(entry))
                throw new PilotFailure("entry_in_recycle", "Restore the entry before editing it.");
            RequireNotArchived(entry);
            if (edit.CustomFieldChanges is not null)
                foreach (var change in edit.CustomFieldChanges) ValidateFieldRename(entry, change);
            BackUp(entry);
        }
        else
        {
            entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())),
                new XElement("IconID", 0), KdbxDocument.Times(now));
            target.Add(entry);
            EntryTemplates.Initialize(entry, edit.Template);
        }

        var originalParent = entry.Parent!;
        var times = entry.Element("Times");
        if (times is null)
        {
            times = KdbxDocument.Times(now);
            entry.AddFirst(times);
        }
        if (originalParent != target)
        {
            entry.SetElementValue("PreviousParentGroup", KdbxDocument.Pack(KdbxDocument.Id(originalParent)));
            times.SetElementValue("LocationChanged", KdbxDocument.Time(now));
            entry.Remove();
            target.Add(entry);
        }
        Write("Title", edit.Title);
        Write("UserName", edit.UserName);
        Write("URL", edit.Website);
        Write("Notes", edit.Notes);
        if (edit.Password is not null)
            Write("Password", edit.Password);
        if (edit.Tags is not null)
            entry.SetElementValue("Tags", edit.Tags);
        if (edit.TemplateValues is not null)
        {
            EntryTemplates.SetTemplate(entry, edit.Template);
            foreach (var field in edit.TemplateValues)
            {
                var stored = EntryTemplates.ValueElement(entry, field.Key);
                var protect = EntryTemplates.IsSensitive(field.Key) || stored is not null && KdbxDocument.IsProtected(stored);
                KdbxDocument.SetField(entry, field.Key, field.Value, protect);
            }
        }
        if (edit.CustomFieldChanges is not null)
            foreach (var field in edit.CustomFieldChanges)
                ApplyFieldChange(entry, field);
        times.SetElementValue("LastModificationTime", KdbxDocument.Time(now));
        dirty = true;
        return KdbxDocument.Id(entry);

        void Write(string field, string value)
        {
            var stored = EntryTemplates.ValueElement(entry, field);
            if (stored is not null && KdbxDocument.Field(entry, field) == value) return;
            var configured = document.Metadata.Element("MemoryProtection")?.Element("Protect" + field)?.Value;
            var protect = stored is null ? string.Equals(configured, "True", StringComparison.OrdinalIgnoreCase) :
                KdbxDocument.IsProtected(stored);
            KdbxDocument.SetField(entry, field, value, field == "Password" || protect);
        }
    }

    public void SetNotes(Guid id, string expected, string text)
    {
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        if (InRecycleBin(entry)) throw new PilotFailure("entry_in_recycle", "Restore the entry before editing it.");
        var current = KdbxDocument.Field(entry, "Notes");
        if (text == current) return;
        if (expected != current)
            throw new PilotFailure("notes_changed", "The saved Notes changed. Copy your draft before reloading the saved version.");
        var value = EntryTemplates.ValueElement(entry, "Notes");
        var protect = value is null ? document.Metadata.Element("MemoryProtection")?.Element("ProtectNotes")?.Value
            .Equals("True", StringComparison.OrdinalIgnoreCase) == true : KdbxDocument.IsProtected(value);
        KdbxDocument.SetField(BeginEdit(id), "Notes", text, protect);
    }

    public void SetCustomField(Guid id, string name, string? value, bool protect)
    {
        ValidateCustomField(name);
        WriteCustomField(BeginEdit(id), name, value, protect);
    }

    public void EditCustomField(Guid id, EntryTemplateValue field)
    {
        ValidateCustomField(field.Name);
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        ValidateFieldRename(entry, field);
        ApplyFieldChange(BeginEdit(id), field);
    }

    private static void ValidateFieldRename(XElement entry, EntryTemplateValue change)
    {
        if (change.PreviousName is not { } previous || previous == change.Name) return;
        ValidateCustomField(previous);
        if (EntryTemplates.ValueElement(entry, previous) is null || EntryTemplates.ValueElement(entry, change.Name) is not null)
            throw new PilotFailure("custom_field_changed", "The custom field changed or the new name is already in use. Review the entry before saving.");
    }

    private static void ApplyFieldChange(XElement entry, EntryTemplateValue field)
    {
        if (field.PreviousName is { } previous && previous != field.Name)
            WriteCustomField(entry, previous, null, false);
        WriteCustomField(entry, field.Name, field.Text, field.Protected);
    }

    private static void ValidateCustomField(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128 ||
            name is "Title" or "UserName" or "Password" or "URL" or "Notes")
            throw new ArgumentException("Choose a custom field name.");
    }

    private static void WriteCustomField(XElement entry, string name, string? value, bool protect)
    {
        if (value is null)
            entry.Elements("String").Where(item => (string?)item.Element("Key") == name).Remove();
        else
            KdbxDocument.SetField(entry, name, value, protect);
    }

    public Guid Duplicate(Guid id)
    {
        document.RequireWritable();
        var source = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        RequireNotArchived(source);
        var copy = new XElement(source);
        var copyId = Guid.NewGuid();
        copy.SetElementValue("UUID", KdbxDocument.Pack(copyId));
        copy.Element("History")?.Remove();
        copy.Element("PreviousParentGroup")?.Remove();
        copy.Element("Times")?.ReplaceWith(KdbxDocument.Times(DateTimeOffset.UtcNow));
        KdbxDocument.SetField(copy, "Title", KdbxDocument.Field(source, "Title") + " (copy)", false);
        source.Parent!.Add(copy);
        dirty = true;
        return copyId;
    }

    public void ToggleFavorite(Guid id)
    {
        var entry = BeginEdit(id);
        // 1.1.8: a colon is part of a tag. It was read as a separator here only, so toggling Favorite split "area:one".
        var tags = VaultTags.Split((string?)entry.Element("Tags")).ToList();
        if (tags.RemoveAll(tag => tag.Equals("Favorite", StringComparison.OrdinalIgnoreCase)) == 0)
            tags.Add("Favorite");
        entry.SetElementValue("Tags", string.Join(";", tags));
    }

    public void AddAttachment(Guid id, string inputPath, string? replaceName = null)
    {
        var name = replaceName ?? System.IO.Path.GetFileName(inputPath);
        ValidateAttachmentName(name);
        var selected = replaceName is null ? null : FindAttachment(id, replaceName);
        if (selected is null && AttachmentFields(id).Any(field => string.Equals((string?)field.Element("Key"), name, StringComparison.OrdinalIgnoreCase)))
            throw new PilotFailure("attachment_exists", "An attachment already uses that name. Select Replace to change its contents.");
        using var source = File.OpenRead(inputPath);
        using var data = new ClearingMemoryStream(16 * 1024 * 1024,
            () => new InvalidDataException("The attachment is larger than 16 MB."));
        KdbxFile.CopyBounded(source, data, CancellationToken.None);
        var entry = BeginEdit(id);
        var attachment = selected;
        var content = new byte[checked((int)data.Length + 1)];
        content[0] = 1;
        data.GetBuffer().AsSpan(0, (int)data.Length).CopyTo(content.AsSpan(1));
        var index = document.Binaries.FindIndex(item => item.AsSpan().SequenceEqual(content));
        if (index < 0)
        {
            index = document.Binaries.Count;
            document.Binaries.Add(content);
        }
        else KdbxKey.Clear(content);
        var reference = new XElement("Binary", new XElement("Key", name),
            new XElement("Value", new XAttribute("Ref", index)));
        if (attachment is not null)
            attachment.ReplaceWith(reference);
        else if (entry.Element("History") is { } history)
            history.AddBeforeSelf(reference);
        else entry.Add(reference);
    }

    public void ExportAttachment(Guid id, string name, string outputPath)
    {
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        var field = entry.Elements("Binary").FirstOrDefault(item => (string?)item.Element("Key") == name);
        var value = (string?)field?.Element("Value")?.Attribute("Ref");
        if (!int.TryParse(value, out var index) || index < 0 || index >= document.Binaries.Count)
            throw new ArgumentException("Unknown attachment.");
        using var destination = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        destination.Write(document.Binaries[index].AsSpan(1));
    }

    public void RestoreHistory(Guid id, int revision)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        RequireNotArchived(entry);
        var selected = entry.Element("History")?.Elements("Entry").ElementAtOrDefault(revision)
            ?? throw new ArgumentException("Unknown history revision.");
        var restored = new XElement(selected);
        BackUp(entry);
        if (entry.Element("History") is { } history)
            restored.Add(new XElement(history));
        restored.Element("PreviousParentGroup")?.Remove();
        if (entry.Element("PreviousParentGroup") is { } parent)
            restored.Add(new XElement(parent));
        var currentTimes = entry.Element("Times");
        var times = restored.Element("Times");
        if (times is null)
        {
            times = KdbxDocument.Times(DateTimeOffset.UtcNow);
            restored.Add(times);
        }
        if (currentTimes?.Element("LocationChanged") is { } location)
            times.SetElementValue("LocationChanged", location.Value);
        times.SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
        entry.ReplaceWith(restored);
        dirty = true;
    }

    private XElement BeginEdit(Guid id)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        RequireNotArchived(entry);
        BackUp(entry);
        entry.Element("Times")?.SetElementValue("LastModificationTime", KdbxDocument.Time(DateTimeOffset.UtcNow));
        dirty = true;
        return entry;
    }

    private void BackUp(XElement entry)
    {
        var previous = new XElement(entry);
        previous.Element("History")?.Remove();
        var history = entry.Element("History");
        if (history is null)
        {
            history = new XElement("History");
            entry.Add(history);
        }
        history.Add(previous);

    }

    public Guid AddGroup(Guid parent, string name)
    {
        document.RequireWritable();
        var target = RequireGroup(parent);
        if (target == RecycleBin || InRecycleBin(target))
            throw new PilotFailure("invalid_group_target", "Choose a destination outside the recycle bin.");
        name = GroupName(name);
        if (target.Ancestors().Count() >= KdbxLimits.MaxDepth - 5)
            throw new PilotFailure("group_depth", "This location exceeds the supported hierarchy depth.");
        var id = Guid.NewGuid();
        target.Add(new XElement("Group", new XElement("UUID", KdbxDocument.Pack(id)), new XElement("Name", name),
            new XElement("IconID", 48), KdbxDocument.Times(DateTimeOffset.UtcNow)));
        dirty = true;
        return id;
    }

    public void DeleteEntry(Guid id, bool allowPermanent = false)
    {
        document.RequireWritable();
        var entry = document.FindEntry(id) ?? throw new ArgumentException("Unknown entry.");
        if (Recycles && !InRecycleBin(entry))
        {
            MoveObject(entry, GetOrCreateBin());
            return;
        }
        if (!allowPermanent)
            throw new PilotFailure("confirmation_required", "Confirm permanent deletion first.");
        MarkDeleted(entry);
    }

    /// <summary>1.1 B2: a retired backup opened for viewing: every save is refused, whatever path requests it.</summary>
    internal bool ReadOnlyView { get; set; }

    /// <summary>1.1.8: the vault was opened read-only for this session; every save is refused, whatever path requests it.</summary>
    internal bool SessionReadOnly { get; set; }

    /// <summary>
    /// Writes pending changes to the active file. The file must still hold the version last read, or another program's
    /// change would be lost. The new version is encrypted, read back and authenticated before it replaces the old one
    /// (Install); on any failure the old file stays in place.
    /// </summary>
    public Snapshot Save(PilotOperation? log = null, Action<Snapshot>? beforeSave = null, CancellationToken ct = default)
    {
        if (ReadOnlyView) throw new PilotFailure("backup_read_only", "This backup is open read-only. Nothing was saved.");
        // A save with nothing to write only verifies the file; one with changes is refused.
        if (SessionReadOnly && dirty)
            throw new PilotFailure(VaultSession.ReadOnlyCode, "This vault is open read-only for this session. Nothing was saved.");
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        var stage = "verify_active_ciphertext";
        var lastCompleted = "";
        var stageClock = System.Diagnostics.Stopwatch.StartNew();
        void Step(string next)
        {
            log?.Write("local_save_stage", ("stage", stage), ("result", "completed"), ("duration_ms", stageClock.ElapsedMilliseconds));
            lastCompleted = stage;
            stage = next;
            stageClock.Restart();
        }
        try
        {
            ActiveEnvelope?.AssertWritable();
            var old = ReadActive();
            if (old.Hash != savedHash)
                throw new PilotFailure("local_changed", "The local vault changed on disk. Review it before replacing it.", stage);
            if (!dirty)
            {
                log?.Write("local_save_completed", ("result", "unchanged"), ("local_sha256", old.Hash));
                return old;
            }
            log?.Write("local_save_started", ("local_sha256", old.Hash));
            Step("preserve_recovery");
            beforeSave?.Invoke(old);
            Step("history_maintenance");
            using var maintained = document.Clone();
            var before = log is null ? 0 : HistoryRetention.CountIn(maintained);
            var pruned = HistoryRetention.From(maintained.Metadata).Prune(maintained);
            log?.Write("local_save_history_maintained", ("local_history_count", before),
                ("retained_history_count", before - pruned), ("pruned_history_count", pruned));
            Step("validate_model");
            if (!KdbxXml.Validate(maintained)) throw Integrity("invalid_local_model");
            var next = SerializeApproved(maintained, ct, Step, log);
            Step("prepare_installation");
            ct.ThrowIfCancellationRequested();
            Install(next, old, log, Step);
            Step("local_committed");
            dirty = false;
            log?.Write("local_save_completed", ("result", "committed"), ("local_sha256", next.Hash),
                ("bytes", next.Bytes.Length), ("duration_ms", elapsed.ElapsedMilliseconds));
            return next;
        }
        catch (Exception error)
        {
            var failure = PilotOperation.Describe(error, ct);
            log?.Write("local_save_failed", ("stage", failure.Stage ?? stage), ("last_completed_stage", lastCompleted),
                ("reason", failure.Code), ("exception_type", error.GetType().Name), ("hresult", error.HResult),
                ("duration_ms", elapsed.ElapsedMilliseconds));
            throw;
        }
    }

    public void DiscardUncommittedChanges()
    {
        if (!dirty) return;
        try
        {
            var saved = ReadActive();
            if (saved.Hash != savedHash) return;
            var authenticated = ReadTrusted(saved);
            document.Dispose();
            document = authenticated;
            dirty = false;
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error) ||
            error is KdbxAuthenticationException or System.Security.Cryptography.CryptographicException)
        {
            // Original failure wins. An on-disk change still blocks later replacement.
        }
    }

    public Snapshot MergeAndSave(Snapshot local, Snapshot remote, PilotOperation? log = null,
        Action<Snapshot>? beforeInstall = null, bool reuseIfEquivalent = false, Snapshot? baseline = null,
        ReconciliationEvidence? previous = null, Action<string>? failurePoint = null)
    {
        using var left = ReadTrusted(local);
        using var right = ReadTrusted(remote);
        using var ancestor = baseline is null ? null : ReadTrusted(baseline);
        using var localBase = previous is null ? null : ReadTrusted(previous.LocalOutput);
        using var remoteBase = previous is null ? null : ReadTrusted(previous.RemoteInput);
        using var merged = Reconciler.Merge(left, right, localBase ?? ancestor, remoteBase ?? ancestor, ancestor);
        failurePoint?.Invoke("candidate_verification");
        if (reuseIfEquivalent && Reconciler.Equivalent(left, merged))
        {
            beforeInstall?.Invoke(local);
            return local;
        }
        failurePoint?.Invoke("candidate_serialization");
        var serialized = SerializeApproved(merged, CancellationToken.None);
        beforeInstall?.Invoke(serialized);
        failurePoint?.Invoke("local_replacement");
        Install(serialized, local, log);
        return serialized;
    }

    public DatabaseAssessment Assess(Snapshot local, Snapshot remote, (BaselineRecord Record, Snapshot Encrypted)? baseline,
        PilotOperation? log, TimeSpan? ambiguity = null) =>
        AssessCompared(local, remote, baseline?.Encrypted, null);

    public DatabaseAssessment? AssessReconciled(Snapshot local, Snapshot remote, ReconciliationEvidence previous,
        TimeSpan ambiguity, Snapshot? baseline = null) => AssessCompared(local, remote, baseline, previous);

    /// <summary>
    /// Decides what the ancestry-based synchronization should do with two copies: nothing, take one side, merge, or ask
    /// for review. Taking one side needs proof from the last verified copy.
    /// </summary>
    private DatabaseAssessment AssessCompared(Snapshot local, Snapshot remote, Snapshot? baseline, ReconciliationEvidence? previous)
    {
        try
        {
            using var left = ReadTrusted(local);
            using var right = ReadTrusted(remote);
            if (!left.CanWrite || !right.CanWrite)
                return new(DatabaseAction.Review, "unknown_or_unsupported_metadata");
            if (Reconciler.SyncEquivalent(left, right))
                return new(DatabaseAction.Equivalent, "audited_logical_equality");
            using var ancestor = baseline is null ? null : ReadTrusted(baseline);
            if (previous is null && ancestor is not null && Reconciler.CanAdoptRemote(left, right, ancestor))
                return new(DatabaseAction.AdoptRemote, "verified_remote_only_ancestry");
            if (previous is null && baseline?.Hash == remote.Hash && ancestor is not null &&
                Reconciler.CanAdoptRemote(right, left, ancestor))
                return new(DatabaseAction.PublishLocal, "verified_local_only_ancestry");
            using var localBase = previous is null ? null : ReadTrusted(previous.LocalOutput);
            using var remoteBase = previous is null ? null : ReadTrusted(previous.RemoteInput);
            using var earlierRemote = previous?.ComparedRemote is { } earlier ? ReadTrusted(earlier) : null;
            if (remoteBase is not null && !Reconciler.SyncEquivalent(right, remoteBase) &&
                (earlierRemote is not null && Reconciler.SyncEquivalent(right, earlierRemote) ||
                 ancestor is not null && Reconciler.SyncEquivalent(right, ancestor)))
                return new(DatabaseAction.Review, "remote_rollback");
            using var candidate = Reconciler.Merge(left, right, localBase ?? ancestor, remoteBase ?? ancestor, ancestor);
            if (Reconciler.Equivalent(candidate, left))
                return new(DatabaseAction.PublishLocal, "verified_local_changes");
            if (Reconciler.Equivalent(candidate, right))
                return new(DatabaseAction.AdoptRemote, "verified_remote_only");
            return new(DatabaseAction.Merge, "verified_independent_changes");
        }
        catch (PilotFailure error) when (error.Code == "semantic_integrity")
        {
            return new(DatabaseAction.Review, error.Stage ?? error.Code);
        }
    }

    public bool Equivalent(Snapshot one, Snapshot two, PilotOperation? log = null)
    {
        using var left = ReadTrusted(one);
        using var right = ReadTrusted(two);
        return Reconciler.Equivalent(left, right);
    }

    // Ciphertexts (by SHA-256) that authenticated under this vault's key and carried its identity. Identical bytes
    // give an identical result, so a repeat check is skipped. Session-only: cleared on Dispose, never persisted.
    private readonly HashSet<string> authenticatedIdentity = new(StringComparer.Ordinal);

    public bool HasIdentity(Snapshot snapshot, CancellationToken token = default, PilotOperation? log = null, string role = "remote")
    {
        lock (authenticatedIdentity)
            if (authenticatedIdentity.Contains(snapshot.Hash))
            {
                log?.Write("kdbx_authentication_reused", ("role", role), ("sha256", snapshot.Hash),
                    ("reason", "authenticated_ciphertext_cache"));
                return true;
            }
        using var comparison = ReadTrusted(snapshot, token, log, role);
        lock (authenticatedIdentity) authenticatedIdentity.Add(snapshot.Hash);
        return true;
    }

    /// <summary>Derives the key for <paramref name="snapshot"/> ahead of authentication; needs no session state.</summary>
    internal void PrepareKey(Snapshot snapshot, CancellationToken token) => KdbxFile.PrepareKey(snapshot.Bytes, key, token);

    public bool CanVerify(Snapshot snapshot)
    {
        using var comparison = ReadTrusted(snapshot);
        return comparison.CanWrite;
    }

    public void VerifyCandidate(Snapshot local, Snapshot remote, Snapshot candidate, Snapshot? baseline,
        ReconciliationEvidence? previous, bool replayCheckpoint = false)
    {
        using var source = ReadTrusted(local);
        using var peer = ReadTrusted(remote);
        using var output = ReadTrusted(candidate);
        if (Reconciler.Equivalent(source, output) && Reconciler.Equivalent(source, peer))
            return;
        using var synced = baseline is null ? null : ReadTrusted(baseline);
        var left = replayCheckpoint ? previous?.ComparedLocal : previous?.LocalOutput;
        var right = replayCheckpoint ? previous?.ComparedRemote : previous?.RemoteInput;
        using var a = left is null ? null : ReadTrusted(left);
        using var b = right is null ? null : ReadTrusted(right);
        if (candidate.Hash == remote.Hash && previous is null && synced is not null && Reconciler.CanAdoptRemote(source, peer, synced))
            return;
        if (candidate.Hash == local.Hash && baseline?.Hash == remote.Hash && previous is null && synced is not null &&
            Reconciler.CanAdoptRemote(peer, source, synced))
            return;
        var beforeLeft = a ?? synced ?? throw Integrity("common_ancestry_unavailable");
        var beforeRight = b ?? synced ?? throw Integrity("common_ancestry_unavailable");
        Reconciler.VerifyInputs(source, peer, output, beforeLeft, beforeRight);
        using var audited = Reconciler.Merge(source, peer, beforeLeft, beforeRight, synced);
        if (!Reconciler.Equivalent(audited, output))
            throw Integrity("candidate_metadata_changed");
    }

    /// <summary>
    /// Merges the local and server copies into a candidate. When one input already holds everything, its own bytes are
    /// the candidate, which avoids a needless save or upload. A new candidate is encrypted, read back and verified
    /// against both inputs. RemoteComplete means the server needs no upload.
    /// </summary>
    internal (Snapshot Candidate, bool RemoteComplete, IReadOnlySet<Guid> ChangedEntries) ReconcileTwoInputs(Snapshot local, Snapshot remote,
        DateTimeOffset now, bool localPreviouslyVerified, bool remotePreviouslyVerified, CancellationToken token, PilotOperation? log = null)
    {
        var phase = System.Diagnostics.Stopwatch.StartNew();
        using var source = ReadTrusted(local, token, log, "local");
        using var peer = ReadTrusted(remote, token, log, "remote");
        log?.Write("two_input_kdbx_authenticated", ("duration_ms", phase.ElapsedMilliseconds));
        phase.Restart();
        Reconciler.LogR3Compatibility(source, peer, log);
        if (HistoryRetention.From(source.Metadata).Fits(source) && Reconciler.TwoInputEquivalent(source, peer) &&
            source.FormatVersion == Reconciler.R3OutputVersion(source, peer) &&
            Reconciler.PreservesExplicitPasswordPlaceholders(source, peer) &&
            Reconciler.PreservesExplicitPasswordPlaceholders(peer, source))
        {
            var count = source.Entries().Count;
            log?.Write("two_input_entry_comparison", ("reason", "equivalent_authenticated_models"),
                ("local_entry_count", count), ("remote_entry_count", count), ("identical_count", count), ("shared_entry_count", count));
            return (local, true, new HashSet<Guid>());
        }
        using var merged = Reconciler.MergeTwoInputs(source, peer, now, localPreviouslyVerified, remotePreviouslyVerified, log);
        // 1.1.9: the merge keeps a repeated older version once. An input that still holds the repeat is equivalent but is not the
        // merged model: its bytes would be refused below, and every later synchronization with them.
        var versions = HistoryRetention.CountIn(merged);
        bool Complete(KdbxDocument input) => Reconciler.TwoInputEquivalent(merged, input) &&
            Reconciler.PreservesExplicitPasswordPlaceholders(merged, input) && HistoryRetention.CountIn(input) == versions;
        var (localComplete, remoteComplete) = (Complete(source), Complete(peer));
        if (!remoteComplete && localPreviouslyVerified && !remotePreviouslyVerified)
        {
            var remoteObjects = Reconciler.Index(peer);
            if (Reconciler.Index(merged).Keys.Any(id => !remoteObjects.ContainsKey(id)))
                throw Integrity("verified_local_state_missing_from_remote");
        }
        log?.Write("two_input_model_reconciled", ("duration_ms", phase.ElapsedMilliseconds));
        phase.Restart();
        var candidate = localComplete && Reconciler.SecurityMatches(merged, source) ? local :
            remoteComplete && Reconciler.SecurityMatches(merged, peer) ? remote : SerializeApproved(merged, token,
                stage => { if (log is not null) log.Stage = stage; }, log);
        using var reopened = ReadTrusted(candidate, token, log, "candidate");
        Reconciler.VerifyTwoInputs(source, peer, reopened, now, localPreviouslyVerified, remotePreviouslyVerified);
        if (Reconciler.HistoryWasPruned(peer, reopened))
            Recovery(log).Preserve(remote, "history_before_pruning");
        log?.Write("two_input_candidate_checked", ("duration_ms", phase.ElapsedMilliseconds));
        return (candidate, remoteComplete, candidate.Hash == local.Hash ? new HashSet<Guid>() : Reconciler.ChangedEntryIds(source, reopened));
    }

    public void Adopt(Snapshot local, Snapshot remote, PilotOperation? log, Action<string>? step = null) => Install(remote, local, log, step);

    public Snapshot? ExistingRecovery() => File.Exists(RecoveryPath)
        ? ReadFile(RecoveryPath, Envelope, EnvelopePurpose.Previous, "previous") : null;

    public void VerifyOnDisk(Snapshot expected)
    {
        if (ReadActive().Hash != expected.Hash)
            throw new PilotFailure("local_changed", "The local vault changed on disk before publication.");
    }

    private Snapshot SerializeApproved(KdbxDocument source, CancellationToken ct, Action<string>? step = null, PilotOperation? log = null)
    {
        step?.Invoke("kdbx_serialize");
        var snapshot = new Snapshot(KdbxFile.Save(source, key, ct));
        log?.Write("kdbx_candidate_serialized", ("candidate_sha256", snapshot.Hash), ("bytes", snapshot.Bytes.Length), ("result", "completed"));
        step?.Invoke("kdbx_authenticate");
        using var reopened = ReadTrusted(snapshot, ct, log, "candidate");
        step?.Invoke("compare_serialized_model");
        if (!Reconciler.Equivalent(source, reopened))
            throw Integrity("serialized_model_mismatch");
        return snapshot;
    }

    internal static KdbxDocument Authenticate(Snapshot snapshot, KdbxKey key, CancellationToken ct, PilotOperation? log, string role)
    {
        if (log is null) return KdbxFile.Open(snapshot.Bytes, key, ct);
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        var stage = "header_validation";
        var format = snapshot.Bytes.Length >= 12 ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(snapshot.Bytes.AsSpan(8)) : 0;
        long? kdf = null;
        log.Write("kdbx_authentication_started", ("role", role), ("format", format), ("sha256", snapshot.Hash));
        try
        {
            var model = KdbxFile.Open(snapshot.Bytes, key, ct, (phase, duration) =>
            {
                stage = phase;
                if (phase == "header_authentication") kdf = duration;
            });
            log.Write("kdbx_authentication_completed", ("role", role), ("format", model.FormatVersion),
                ("sha256", snapshot.Hash), ("result", "authenticated"), ("duration_ms", elapsed.ElapsedMilliseconds), ("kdf_ms", kdf));
            return model;
        }
        catch (Exception error)
        {
            log.Write("kdbx_authentication_failed", ("role", role), ("format", format), ("stage", stage),
                ("reason", PilotOperation.Describe(error, ct).Code), ("duration_ms", elapsed.ElapsedMilliseconds), ("kdf_ms", kdf));
            throw;
        }
    }

    private KdbxDocument ReadTrusted(Snapshot snapshot, CancellationToken ct = default, PilotOperation? log = null, string role = "local")
    {
        KdbxDocument model;
        try { model = Authenticate(snapshot, key, ct, log, role); }
        catch (KdbxAuthenticationException) when (previousKey is { } prior && role is not ("local" or "staged_candidate"))
        {
            // Still authenticated, with the key the user proved before changing it (D-095-11).
            model = Authenticate(snapshot, prior, ct, log, role + "_previous_key");
        }
        if (model.Identity == document.Identity)
            return model;
        model.Dispose();
        throw new PilotFailure("incompatible_database_identity", "The vaults do not have the same database identity.");
    }

    /// <summary>
    /// Replaces the active file in one atomic step. The staged file has been read back and authenticated, the active
    /// file is checked again right before the exchange, and the previous version is kept first. The model in memory
    /// changes only after the file has.
    /// </summary>
    private void Install(Snapshot next, Snapshot previous, PilotOperation? log, Action<string>? step = null)
    {
        using var staged = Stage(Path, next, WrapsActiveFile ? Envelope : null, EnvelopePurpose.Active, "active", step: step);
        step?.Invoke("authenticate_staged_candidate");
        var reopened = ReadTrusted(next, log: log, role: "staged_candidate");
        try
        {
            step?.Invoke("verify_expected_active_hash");
            VerifyOnDisk(previous);
            step?.Invoke("prepare_encrypted_backup");
            if (Envelope is not null && !WrapsActiveFile)
            {
                // User-managed files retain their separately protected fallback. The previous active envelope
                // cannot be passed off as fallback evidence by moving it to another filename.
                using var fallback = Stage(RecoveryPath, previous, Envelope, EnvelopePurpose.Previous, "previous");
                if (File.Exists(RecoveryPath)) File.Replace(fallback.Name, RecoveryPath, null);
                else File.Move(fallback.Name, RecoveryPath);
                VerifyOnDisk(previous);
            }
            var versions = WrapsActiveFile && next.Hash != previous.Hash
                ? Recovery(store: RecoveryStore.PreviousVersions) : null;
            versions?.Preserve(previous, "previous_version");
            var changes = log is { IterationLimit: > 0 } ? Reconciler.InstalledEntryChanges(document, reopened) : default;
            step?.Invoke("atomic_replace");
            File.Replace(staged.Name, Path, Envelope is null ? RecoveryPath : null);
            if (log is { IterationLimit: > 0 })
            {
                log.Added += changes.Added;
                log.Modified += changes.Modified;
                log.Deleted += changes.Deleted;
            }
            document.Dispose();
            document = reopened;
            savedHash = next.Hash;
            log?.Write("local_replaced", ("sha256", next.Hash));
            if (step is not null)
            {
                step("verify_installed_ciphertext");
                VerifyOnDisk(next);
                step("post_install_retention");
            }
            versions?.PrunePreviousVersions(next.Hash, Identity);
            if (versions is not null) Envelope!.Generations.RetireUnreferenced(next.Hash);
        }
        finally {
            if (!ReferenceEquals(document, reopened))
                reopened.Dispose();
        }
    }

    internal static void WriteNewFile(string destination, Snapshot snapshot, LocalVaultEnvelope? envelope = null,
        EnvelopePurpose purpose = EnvelopePurpose.Active, string binding = "active", CancellationToken token = default)
    {
        using var staged = Stage(destination, snapshot, envelope, purpose, binding, token);
        File.Move(staged.Name, destination);
    }

    private static StagedFile Stage(string destination, Snapshot encrypted, LocalVaultEnvelope? envelope,
        EnvelopePurpose purpose, string binding, CancellationToken token = default, Action<string>? step = null)
    {
        var name = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(destination)!,
            ".sp-" + Guid.NewGuid().ToString("N")[..15] + ".tmp");
        var stage = new StagedFile(name);
        try
        {
            step?.Invoke("create_encrypted_staging_file");
            using (var file = new FileStream(name, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (envelope is not null) envelope.Write(file, encrypted, purpose, binding, token, step);
                else
                {
                    step?.Invoke("write_staged_ciphertext");
                    file.Write(encrypted.Bytes);
                }
                step?.Invoke("flush_staging_file");
                file.Flush(flushToDisk: true);
            }
            step?.Invoke("verify_staged_ciphertext");
            if (ReadFile(name, envelope, purpose, binding).Hash != encrypted.Hash)
                throw Integrity("disk_round_trip");
            return stage;
        }
        catch { stage.Dispose(); throw; }
    }

    /// <summary>A temporary file that is deleted unless it has been moved into place.</summary>
    private sealed class StagedFile(string name) : IDisposable
    {
        internal string Name { get; } = name;
        public void Dispose() { if (File.Exists(Name)) File.Delete(Name); }
    }

    internal static Snapshot ReadFile(string name, LocalVaultEnvelope? envelope = null,
        EnvelopePurpose purpose = EnvelopePurpose.Active, string binding = "active")
    {
        if (envelope is not null) return envelope.Read(name, purpose, binding);
        using var file = File.OpenRead(name);
        return new Snapshot(Snapshot.ReadBounded(file, CancellationToken.None).GetAwaiter().GetResult());
    }

    private static PilotFailure Integrity(string stage) => new("semantic_integrity", "Vault integrity needs review.", stage);

    // D-095-11: a master password change on a WebDAV vault is pending until the server copy uses the new key. The record
    // holds no secret: only when the change was made and the local hash it replaced.
    internal string KeyChangeRecord => System.IO.Path.Combine(System.IO.Path.GetDirectoryName(Path)!, "master-key-change.json");
    internal bool KeyChangePending => File.Exists(KeyChangeRecord);
    internal bool HasPreviousKey => previousKey is not null;

    /// <summary>True when <paramref name="candidate"/> opens the saved local vault.</summary>
    internal bool Unlocks(KdbxKey candidate, CancellationToken ct)
    {
        try { using var model = Authenticate(ReadActive(), candidate, ct, null, "local"); return model.Identity == document.Identity; }
        catch (KdbxAuthenticationException) { return false; }
    }

    /// <summary>
    /// 1.1 B2: true when <paramref name="snapshot"/> is a KDBX of this vault: it authenticates with this vault's current key
    /// and has the same database identity. A snapshot under earlier credentials or of another database is false.
    /// </summary>
    internal bool OwnsSnapshot(Snapshot snapshot, CancellationToken ct)
    {
        // Content-addressed: the hash is computed from these bytes, so a confirmed hash needs no second key derivation.
        // Cleared with any key change (ownership is judged under the current key).
        var confirmed = ownedSnapshots;
        lock (confirmed) if (confirmed.Contains(snapshot.Hash)) return true;
        try
        {
            using var model = Authenticate(snapshot, key, ct, null, "recovery_ownership");
            if (model.Identity != document.Identity) return false;
            lock (confirmed) confirmed.Add(snapshot.Hash);
            return true;
        }
        catch (KdbxAuthenticationException) { return false; }
        catch (InvalidDataException) { return false; }
    }

    private volatile HashSet<string> ownedSnapshots = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Re-encrypts the vault with <paramref name="replacement"/> through the ordinary verified save.</summary>
    internal Snapshot ChangeKey(KdbxKey replacement, Func<Snapshot> save, bool recordPending, bool keyFileChanged = false)
    {
        if (dirty) throw new PilotFailure("unsaved_changes", "Save or discard the open changes before changing the master password.");
        var before = savedHash;
        var old = key;
        key = replacement;
        dirty = true;
        try
        {
            var saved = save();
            previousKey?.Dispose();
            previousKey = old;
            lock (authenticatedIdentity) authenticatedIdentity.Clear();
            ownedSnapshots = new(StringComparer.OrdinalIgnoreCase);
            if (recordPending) VerifiedBaseline.WriteRecord(KeyChangeRecord, new KeyChange(1, before, DateTimeOffset.UtcNow.ToString("O"), keyFileChanged));
            return saved;
        }
        catch
        {
            key = old;
            dirty = false;
            throw;
        }
    }

    /// <summary>After a restart, the user supplies the previous credentials so a pending change can reach the server.</summary>
    internal void UsePreviousKey(KdbxKey prior)
    {
        previousKey?.Dispose();
        previousKey = prior;
    }

    internal bool UsesCurrentKey(Snapshot snapshot, CancellationToken ct)
    {
        try { using var model = Authenticate(snapshot, key, ct, null, "remote"); return true; }
        catch (KdbxAuthenticationException) { return false; }
    }

    /// <summary>The server copy now authenticates with the current key: the change is complete.</summary>
    internal void CompleteKeyChange(Snapshot remote, CancellationToken ct)
    {
        if (!KeyChangePending || !UsesCurrentKey(remote, ct)) return;
        File.Delete(KeyChangeRecord);
        previousKey?.Dispose();
        previousKey = null;
    }

    private sealed record KeyChange(int Version, string PreviousLocalHash, string ChangedAt, bool KeyFileChanged = false);

    internal bool PendingKeyFileChange
    {
        get
        {
            if (!KeyChangePending) return false;
            try
            {
                return VerifiedBaseline.ReadRecord<KeyChange>(KeyChangeRecord)?.KeyFileChanged == true;
            }
            catch (Exception error) when (error is IOException or InvalidDataException or System.Text.Json.JsonException) { return true; }
        }
    }

    /// <summary>Tests only: whether the key and the decrypted contents are gone.</summary>
    internal bool Wiped => key.Wiped && document.Wiped;

    public void Dispose()
    {
        lock (authenticatedIdentity) authenticatedIdentity.Clear();
        document.Dispose();
        key.Dispose();
        previousKey?.Dispose();
    }
}
