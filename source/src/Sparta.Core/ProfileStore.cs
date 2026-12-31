using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sparta.Core;

// KeySeparationAcknowledged holds the KeyFileSeparation fingerprint the user chose to keep (D-095-07); a hash, never a path.
// OptimisticPublication is retained for settings-file compatibility with earlier versions. R3 does not consult it.
public sealed record VaultProfile(Guid Id, string Name, string VaultPath, string? Endpoint, string? WebDavUser,
    DateTimeOffset? LastSaved = null, DateTimeOffset? LastSync = null, DateTimeOffset? LastVerified = null,
    string? LastStatus = null, string? KeyFilePath = null, Guid? ManagedVaultDirectory = null,
    string? OriginalVaultPath = null, bool AutoSync = true, bool UsesMasterPassword = true, bool UsesKeyFile = false, bool OptimisticPublication = false,
    string? KeySeparationAcknowledged = null, string? ManagedRoot = null, string? SyncScopeKey = null, string? RetiredVaultPath = null)
{
    // 1.1 B: ManagedRoot is the Sparta-owned folder holding this profile's protected copy (null: the private AppData
    // default). SyncScopeKey pins the synchronization identity (verified baselines, publication journals) independently
    // of where the copy is stored; when absent the earlier rule applies (OriginalVaultPath, else the copy's own path).
    // RetiredVaultPath is the original standalone file renamed as a backup after conversion.
    [System.Text.Json.Serialization.JsonIgnore]
    public string? EffectiveSyncScope => SyncScopeKey ?? OriginalVaultPath;

    [System.Text.Json.Serialization.JsonIgnore]
    public string StorageSummary => Endpoint is null ? "Local device" :
        ManagedVaultDirectory is null ? "WebDAV · Local copy requires migration" :
        LastVerified is null ? "WebDAV · Protected local copy" : "WebDAV · Protected local copy verified";

    public override string ToString() => Name;
}

/// <summary>Entry list sort orders.</summary>
public enum EntrySort { Title, Username, Created, Modified, RecentlyUsed, FrequentlyUsed }

/// <summary>
/// Per-user application preferences (theme, lock timeout, folders, sync timing, website icons, title backdrop). Never
/// holds secrets.
/// </summary>
public sealed record VaultPreferences(int InactivityMinutes = 5, int Theme = 0, int ClipboardSeconds = 20, int GeneratorLength = 24,
    string? WorkingFolder = null, bool RememberLastVaultFolder = false, string? LastVaultFolder = null,
    string? KeyFileFolder = null, PasswordOptions? GeneratorPolicy = null, bool AutoSync = true, int AutoSyncSeconds = 60,
    DiagnosticLevel Logging = DiagnosticLevel.Normal, int LogRetentionDays = 7, EntrySort Sort = EntrySort.Title,
    bool SortDescending = false, bool WebsiteIcons = false, bool LogRetentionCustomized = false, int TitleBackdrop = 1,
    string? LocalCopyFolder = null, int LargeTypeSeconds = VaultPreferences.DefaultLargeTypeSeconds,
    int HomeBackground = 1, bool BackgroundOnLocked = true, bool BackgroundOnOpening = true, bool BackgroundOnWorkspace = true,
    string? WelcomeSeen = null)
{
    /// <summary>1.2.0: whether a start shows the welcome screen: once for each released version, maintenance versions included. The version
    /// number decides, not the build, so another build of the same version shows nothing; nor does an older version.</summary>
    public bool WelcomeDue(string version) =>
        Version.TryParse(version, out var now) && (!Version.TryParse(WelcomeSeen, out var seen) || now > seen);

    /// <summary>1.1: how long a password stays in large type (Settings > Security); 20 s was the fixed value before.</summary>
    public const int DefaultLargeTypeSeconds = 20, MinimumLargeTypeSeconds = 5, MaximumLargeTypeSeconds = 300;

    /// <summary>Title bar backdrops offered in Settings > Appearance; 0 is none.</summary>
    public const int TitleBackdropCount = 6;

    /// <summary>1.1.9: vault backgrounds offered in Settings > Appearance; 0 is none. Since 1.2.0 the BackgroundOn values say where it is shown.</summary>
    public const int HomeBackgroundCount = 12;

    /// <summary>Background check bounds (S-1). Each check costs at least one authenticated WebDAV request.</summary>
    public const int MinimumAutoSyncSeconds = 15;
    public const int MaximumAutoSyncSeconds = 600;
    public const int DefaultAutoSyncSeconds = 60;
    /// <summary>Interval used while the window is minimized.</summary>
    public const int MinimizedAutoSyncSeconds = 300;
    /// <summary>Activation or restore checks closer together than this are coalesced.</summary>
    public const int ActivationDebounceSeconds = 10;

    /// <summary>Settings written by 0.95-dev and earlier: the old 5 s default moves to 60 s; other values are clamped.</summary>
    internal static int MigrateAutoSyncSeconds(int stored) => stored switch
    {
        5 => DefaultAutoSyncSeconds,
        < MinimumAutoSyncSeconds => MinimumAutoSyncSeconds,
        > MaximumAutoSyncSeconds => MaximumAutoSyncSeconds,
        _ => stored
    };
}

/// <summary>
/// Saves remembered vault profiles and preferences as JSON in the user's app data, and the DPAPI-protected WebDAV
/// password when the user chooses to remember it. Master passwords and key-file contents are never stored.
/// </summary>
public sealed class ProfileStore
{
    private static readonly object Gate = new();
    private readonly string path;
    public ProfileStore() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SpartaVault080", "settings.json")) { }
    public ProfileStore(string path) => this.path = path;
    public string FilePath => path;

    public IReadOnlyList<VaultProfile> List()
    {
        lock (Gate)
            return Read().Profiles.Select(item => item.Profile).ToArray();
    }

    public VaultProfile? FindByVaultPath(string vaultPath)
    {
        var fullPath = Path.GetFullPath(vaultPath);
        lock (Gate)
            return Read().Profiles.Select(item => item.Profile).FirstOrDefault(profile => MatchesVaultPath(profile, fullPath));
    }

    public VaultPreferences Preferences()
    {
        lock (Gate)
            return Read().Preferences;
    }

    public void SavePreferences(VaultPreferences preferences)
    {
        PasswordTools.Validate((preferences.GeneratorPolicy ?? new()) with { Length = preferences.GeneratorLength });
        if (preferences.InactivityMinutes is < 1 or > 60 || preferences.Theme is < 0 or > 2 ||
            preferences.ClipboardSeconds is < 5 or > 120 || preferences.GeneratorLength is < 12 or > 128 ||
            preferences.AutoSyncSeconds is < VaultPreferences.MinimumAutoSyncSeconds or > VaultPreferences.MaximumAutoSyncSeconds || preferences.LogRetentionDays is < 1 or > 90 ||
            preferences.TitleBackdrop is < 0 or >= VaultPreferences.TitleBackdropCount ||
            preferences.HomeBackground is < 0 or >= VaultPreferences.HomeBackgroundCount ||
            preferences.LargeTypeSeconds is < VaultPreferences.MinimumLargeTypeSeconds or > VaultPreferences.MaximumLargeTypeSeconds ||
            !Enum.IsDefined(preferences.Logging) || !Enum.IsDefined(preferences.Sort) || !ValidFolder(preferences.WorkingFolder) || !ValidFolder(preferences.LastVaultFolder) || !ValidFolder(preferences.KeyFileFolder) || !ValidFolder(preferences.LocalCopyFolder))
            throw new ArgumentException("Invalid preference values.");
        lock (Gate)
        {
            using var held = LockWrites();
            var stored = Read();
            Write(stored with { Preferences = preferences with
                { LogRetentionCustomized = preferences.LogRetentionCustomized || preferences.LogRetentionDays != 7 } });
        }
    }

    public VaultProfile Save(VaultProfile profile, string? rememberWebDavPassword = null)
    {
        if (profile.Id == Guid.Empty || profile.Name.Length is < 1 or > 150 ||
            !Path.IsPathFullyQualified(profile.VaultPath) || !profile.VaultPath.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) ||
            (profile.Endpoint is not null && profile.Endpoint.Length > 2048) || (profile.WebDavUser is { Length: > 255 }) ||
            !ValidFolder(profile.KeyFilePath) || !ValidFolder(profile.OriginalVaultPath) || !ValidFolder(profile.ManagedRoot) ||
            !ValidFolder(profile.SyncScopeKey) || !ValidFolder(profile.RetiredVaultPath) ||
            (profile.ManagedRoot is not null || profile.RetiredVaultPath is not null) && profile.ManagedVaultDirectory is null ||
            profile.ManagedVaultDirectory == Guid.Empty || (profile.OriginalVaultPath is not null && profile.ManagedVaultDirectory is null) ||
            profile.KeySeparationAcknowledged is not null && !VerifiedBaseline.ValidHash(profile.KeySeparationAcknowledged))
            throw new ArgumentException("Invalid vault profile.");
        if (!string.IsNullOrWhiteSpace(profile.Endpoint))
            _ = VaultSync.ParseResource(profile.Endpoint);
        string? protectedSecret = null;
        if (!string.IsNullOrEmpty(rememberWebDavPassword))
        {
            if (profile.Endpoint is null || profile.WebDavUser is null || rememberWebDavPassword.Length > 512)
                throw new ArgumentException("Enter a valid WebDAV endpoint, username and password.");
            var secret = Encoding.UTF8.GetBytes(rememberWebDavPassword);
            try { protectedSecret = Convert.ToBase64String(ProtectedData.Protect(secret, Scope(profile), DataProtectionScope.CurrentUser)); }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        lock (Gate)
        {
            using var held = LockWrites();
            var state = Read();
            var fullPath = Path.GetFullPath(profile.VaultPath);
            if (state.Profiles.Any(item => item.Profile.Id != profile.Id && MatchesVaultPath(item.Profile, fullPath)))
                throw new InvalidOperationException("This vault already has a saved profile.");
            var index = state.Profiles.FindIndex(value => value.Profile.Id == profile.Id);
            var existing = index < 0 ? null : state.Profiles[index];
            if (existing?.Profile is { } current &&
                (current.VaultPath != profile.VaultPath || current.ManagedVaultDirectory != profile.ManagedVaultDirectory ||
                    current.OriginalVaultPath != profile.OriginalVaultPath || current.ManagedRoot != profile.ManagedRoot ||
                    current.SyncScopeKey != profile.SyncScopeKey || current.RetiredVaultPath != profile.RetiredVaultPath))
                throw new InvalidOperationException("Vault storage changed. Reopen its current profile.");
            if (rememberWebDavPassword is null && existing?.Profile is { } before &&
                before.Endpoint == profile.Endpoint && before.WebDavUser == profile.WebDavUser)
                protectedSecret = existing.ProtectedSecret;
            var item = new StoredProfile(profile, protectedSecret, existing?.LastOpened);
            if (index < 0)
            {
                if (state.Profiles.Count >= 24)
                    throw new InvalidOperationException("Too many vault profiles.");
                state.Profiles.Add(item);
            }
            else state.Profiles[index] = item;
            Write(state);
        }
        return profile;
    }

    public void Remove(Guid id)
    {
        lock (Gate)
        {
            using var held = LockWrites();
            var state = Read();
            if (state.Profiles.RemoveAll(item => item.Profile.Id == id) != 0)
                Write(state);
        }
    }

    /// <summary>1.2.0: notes that a remembered vault was opened now, for the vault list's selection. It stays in this file.</summary>
    public void NoteOpened(Guid id)
    {
        lock (Gate)
        {
            using var held = LockWrites();
            var state = Read();
            var index = state.Profiles.FindIndex(item => item.Profile.Id == id);
            if (index < 0) return;
            state.Profiles[index] = state.Profiles[index] with { LastOpened = DateTimeOffset.UtcNow };
            Write(state);
        }
    }

    /// <summary>1.2.0: the remembered vault opened last, or null. A vault not opened since 1.2.0 counts from its last save or synchronization.</summary>
    public Guid? LastOpenedVault()
    {
        lock (Gate)
            return Read().Profiles.Select(item => (item.Profile.Id, At: item.LastOpened ?? Later(item.Profile.LastSaved, item.Profile.LastSync)))
                .Where(item => item.At is not null).OrderByDescending(item => item.At).Select(item => (Guid?)item.Id).FirstOrDefault();

        static DateTimeOffset? Later(DateTimeOffset? one, DateTimeOffset? other) => one is null || other > one ? other : one;
    }

    public bool HasWebDavPassword(Guid id)
    {
        lock (Gate)
            return Read().Profiles.Any(item => item.Profile.Id == id && item.ProtectedSecret is not null);
    }

    public string? ReadWebDavPassword(Guid id)
    {
        lock (Gate)
        {
            var found = Read().Profiles.FirstOrDefault(item => item.Profile.Id == id);
            return UnprotectWebDavPassword(found);
        }
    }

    public string? ReadWebDavPassword(VaultProfile expected)
    {
        lock (Gate)
        {
            var found = Read().Profiles.FirstOrDefault(item => item.Profile.Id == expected.Id);
            if (found?.Profile is not { } stored || stored.Endpoint != expected.Endpoint || stored.WebDavUser != expected.WebDavUser ||
                !MatchesVaultPath(stored, Path.GetFullPath(expected.VaultPath)))
                return null;
            return UnprotectWebDavPassword(found);
        }
    }

    private static string? UnprotectWebDavPassword(StoredProfile? found)
    {
        if (found?.ProtectedSecret is not { } ciphertext) return null;
        var secret = ProtectedData.Unprotect(Convert.FromBase64String(ciphertext),
            Scope(found.Profile), DataProtectionScope.CurrentUser);
        try { return Encoding.UTF8.GetString(secret); }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static bool MatchesVaultPath(VaultProfile profile, string fullPath) =>
        ManagedStorage.PathEquals(profile.VaultPath, fullPath) ||
        profile.OriginalVaultPath is { } original && ManagedStorage.PathEquals(original, fullPath) ||
        profile.RetiredVaultPath is { } retired && ManagedStorage.PathEquals(retired, fullPath);

    internal T UpdateStorage<T>(VaultProfile expected, Func<VaultProfile, (VaultProfile Profile, T Result)> transaction)
    {
        lock (Gate)
        {
            using var held = LockWrites();
            var state = Read();
            var index = state.Profiles.FindIndex(item => item.Profile.Id == expected.Id);
            if (index < 0 || state.Profiles[index].Profile != expected)
                throw new PilotFailure("vault_profile_changed", "The vault profile changed. Select it again.");
            var (updated, result) = transaction(expected);
            if (updated == expected) return result;
            try
            {
                state.Profiles[index] = state.Profiles[index] with { Profile = updated };
                Write(state);
                return result;
            }
            catch
            {
                if (result is IDisposable disposable) disposable.Dispose();
                throw;
            }
        }
    }

    private FileStream LockWrites()
    {
        PrivateDirectory.Ensure(Path.GetDirectoryName(Path.GetFullPath(path))!);
        try { return new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.Write, FileShare.None); }
        catch (IOException error) when ((error.HResult & 0xffff) is 32 or 33)
        {
            throw new PilotFailure("settings_busy", "Another Sparta process is saving the vault settings. Retry in a moment.");
        }
    }

    private static bool ValidFolder(string? folder) =>
        folder is null || folder.Length <= 4096 && Path.IsPathFullyQualified(folder);

    private static byte[] Scope(VaultProfile profile) => SHA256.HashData(Encoding.UTF8.GetBytes(
        $"Sparta080\n{profile.Id}\n{profile.Endpoint}\n{profile.WebDavUser}"));

    private SettingsRecord Read()
    {
        if (!File.Exists(path))
            return new(1, new(), []);
        using var file = File.OpenRead(path);
        if (file.Length > 128 * 1024)
            throw new InvalidDataException("Sparta settings exceed their size limit.");
        var record = JsonSerializer.Deserialize<SettingsRecord>(file);
        if (record is null || record.Schema != 1)
            throw new InvalidDataException("Unknown Sparta settings schema.");
        if (record.Preferences is { LogRetentionDays: 14, LogRetentionCustomized: false } legacy)
            record = record with { Preferences = legacy with { LogRetentionDays = 7 } };
        if (VaultPreferences.MigrateAutoSyncSeconds(record.Preferences.AutoSyncSeconds) is var interval &&
            interval != record.Preferences.AutoSyncSeconds)
            record = record with { Preferences = record.Preferences with { AutoSyncSeconds = interval } };
        return record;
    }

    private void Write(SettingsRecord state)
    {
        if (JsonSerializer.SerializeToUtf8Bytes(state).Length > 128 * 1024)
            throw new InvalidDataException("Sparta settings exceed their size limit.");
        VerifiedBaseline.WriteRecord(path, state);
    }

    private sealed record StoredProfile(VaultProfile Profile, string? ProtectedSecret, DateTimeOffset? LastOpened = null);
    private sealed record SettingsRecord(int Schema, VaultPreferences Preferences, List<StoredProfile> Profiles);
}
