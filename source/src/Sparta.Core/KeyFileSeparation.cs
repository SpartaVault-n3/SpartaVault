using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Sparta.Core;

/// <summary>How a vault and its key file are stored relative to each other (same provider, separate, unknown).</summary>
public enum KeySeparation { Separate, BothOnline, SameAccount }

/// <summary>Where a vault or key file is stored. Account identifies one sign-in at the provider (a sync root, server or drive).</summary>
public sealed record StorageLocation(string Provider, string? Account, bool Online)
{
    public static readonly StorageLocation Device = new("this device", null, false);
}

/// <summary>The result of KeyFileSeparation.Assess: whether to warn and what to tell the user.</summary>
public sealed record KeySeparationAdvice(KeySeparation Level, string Title, string Message, string Fingerprint);

/// <summary>Advice when a vault and its key file sit with the same storage provider (D-095-07). Advisory only: it never blocks.</summary>
public static class KeyFileSeparation
{
    internal sealed record SyncRoot(string Path, string Provider, string Account);

    public static KeySeparationAdvice Assess(string vaultPath, string? endpoint, string keyFilePath) =>
        Assess(vaultPath, endpoint, keyFilePath, DiscoverRoots());

    internal static KeySeparationAdvice Assess(string vaultPath, string? endpoint, string keyFilePath, IReadOnlyList<SyncRoot> roots)
    {
        var vault = endpoint is null ? Classify(vaultPath, roots) : ClassifyWebDav(endpoint);
        var key = Classify(keyFilePath, roots);
        var level = !vault.Online || !key.Online ? KeySeparation.Separate :
            vault.Provider == key.Provider && string.Equals(vault.Account, key.Account, StringComparison.OrdinalIgnoreCase)
                ? KeySeparation.SameAccount : KeySeparation.BothOnline;
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
            level, vault.Provider, vault.Account ?? "", (endpoint ?? Path.GetFullPath(vaultPath)).ToUpperInvariant(),
            Path.GetFullPath(keyFilePath).ToUpperInvariant()))));
        return level switch
        {
            KeySeparation.SameAccount => new(level, $"Vault and key file are both in {vault.Provider}",
                $"Your vault and its key file are both in {vault.Provider}. Anyone who gets into that account gets both, so the key file " +
                "adds no protection. It is recommended to keep the key file in another safe place, away from the vault: for example " +
                "a different cloud provider, a USB drive, a NAS, or this computer's local storage. Keep a backup of the key file too: " +
                "without it the vault cannot be opened.", fingerprint),
            KeySeparation.BothOnline => new(level, "Vault and key file are both stored online",
                (vault.Provider == key.Provider
                    ? $"Your vault and its key file are in different {vault.Provider} accounts. "
                    : $"Your vault is in {vault.Provider} and its key file is in {key.Provider}. ") +
                "This is better than one account. It is still recommended to keep the key file in a safe place that is not online, " +
                "such as a USB drive, a NAS, or this computer's local storage, and to keep a backup of it.", fingerprint),
            _ => new(level, "", "", fingerprint)
        };
    }

    /// <summary>Where a folder or file is stored: this device, a cloud-synced folder (with its account) or a network location.</summary>
    public static StorageLocation Locate(string path) => Classify(path, DiscoverRoots());

    internal static StorageLocation ClassifyWebDav(string endpoint)
    {
        var host = Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ? uri.IdnHost : endpoint;
        return new("the WebDAV server " + host, host, true);
    }

    internal static StorageLocation Classify(string path, IReadOnlyList<SyncRoot> roots)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException) { return StorageLocation.Device; }
        foreach (var root in roots.OrderByDescending(item => item.Path.Length))
            if (Within(full, root.Path)) return new(root.Provider, root.Account, true);

        if (full.StartsWith(@"\\", StringComparison.Ordinal) && !full.StartsWith(@"\\?\", StringComparison.Ordinal) &&
            !full.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            var server = full[2..].Split('\\')[0];
            var at = server.IndexOf('@');
            var host = at < 0 ? server : server[..at];
            var webDav = at >= 0 || full.Contains(@"\DavWWWRoot", StringComparison.OrdinalIgnoreCase);
            return webDav ? new("the WebDAV server " + host, host, true) : new("the network share on " + host, host, true);
        }
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(full)!);
            if (drive.DriveType == DriveType.Network) return new("the network drive " + drive.Name.TrimEnd('\\'), drive.Name, true);
            if (IsGoogleDriveMount(full, drive)) return new("Google Drive", drive.Name, true);
        }
        catch (Exception error) when (error is ArgumentException or IOException or UnauthorizedAccessException) { }
        return StorageLocation.Device;
    }

    private static bool IsGoogleDriveMount(string full, DriveInfo drive)
    {
        var first = full[(Path.GetPathRoot(full)!.Length)..].Split('\\', 2)[0];
        if (!first.Equals("My Drive", StringComparison.OrdinalIgnoreCase) && !first.Equals("Shared drives", StringComparison.OrdinalIgnoreCase) &&
            !first.Equals("Other computers", StringComparison.OrdinalIgnoreCase)) return false;
        return drive.IsReady && drive.VolumeLabel.Equals("Google Drive", StringComparison.OrdinalIgnoreCase);
    }

    private static bool Within(string path, string root)
    {
        var folder = root.TrimEnd('\\', '/') + "\\";
        return path.StartsWith(folder, StringComparison.OrdinalIgnoreCase);
    }

    internal static IReadOnlyList<SyncRoot> DiscoverRoots()
    {
        var roots = new List<SyncRoot>();
        void Add(string? path, string provider, string account)
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return;
            try { roots.Add(new(Path.GetFullPath(path), provider, account)); }
            catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException) { }
        }
        try
        {
            using var accounts = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts");
            foreach (var account in accounts?.GetSubKeyNames() ?? [])
            {
                using var entry = accounts!.OpenSubKey(account);
                Add(entry?.GetValue("UserFolder") as string, "OneDrive", account);
            }
        }
        catch (Exception error) when (error is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        if (!roots.Any(root => root.Provider == "OneDrive"))
        {
            Add(Environment.GetEnvironmentVariable("OneDriveConsumer"), "OneDrive", "Personal");
            Add(Environment.GetEnvironmentVariable("OneDriveCommercial"), "OneDrive", "Business");
            if (!roots.Any(root => root.Provider == "OneDrive")) Add(Environment.GetEnvironmentVariable("OneDrive"), "OneDrive", "OneDrive");
        }
        foreach (var settings in new[] { Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.LocalApplicationData })
        {
            var info = Path.Combine(Environment.GetFolderPath(settings), "Dropbox", "info.json");
            try
            {
                if (!File.Exists(info) || new FileInfo(info).Length > 64 * 1024) continue;
                using var document = JsonDocument.Parse(File.ReadAllBytes(info));
                foreach (var account in document.RootElement.EnumerateObject())
                    if (account.Value.ValueKind == JsonValueKind.Object && account.Value.TryGetProperty("path", out var folder) &&
                        folder.ValueKind == JsonValueKind.String)
                        Add(folder.GetString(), "Dropbox", account.Name);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { }
        }
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (profile.Length > 0)
        {
            Add(Path.Combine(profile, "iCloudDrive"), "iCloud Drive", "iCloud");
            Add(Path.Combine(profile, "Google Drive"), "Google Drive", "mirror");
            Add(Path.Combine(profile, "My Drive"), "Google Drive", "mirror");
        }
        return roots;
    }
}
