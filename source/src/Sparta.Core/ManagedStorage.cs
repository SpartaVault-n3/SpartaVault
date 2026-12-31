using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace Sparta.Core;

/// <summary>
/// Locations for Sparta's own data under %LOCALAPPDATA% (managed vaults, recovery, state) and the checks that refuse
/// unsafe folders (links, cloud placeholders).
/// </summary>
internal static class ManagedStorage
{
    private static readonly FileAttributes Unsafe = FileAttributes.ReparsePoint | FileAttributes.Offline |
        (FileAttributes)0x00440000; // RecallOnDataAccess and RecallOnOpen

    public static string Root(string area)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
        if (string.IsNullOrWhiteSpace(local) || string.IsNullOrWhiteSpace(profile) ||
            !PathEquals(local, Path.Combine(profile, "AppData", "Local")))
            throw UnsafeStorage();

        var full = Path.GetFullPath(local);
        var volume = Path.GetPathRoot(full);
        if (volume is null || volume.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(volume).DriveType != DriveType.Fixed)
            throw UnsafeStorage();

        for (var directory = new DirectoryInfo(full); directory is not null; directory = directory.Parent)
            RequireRegular(directory.FullName, directory: true);

        if (IsCloudPath(full)) throw UnsafeStorage();
        var app = Path.Combine(full, "SpartaVault080");
        var result = Path.Combine(app, area);
        if (IsCloudPath(result)) throw UnsafeStorage();
        // The shared namespace already contains profiles and WebDAV credentials. Keep its ACL intact.
        EnsureDirectory(app, enforceAcl: false);
        EnsureDirectory(result, enforceAcl: true);
        RequireOutsideCloudSyncRoot(result);
        return result;
    }

    public static string Child(string root, Guid id)
    {
        if (id == Guid.Empty) throw new ArgumentException("An opaque directory identifier is required.");
        var child = Path.Combine(root, id.ToString("N"));
        if (IsCloudPath(child)) throw UnsafeStorage();
        // Only the synthetic workflow check observes creation; it records the folder before it exists.
        if (ManagedResourceCreation.Observed && !Directory.Exists(child) && !File.Exists(child))
            ManagedResourceCreation.BeforeCreate(ManagedResourceKind.Folder, child);
        EnsureDirectory(child, enforceAcl: true);
        RequireOutsideCloudSyncRoot(child);
        return child;
    }

    public static bool PathEquals(string left, string right) => string.Equals(
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)),
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)), StringComparison.OrdinalIgnoreCase);

    public static void RequireRegular(string path, bool directory = false)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & Unsafe) != 0 || ((attributes & FileAttributes.Directory) != 0) != directory)
            throw UnsafeStorage();
    }

    public static bool ExistsRegular(string path)
    {
        try { RequireRegular(path); return true; }
        catch (FileNotFoundException) { return false; }
    }

    internal static void EnsureDirectory(string path, bool enforceAcl)
    {
        try { RequireRegular(path, directory: true); }
        catch (DirectoryNotFoundException) { PrivateDirectory.Ensure(path); }
        catch (FileNotFoundException) { PrivateDirectory.Ensure(path); }
        RequireRegular(path, directory: true);
        if (!enforceAcl) return;

        using var user = WindowsIdentity.GetCurrent();
        var directory = new DirectoryInfo(path);
        var acl = directory.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        if (!user.User!.Equals(acl.GetOwner(typeof(SecurityIdentifier)))) throw UnsafeStorage();
        var restricted = new DirectorySecurity();
        restricted.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        restricted.AddAccessRule(new FileSystemAccessRule(user.User, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        if (acl.GetSecurityDescriptorSddlForm(AccessControlSections.Access) != restricted.GetSecurityDescriptorSddlForm(AccessControlSections.Access))
            directory.SetAccessControl(restricted);
    }

    internal static bool IsCloudPath(string path)
    {
        foreach (var name in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial", "Dropbox" })
            if (Related(path, Environment.GetEnvironmentVariable(name))) return true;

        using var accounts = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts");
        foreach (var account in accounts?.GetSubKeyNames() ?? [])
        {
            using var entry = accounts!.OpenSubKey(account);
            if (Related(path, entry?.GetValue("UserFolder") as string)) return true;
        }

        return false;
    }

    internal static void RequireOutsideCloudSyncRoot(string path)
    {
        // CF_SYNC_ROOT_INFO_BASIC returns an eight-byte file identifier. A result other
        // than HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT) is unsafe.
        const int NotUnderSyncRoot = unchecked((int)0x80070186);
        if (CfGetSyncRootInfoByPath(path, 0, out _, sizeof(long), out _) != NotUnderSyncRoot)
            throw UnsafeStorage();
    }

    [DllImport("cldapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CfGetSyncRootInfoByPath(string path, int infoClass, out long fileId, uint bufferSize,
        out uint returnedLength);

    private static bool Related(string path, string? registered)
    {
        if (registered is null || !Path.IsPathFullyQualified(registered)) return false;
        var left = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var right = Path.TrimEndingDirectorySeparator(Path.GetFullPath(registered));
        return PathEquals(left, right) || left.StartsWith(right + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
            right.StartsWith(left + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    internal static PilotFailure UnsafeStorage() => new("managed_storage_unsafe",
        "Sparta could not verify private local storage. Check the Windows local profile and storage permissions.");
}
