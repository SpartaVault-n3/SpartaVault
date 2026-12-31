using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sparta.Core;

/// <summary>
/// 1.1 B1 (#14): a user-chosen folder for protected WebDAV local copies. The user picks a parent folder; Sparta creates and
/// secures only its own subfolder inside it (never the parent's permissions) and marks it with an ownership record. A
/// folder is accepted only when every check passes; anything that cannot be determined is refused (fail closed):
/// <list type="bullet">
/// <item>fully qualified local path on a fixed drive: no UNC path, mapped network drive or SUBST drive;</item>
/// <item>not removable: the volume's disk reports neither removable media nor a USB, SD, MMC or FireWire bus;</item>
/// <item>no reparse point (junction, symbolic link, mount point) and no cloud placeholder on the folder or any parent;</item>
/// <item>outside cloud synchronization roots (Cloud Files API, OneDrive/Dropbox registrations, well-known provider folders);</item>
/// <item>outside Windows, Program Files, ProgramData, other users' profiles and Sparta's own application folder;</item>
/// <item>the Sparta subfolder is owned by the current user and restricted to that user (checked again at every use).</item>
/// </list>
/// Checks run when the folder is chosen and again whenever storage under it is used. <see cref="Hold"/> keeps the Sparta
/// subfolder open without delete sharing during a move, so it cannot be renamed or replaced meanwhile, and confirms that
/// its handle still resolves to the expected path.
/// </summary>
internal static class ManagedRootPolicy
{
    internal const string FolderName = "Sparta Vault protected copies";
    private const string MarkerName = "sparta-managed-root.json";
    private static readonly string[] CloudFolderNames =
        ["OneDrive", "Dropbox", "Google Drive", "GoogleDrive", "My Drive", "iCloudDrive", "iCloud Drive", "Tresorit", "Tresors", "Box", "pCloud", "MEGA", "Nextcloud", "ownCloud", "Sync"];

    /// <summary>Verifies a chosen parent folder and returns Sparta's own subfolder inside it, created and secured if needed.</summary>
    internal static string Prepare(string parent)
    {
        // Choosing Sparta's own folder again (for example with Browse) reuses it instead of nesting a second one.
        if (string.Equals(Path.GetFileName(Path.TrimEndingDirectorySeparator(parent)), FolderName, StringComparison.OrdinalIgnoreCase) &&
            File.Exists(Path.Combine(parent, MarkerName)))
            return VerifyRoot(parent);
        var full = VerifyLocation(parent);
        var root = Path.Combine(full, FolderName);
        if (!Directory.Exists(root) && !File.Exists(root))
        {
            PrivateDirectory.Ensure(root);
            VerifiedBaseline.WriteRecord(Path.Combine(root, MarkerName), new Marker(1, Guid.NewGuid()));
        }
        return VerifyRoot(root);
    }

    /// <summary>Verifies an existing Sparta root (the folder stored in a profile or preference) before it is used.</summary>
    internal static string VerifyRoot(string root)
    {
        if (!Path.IsPathFullyQualified(root) || !string.Equals(Path.GetFileName(Path.TrimEndingDirectorySeparator(root)), FolderName, StringComparison.OrdinalIgnoreCase))
            throw Unverified();
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        VerifyLocation(Path.GetDirectoryName(full) ?? throw Unverified());
        try
        {
            ManagedStorage.EnsureDirectory(full, enforceAcl: true);
            ManagedStorage.RequireOutsideCloudSyncRoot(full);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or PilotFailure) { throw Unverified(); }
        var marker = Path.Combine(full, MarkerName);
        if (!ManagedStorage.ExistsRegular(marker) || VerifiedBaseline.ReadRecord<Marker>(marker) is not { Version: 1 } owned || owned.Id == Guid.Empty)
            throw Unverified();
        return full;
    }

    /// <summary>The parent checks: local fixed, non-removable volume; no links; not cloud-synchronized or system-owned.</summary>
    internal static string VerifyLocation(string folder)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(folder) || folder.Length > 1024 || !Path.IsPathFullyQualified(folder) ||
                folder.StartsWith(@"\\", StringComparison.Ordinal))
                throw Unverified();
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
            var volume = Path.GetPathRoot(full);
            if (volume is not { Length: 3 } || volume[1] != ':' || new DriveInfo(volume).DriveType != DriveType.Fixed ||
                IsSubstituted(volume) || IsRemovable(volume))
                throw Unverified();
            for (var directory = new DirectoryInfo(full); directory is not null; directory = directory.Parent)
                ManagedStorage.RequireRegular(directory.FullName, directory: true);
            if (ManagedStorage.IsCloudPath(full) || CloudFolderNames.Any(name => full.Split(Path.DirectorySeparatorChar)
                    .Any(part => part.Equals(name, StringComparison.OrdinalIgnoreCase) || part.StartsWith(name + " ", StringComparison.OrdinalIgnoreCase) ||
                        part.StartsWith(name + "-", StringComparison.OrdinalIgnoreCase))))
                throw Unverified();
            ManagedStorage.RequireOutsideCloudSyncRoot(full);
            foreach (var system in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles,
                         Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData })
                if (Within(full, Environment.GetFolderPath(system))) throw Unverified();
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var users = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(home));
            if (users is not null && Within(full, users) && !Within(full, home)) throw Unverified();
            var application = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080");
            if (Within(full, application)) throw Unverified();
            return full;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException
                                          or System.Security.SecurityException or PilotFailure)
        {
            throw Unverified();
        }
    }

    /// <summary>Keeps <paramref name="folder"/> from being renamed, deleted or replaced while the handle is held.</summary>
    internal static SafeFileHandle Hold(string folder)
    {
        var handle = CreateFile(folder, 0x80 /* FILE_READ_ATTRIBUTES */, 0x1 | 0x2 /* read, write; not delete */, IntPtr.Zero, 3,
            0x02000000 | 0x00200000 /* BACKUP_SEMANTICS | OPEN_REPARSE_POINT */, IntPtr.Zero);
        if (handle.IsInvalid) { handle.Dispose(); throw Unverified(); }
        try
        {
            var buffer = new StringBuilder(1024);
            var length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Capacity, 0);
            var resolved = length is > 0 and < 1024 ? buffer.ToString() : "";
            if (resolved.StartsWith(@"\\?\", StringComparison.Ordinal)) resolved = resolved[4..];
            if (!ManagedStorage.PathEquals(resolved, folder)) throw Unverified();
            ManagedStorage.RequireRegular(folder, directory: true);
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    internal static bool Within(string path, string? folder) =>
        !string.IsNullOrEmpty(folder) && (ManagedStorage.PathEquals(path, folder) ||
            Path.GetFullPath(path).StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)) + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase));

    private static bool IsSubstituted(string volume)
    {
        var buffer = new StringBuilder(1024);
        if (QueryDosDevice(volume[..2], buffer, (uint)buffer.Capacity) == 0) throw Unverified();
        // A SUBST drive maps to "\??\C:\folder"; a disk volume maps to "\Device\HarddiskVolumeN".
        return buffer.ToString().StartsWith(@"\??\", StringComparison.Ordinal);
    }

    private static bool IsRemovable(string volume)
    {
        using var device = CreateFile(@"\\.\" + volume[..2], 0, 0x1 | 0x2, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (device.IsInvalid) throw Unverified();
        var query = new byte[12]; // STORAGE_PROPERTY_QUERY: StorageDeviceProperty (0), PropertyStandardQuery (0)
        var descriptor = new byte[1024];
        if (!DeviceIoControl(device, 0x002D1400 /* IOCTL_STORAGE_QUERY_PROPERTY */, query, query.Length, descriptor, descriptor.Length,
                out var returned, IntPtr.Zero) || returned < 32)
            throw Unverified();
        // STORAGE_DEVICE_DESCRIPTOR: RemovableMedia at offset 10, BusType (STORAGE_BUS_TYPE) at offset 28.
        var bus = BitConverter.ToInt32(descriptor, 28);
        return descriptor[10] != 0 || bus is 4 /* 1394 */ or 7 /* USB */ or 12 /* SD */ or 13 /* MMC */;
    }

    internal static PilotFailure Unverified() => new("local_copy_folder_unverified",
        "Sparta could not verify that this folder is private and on a fixed local drive. Choose a folder on an internal drive " +
        "that is not a network share, removable drive, cloud-synchronized folder or link.");

    private sealed record Marker(int Version, Guid Id);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint length, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string device, StringBuilder target, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputLength, byte[] output, int outputLength,
        out int returned, IntPtr overlapped);
}
