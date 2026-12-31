using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sparta.Core;

/// <summary>
/// The new file a plaintext export is written to (1.1.8). The file must not exist: Windows creates it and refuses an
/// existing name in one step, so a file that appears at the last moment is never opened, truncated or replaced. Until
/// <see cref="Keep"/> the file is marked for deletion through its own handle, so an export that fails, is cancelled or
/// whose process ends leaves nothing behind, and no other file can be deleted by its name. If Windows refuses that mark
/// (some file systems and network locations), the export is refused before anything is written.
/// </summary>
internal sealed class PlaintextExportFile : IDisposable
{
    private readonly SafeFileHandle handle;
    private readonly FileStream stream;
    private readonly Func<SafeFileHandle, bool, bool> mark;

    private PlaintextExportFile(SafeFileHandle handle, Func<SafeFileHandle, bool, bool> mark)
    {
        this.handle = handle;
        this.mark = mark;
        stream = new FileStream(handle, FileAccess.Write, bufferSize: 0);
    }

    /// <param name="mark">Verification only: replaces <see cref="Mark"/>.</param>
    internal static PlaintextExportFile Create(string path, Func<SafeFileHandle, bool, bool>? mark = null)
    {
        const uint genericWrite = 0x40000000, delete = 0x00010000, createNew = 1, normal = 0x80;
        var handle = CreateFile(Path.GetFullPath(path), genericWrite | delete, 0, IntPtr.Zero, createNew, normal, IntPtr.Zero);
        if (!handle.IsInvalid)
        {
            mark ??= Mark;
            if (mark(handle, true)) return new PlaintextExportFile(handle, mark);
            // Fail closed: an interrupted export could leave decrypted values here. The file is new and still empty; one more
            // attempt to remove it through its handle, never by name.
            mark(handle, true);
            handle.Dispose();
            throw new PilotFailure(VaultSession.ExportDestinationUnprotectedCode,
                "Nothing was exported. This location does not let Sparta make sure that an incomplete file is removed. An empty file " +
                "with the name you chose may remain there. Choose another folder, for example on this computer's own drive.");
        }
        var error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        const int fileExists = 80, alreadyExists = 183, accessDenied = 5;
        if (error is fileExists or alreadyExists || error == accessDenied && Directory.Exists(path))
            throw new PilotFailure(VaultSession.ExportDestinationExistsCode,
                "A file with this name already exists. It was not changed. Choose another file name.");
        if (error == accessDenied) throw new UnauthorizedAccessException();
        throw new IOException("The export file could not be created.", new Win32Exception(error));
    }

    internal void Write(ReadOnlySpan<byte> bytes) => stream.Write(bytes);

    internal void Flush() => stream.Flush(flushToDisk: true);

    /// <summary>The export is complete: the file stays.</summary>
    internal void Keep()
    {
        if (!mark(handle, false)) throw new IOException("The export file could not be completed.");
    }

    public void Dispose()
    {
        stream.Dispose();
        handle.Dispose();
    }

    internal static bool Mark(SafeFileHandle handle, bool delete)
    {
        var disposition = delete ? (byte)1 : (byte)0;
        return SetFileInformationByHandle(handle, 4, ref disposition, 1);   // FileDispositionInfo
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref byte info, uint size);
}
