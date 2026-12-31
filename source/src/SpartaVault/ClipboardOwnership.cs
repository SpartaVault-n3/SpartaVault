using System.Runtime.InteropServices;

namespace SpartaVault;

/// <summary>
/// Copies secrets to the clipboard and clears them after a timeout, but only if Sparta still owns the clipboard
/// content.
/// </summary>
internal static class ClipboardOwnership
{
    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern uint GetClipboardSequenceNumber();

    internal static bool TryClearIfCurrent(nint window, uint sequence)
    {
        if (sequence == 0 || GetClipboardSequenceNumber() != sequence)
            return true;
        if (!OpenClipboard(window))
            return false;
        try
        {
            return GetClipboardSequenceNumber() != sequence || EmptyClipboard();
        }
        finally { _ = CloseClipboard(); }
    }

    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenClipboard(nint owner);

    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseClipboard();
}
