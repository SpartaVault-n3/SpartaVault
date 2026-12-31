using System.Runtime.InteropServices;

namespace SpartaVault;

/// <summary>
/// The Windows "Save as" dialog, asked for a name only (1.1.8, plaintext export). Unlike the app SDK's save picker it
/// creates no empty file and offers no "replace the existing file?" question: Sparta never replaces a file with an export,
/// so an existing name is refused by Sparta instead. It runs on its own thread; cancelling <c>token</c> closes it.
/// </summary>
internal static class NewFileDialog
{
    private const uint NoTestFileCreate = 0x10000, ForceFileSystem = 0x40, PathMustExist = 0x800, OverwritePrompt = 0x2, DontAddToRecent = 0x2000000;
    private const int Cancelled = unchecked((int)0x800704C7);

    internal static Task<string?> PickAsync(IntPtr owner, string title, string suggestedName, string typeName, string extension, CancellationToken token)
    {
        var result = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            IFileDialog? dialog = null;
            try
            {
                dialog = Create(title, suggestedName, typeName, extension);
                var id = GetCurrentThreadId();
                using var closing = token.Register(() => CloseWindows(id, result.Task));
                token.ThrowIfCancellationRequested();
                var shown = dialog.Show(owner);
                if (shown == Cancelled || token.IsCancellationRequested) { result.TrySetResult(null); return; }
                Marshal.ThrowExceptionForHR(shown);
                dialog.GetResult(out var item);
                item.GetDisplayName(0x80058000, out var path);   // SIGDN_FILESYSPATH
                Marshal.FinalReleaseComObject(item);
                result.TrySetResult(path);
            }
            catch (OperationCanceledException) { result.TrySetResult(null); }
            catch (Exception error) { result.TrySetException(error is IOException ? error : new IOException("The save dialog could not be used.", error)); }
            finally { if (dialog is not null) Marshal.FinalReleaseComObject(dialog); }
        }) { IsBackground = true, Name = "Sparta save dialog" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return result.Task;
    }

    /// <summary>Configures the dialog without showing it (also used by the packaged check).</summary>
    private static IFileDialog Create(string title, string suggestedName, string typeName, string extension)
    {
        var dialog = (IFileDialog)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("C0B4E2F3-BA21-4773-8DBA-335EC946EB8B"), throwOnError: true)!)!;
        dialog.GetOptions(out var options);
        dialog.SetOptions(options & ~OverwritePrompt | NoTestFileCreate | ForceFileSystem | PathMustExist | DontAddToRecent);
        dialog.SetFileTypes(1, [new FilterSpec { Name = typeName, Pattern = "*" + extension }]);
        dialog.SetDefaultExtension(extension.TrimStart('.'));
        dialog.SetTitle(title);
        dialog.SetFileName(suggestedName);
        return dialog;
    }

    /// <summary>Packaged check: the dialog can be made, keeps the name and never asks to replace or creates a file.</summary>
    internal static Task<bool> ConfiguresAsync() => Task.Run(() =>
    {
        var ok = false;
        var thread = new Thread(() =>
        {
            try
            {
                var dialog = Create("Synthetic", "Synthetic name", "CSV file", ".csv");
                dialog.GetOptions(out var options);
                dialog.GetFileName(out var name);
                ok = name.StartsWith("Synthetic name", StringComparison.Ordinal) && (options & NoTestFileCreate) != 0 && (options & OverwritePrompt) == 0;
                Marshal.FinalReleaseComObject(dialog);
            }
            catch (Exception) { ok = false; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        return ok;
    });

    // The window may not be there yet when the lock arrives: ask until the dialog has ended.
    private static void CloseWindows(uint threadId, Task ended) => _ = Task.Run(async () =>
    {
        while (!ended.IsCompleted)
        {
            EnumThreadWindows(threadId, static (window, _) => { PostMessage(window, 0x0010, 0, 0); return true; }, 0);   // WM_CLOSE
            await Task.Delay(100);
        }
    });

    private delegate bool WindowCallback(nint window, nint parameter);
    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern bool EnumThreadWindows(uint threadId, WindowCallback callback, nint parameter);
    [DllImport("user32.dll", EntryPoint = "PostMessageW"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern bool PostMessage(nint window, uint message, nint wParam, nint lParam);
    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern uint GetCurrentThreadId();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FilterSpec
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        [MarshalAs(UnmanagedType.LPWStr)] public string Pattern;
    }

    [ComImport, Guid("42F85136-DB7E-439C-85F1-E4075D135FC8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr owner);
        void SetFileTypes(uint count, [MarshalAs(UnmanagedType.LPArray)] FilterSpec[] types);
        void SetFileTypeIndex(uint index);
        void GetFileTypeIndex(out uint index);
        void Advise(IntPtr events, out uint cookie);
        void Unadvise(uint cookie);
        void SetOptions(uint options);
        void GetOptions(out uint options);
        void SetDefaultFolder(IShellItem folder);
        void SetFolder(IShellItem folder);
        void GetFolder(out IShellItem folder);
        void GetCurrentSelection(out IShellItem item);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void GetResult(out IShellItem item);
        void AddPlace(IShellItem item, int placement);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string extension);
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr context, in Guid handler, in Guid id, out IntPtr result);
        void GetParent(out IShellItem parent);
        void GetDisplayName(uint form, [MarshalAs(UnmanagedType.LPWStr)] out string name);
    }
}
