using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.1.9: the warning when Windows refuses session notifications (simulated), and that the other locks work
// meanwhile. The real registration stays in place throughout, so a real Windows lock still invalidates the check. Windows'
// own notification after Win+L cannot be automated here: it is a manual test (docs/history/DEVELOPMENT-110.md).
public sealed partial class MainWindow
{
    private WindowSecurityMonitor? checkRealMonitor;
    private RefusingApi? checkRefusal;

    private sealed class RefusingApi : IWindowSecurityApi
    {
        internal bool Refuses = true;
        public bool Subclass(nint window, WindowSecurityCallback callback, out int error) { error = 0; return true; }
        public bool Register(nint window, out int error) { error = Refuses ? 1722 : 0; return !Refuses; }
        public void Unregister(nint window) { }
        public void RemoveSubclass(nint window, WindowSecurityCallback callback) { }
        public nint Default(nint window, uint message, nuint parameter, nint data) => 0;
    }

    /// <summary>The real registration succeeded; then a refused one takes its place, with its warning.</summary>
    private bool BeginSessionLockRefusal119()
    {
        var real = security.Protection == SessionLockProtection.Active && !SessionLockWarning.IsOpen &&
            SessionLockStatus.StartsWith("The vault also locks", StringComparison.Ordinal);
        checkRealMonitor = security;
        security = StartSecurityMonitor(checkRefusal = new RefusingApi());
        return real && SessionLockWarningShown119();
    }

    /// <summary>Visible, not closable, above the page (never behind it), and Settings does not claim the protection.</summary>
    private bool SessionLockWarningShown119()
    {
        Shell.UpdateLayout();
        double Top(FrameworkElement element) => element.TransformToVisual(Shell).TransformPoint(default).Y;
        var below = Top(SessionLockWarning) + SessionLockWarning.ActualHeight;
        return security.Protection == SessionLockProtection.Unavailable && SessionLockWarning is { IsOpen: true, IsClosable: false, Visibility: Visibility.Visible } &&
            SessionLockWarning.ActualHeight >= 40 && Top(SessionLockWarning) >= 40 &&
            new FrameworkElement[] { CommandStrip, LockedHome, ScreenHost }.Where(element => element.Visibility == Visibility.Visible).All(element => Top(element) >= below) &&
            SessionLockStatus.StartsWith("Unavailable now", StringComparison.Ordinal);
    }

    /// <summary>"Try again" keeps the warning while Windows refuses, and removes it when Windows accepts.</summary>
    private bool EndSessionLockRefusal119()
    {
        Button Retry() => VisibleElements(SessionLockWarning).OfType<Button>().Single(button => button.Content as string == "Try again");
        InvokeControl(Retry());
        var kept = SessionLockWarningShown119();
        checkRefusal!.Refuses = false;
        InvokeControl(Retry());
        var recovered = security.Protection == SessionLockProtection.Active && !SessionLockWarning.IsOpen && SessionLockWarning.Visibility == Visibility.Collapsed;
        security.Dispose();
        security = checkRealMonitor!;
        var log = VaultDiagnostics.ExportCurrentSession();
        return kept && recovered && log.Contains("\"stage\":\"unavailable\"", StringComparison.Ordinal) && log.Contains("session_registration", StringComparison.Ordinal) &&
            log.Contains("\"stage\":\"available\"", StringComparison.Ordinal);
    }

    /// <summary>With --group-copy: Windows' lock message reaches the vault through the real window, and a manual lock works
    /// while the registration is refused. Leaves the vault unlocked.</summary>
    private async Task CheckSessionLock119(VaultProfile stored, string password, Action<string, bool> record)
    {
        var before = externalLockDuringCheck;
        var posted = PostMessage(WinRT.Interop.WindowNative.GetWindowHandle(this), 0x02B1, 7, 0);
        await WaitFor(() => !busy && !model.IsUnlocked, "locked by the Windows lock message");
        // This lock was asked for by the check itself.
        record("session_lock_message", posted && before is null && externalLockDuringCheck == "session_lock");
        externalLockDuringCheck = before;
        await OpenSavedProfile(stored, password, null, true);

        var shown = BeginSessionLockRefusal119();
        await RequestLock();
        await WaitFor(() => !busy && !model.IsUnlocked, "locked by hand");
        record("session_lock_refused_manual_lock", shown && SessionLockWarningShown119());
        await OpenSavedProfile(stored, password, null, true);
        record("session_lock_recovered", model.IsUnlocked && SessionLockWarningShown119() && EndSessionLockRefusal119());
    }

    [DllImport("user32.dll", EntryPoint = "PostMessageW"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool PostMessage(nint window, uint message, nuint parameter, nint data);
}
