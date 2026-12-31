using Microsoft.UI.Xaml;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.9): the state of the Windows session lock. When Windows refuses to tell Sparta about it, a warning
// stays above every screen until it works. The locks themselves (Windows, inactivity, manual) are unchanged.
public sealed partial class MainWindow
{
    private WindowSecurityMonitor security;

    private WindowSecurityMonitor StartSecurityMonitor(IWindowSecurityApi? api = null)
    {
        var monitor = new WindowSecurityMonitor(WinRT.Interop.WindowNative.GetWindowHandle(this),
            reason => DispatcherQueue.TryEnqueue(() =>
            {
                VaultDiagnostics.RecordSessionLock("lock_requested", reason);
                NoteExternalLock(reason);
                _ = RequestLock();
            }), SessionLockChanged, api);
        monitor.TryStart(DateTimeOffset.UtcNow);
        return monitor;
    }

    private void SessionLockChanged(WindowSecurityMonitor monitor)
    {
        if (monitor.Protection == SessionLockProtection.Active)
            VaultDiagnostics.RecordSessionLock("available", "registered", monitor.Attempts);
        else
            VaultDiagnostics.RecordSessionLock("unavailable", monitor.FailedStage ?? "unknown", monitor.Attempts, monitor.FailedError);
        SessionLockWarning.IsOpen = monitor.Protection != SessionLockProtection.Active;
        SessionLockWarning.Visibility = SessionLockWarning.IsOpen ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RetrySessionLock(object sender, RoutedEventArgs args) => security.TryStart(DateTimeOffset.UtcNow);

    /// <summary>For Settings: what is true now, never an assumption.</summary>
    private string SessionLockStatus => security.Protection == SessionLockProtection.Active
        ? "The vault also locks when you lock Windows."
        : "Unavailable now: the vault does not lock when you lock Windows. Lock it yourself before you leave.";
}
