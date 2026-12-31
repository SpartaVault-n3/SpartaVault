using System.Runtime.InteropServices;

namespace SpartaVault;

/// <summary>Whether Windows tells Sparta about session changes: only <see cref="Active"/> locks the vault with Windows.</summary>
internal enum SessionLockProtection
{
    /// <summary>Not registered. The vault does not lock when Windows locks.</summary>
    Unavailable,
    Active,
    /// <summary>The window is closing and the registration was ended.</summary>
    Stopped
}

/// <summary>
/// Listens for Windows session notifications so the vault locks when the user locks Windows or switches session.
/// 1.1.9: both steps (window messages and session notifications) are checked. A refused step is reported and retried with
/// growing delays (<see cref="RetryIfDue"/>), and the state is never Active before both have succeeded.
/// Every call must be made on the window's thread.
/// </summary>
internal sealed class WindowSecurityMonitor : IDisposable
{
    internal const string SubclassStage = "window_subclass", RegistrationStage = "session_registration";
    // Windows can refuse for a short time after sign-in, while its session service starts.
    private static readonly TimeSpan FirstDelay = TimeSpan.FromSeconds(2), LongestDelay = TimeSpan.FromMinutes(1);

    private readonly nint window;
    private readonly IWindowSecurityApi api;
    private readonly WindowSecurityCallback callback;
    private readonly Action<string> onLock;
    private readonly Action<WindowSecurityMonitor> onChange;
    private bool subclassed;
    private bool registered;
    private bool disposed;
    private TimeSpan delay = FirstDelay;
    private DateTimeOffset nextAttempt;

    /// <param name="onLock">Receives a fixed reason name (never message data) for diagnostics.</param>
    /// <param name="onChange">Called when the first attempt fails, and when a later one succeeds or fails at another step.</param>
    internal WindowSecurityMonitor(nint window, Action<string> onLock, Action<WindowSecurityMonitor> onChange, IWindowSecurityApi? api = null)
    {
        this.window = window;
        this.onLock = onLock;
        this.onChange = onChange;
        this.api = api ?? new WindowsApi();
        callback = OnMessage;
    }

    internal SessionLockProtection Protection =>
        disposed ? SessionLockProtection.Stopped : subclassed && registered ? SessionLockProtection.Active : SessionLockProtection.Unavailable;

    /// <summary>The step Windows refused last, or null. A fixed name, for diagnostics.</summary>
    internal string? FailedStage { get; private set; }
    /// <summary>The Windows error of that step; 0 when Windows gives none.</summary>
    internal int FailedError { get; private set; }
    internal int Attempts { get; private set; }

    /// <summary>Tries the steps that have not succeeded yet.</summary>
    internal bool TryStart(DateTimeOffset now)
    {
        if (disposed) return false;
        if (Protection == SessionLockProtection.Active) return true;
        Attempts++;
        var before = FailedStage;
        var error = 0;
        if (!subclassed) subclassed = api.Subclass(window, callback, out error);
        if (subclassed) registered = api.Register(window, out error);
        if (Protection == SessionLockProtection.Active)
        {
            (FailedStage, FailedError) = (null, 0);
            if (before is not null) onChange(this);
            return true;
        }
        (FailedStage, FailedError) = (subclassed ? RegistrationStage : SubclassStage, error);
        nextAttempt = now + delay;
        delay = delay * 2 < LongestDelay ? delay * 2 : LongestDelay;
        if (before != FailedStage) onChange(this);
        return false;
    }

    /// <summary>Tries again once the current delay has passed; does nothing while protection is active.</summary>
    internal void RetryIfDue(DateTimeOffset now)
    {
        if (Protection == SessionLockProtection.Unavailable && now >= nextAttempt) TryStart(now);
    }

    private nint OnMessage(nint handle, uint message, nuint parameter, nint data, nuint id, nuint unused)
    {
        // WM_WTSSESSION_CHANGE: WTS_SESSION_LOGOFF (6), WTS_SESSION_LOCK (7).
        // WM_POWERBROADCAST: PBT_APMSUSPEND (4), PBT_APMRESUMESUSPEND (7), PBT_APMRESUMEAUTOMATIC (0x12).
        if (message == 0x02B1 && parameter is 0x7 or 0x6)
            onLock(parameter == 0x7 ? "session_lock" : "session_logoff");
        else if (message == 0x0218 && parameter is 0x4 or 0x7 or 0x12)
            onLock(parameter == 0x4 ? "power_suspend" : "power_resume");
        return api.Default(handle, message, parameter, data);
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        if (registered) api.Unregister(window);
        if (subclassed) api.RemoveSubclass(window, callback);
    }

    private sealed class WindowsApi : IWindowSecurityApi
    {
        private const nuint Id = 42;

        public bool Subclass(nint window, WindowSecurityCallback callback, out int error)
        {
            // This function sets no error code.
            error = 0;
            return SetWindowSubclass(window, callback, Id, 0);
        }

        public bool Register(nint window, out int error)
        {
            var registered = WTSRegisterSessionNotification(window, 0);
            error = registered ? 0 : Marshal.GetLastPInvokeError();
            return registered;
        }

        public void Unregister(nint window) => WTSUnRegisterSessionNotification(window);
        public void RemoveSubclass(nint window, WindowSecurityCallback callback) => RemoveWindowSubclass(window, callback, Id);
        public nint Default(nint window, uint message, nuint parameter, nint data) => DefSubclassProc(window, message, parameter, data);

        [DllImport("comctl32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool SetWindowSubclass(nint window, WindowSecurityCallback callback, nuint id, nuint data);

        [DllImport("comctl32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool RemoveWindowSubclass(nint window, WindowSecurityCallback callback, nuint id);

        [DllImport("comctl32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern nint DefSubclassProc(nint window, uint message, nuint parameter, nint data);

        [DllImport("wtsapi32.dll", SetLastError = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool WTSRegisterSessionNotification(nint window, uint flags);

        [DllImport("wtsapi32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool WTSUnRegisterSessionNotification(nint window);
    }
}

internal delegate nint WindowSecurityCallback(nint handle, uint message, nuint parameter, nint data, nuint id, nuint unused);

/// <summary>The Windows calls of <see cref="WindowSecurityMonitor"/>, replaced only by checks that simulate a refusal.</summary>
internal interface IWindowSecurityApi
{
    bool Subclass(nint window, WindowSecurityCallback callback, out int error);
    bool Register(nint window, out int error);
    void Unregister(nint window);
    void RemoveSubclass(nint window, WindowSecurityCallback callback);
    nint Default(nint window, uint message, nuint parameter, nint data);
}
