using Sparta.Core;
using SpartaVault;

// Sparta Vault 1.1.9: the monitor that locks the vault with Windows, with Windows' answers simulated. No real window or lock.
internal static partial class CoreChecks
{
    private sealed class SessionApi119(bool subclasses, bool registers) : IWindowSecurityApi
    {
        internal bool Subclasses = subclasses, Registers = registers;
        internal int Subclassed, Registered, Unregistered, Removed;
        internal WindowSecurityCallback? Callback;

        public bool Subclass(nint window, WindowSecurityCallback callback, out int error)
        {
            error = 0;
            Subclassed++;
            if (Subclasses) Callback = callback;
            return Subclasses;
        }

        public bool Register(nint window, out int error)
        {
            Registered++;
            error = Registers ? 0 : 1722;
            return Registers;
        }

        public void Unregister(nint window) => Unregistered++;
        public void RemoveSubclass(nint window, WindowSecurityCallback callback) => Removed++;
        public nint Default(nint window, uint message, nuint parameter, nint data) => 77;
    }

    internal static void SessionLock119()
    {
        var start = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
        (WindowSecurityMonitor Monitor, List<string> Locks, List<string> Changes) Monitor(SessionApi119 api)
        {
            var (locks, changes) = (new List<string>(), new List<string>());
            var monitor = new WindowSecurityMonitor(1, locks.Add, item => changes.Add(item.Protection == SessionLockProtection.Active ? "active" : item.FailedStage!), api);
            Require(monitor.Protection == SessionLockProtection.Unavailable, "1.1.9 session lock: not active before it is registered");
            monitor.TryStart(start);
            return (monitor, locks, changes);
        }

        // Registered at once: nothing to report, and no further attempt.
        var good = new SessionApi119(true, true);
        var (active, locked, told) = Monitor(good);
        Require(active is { Protection: SessionLockProtection.Active, Attempts: 1, FailedStage: null } && told.Count == 0, "1.1.9 session lock: active when both steps succeed");
        active.RetryIfDue(start.AddHours(1));
        active.TryStart(start.AddHours(1));
        Require(good is { Subclassed: 1, Registered: 1 }, "1.1.9 session lock: registered once");
        foreach (var (message, parameter) in new (uint, nuint)[] { (0x02B1, 7), (0x02B1, 6), (0x0218, 4), (0x0218, 7), (0x0218, 0x12), (0x02B1, 8), (0x02B1, 1), (0x0218, 0xA), (0x0010, 7) })
            Require(good.Callback!(1, message, parameter, 0, 42, 0) == 77, "1.1.9 session lock: every message is passed on");
        Require(locked is ["session_lock", "session_logoff", "power_suspend", "power_resume", "power_resume"], "1.1.9 session lock: lock, sign-out, sleep and wake lock the vault, unlock does not");
        active.Dispose();
        active.Dispose();
        Require(good is { Unregistered: 1, Removed: 1 } && active.Protection == SessionLockProtection.Stopped && !active.TryStart(start), "1.1.9 session lock: ended once");

        // Windows refuses the notifications: never shown as active, told once, tried again with growing delays, then works.
        var refusing = new SessionApi119(true, false);
        var (failed, failedLocks, failures) = Monitor(refusing);
        Require(failed is { Protection: SessionLockProtection.Unavailable, FailedStage: "session_registration", FailedError: 1722 } && failures is ["session_registration"],
            "1.1.9 session lock: a refused registration is reported");
        var attempts = new List<int>();
        for (var second = 1; second <= 300; second++)
        {
            var before = refusing.Registered;
            failed.RetryIfDue(start.AddSeconds(second));
            if (refusing.Registered != before) attempts.Add(second);
            Require(failed.Protection == SessionLockProtection.Unavailable, "1.1.9 session lock: never active while refused");
        }
        Require(attempts is [2, 6, 14, 30, 62, 122, 182, 242] && refusing.Subclassed == 1 && failures.Count == 1,
            "1.1.9 session lock: retries at growing intervals, reported once: " + string.Join(",", attempts));
        refusing.Registers = true;
        Require(failed.TryStart(start.AddSeconds(301)) && failed is { Protection: SessionLockProtection.Active, FailedStage: null, FailedError: 0 } &&
                failures is ["session_registration", "active"], "1.1.9 session lock: recovery is reported");
        refusing.Callback!(1, 0x02B1, 7, 0, 42, 0);
        Require(failedLocks is ["session_lock"], "1.1.9 session lock: locks after recovery");
        failed.Dispose();

        // The window's messages cannot be read: notifications are not even asked for, and nothing is undone that was not done.
        var blocked = new SessionApi119(false, true);
        var (deaf, _, steps) = Monitor(blocked);
        Require(deaf is { Protection: SessionLockProtection.Unavailable, FailedStage: "window_subclass" } && blocked.Registered == 0, "1.1.9 session lock: a refused window step is reported");
        (blocked.Subclasses, blocked.Registers) = (true, false);
        deaf.TryStart(start.AddSeconds(5));
        Require(steps is ["window_subclass", "session_registration"] && deaf.Protection == SessionLockProtection.Unavailable, "1.1.9 session lock: a different failure is reported too");
        deaf.Dispose();
        Require(blocked is { Unregistered: 0, Removed: 1 }, "1.1.9 session lock: only completed steps are undone");

        // The diagnostics hold fixed names and numbers.
        VaultDiagnostics.RecordSessionLock("unavailable", WindowSecurityMonitor.RegistrationStage, 3, 1722);
        VaultDiagnostics.RecordSessionLock("unavailable", @"C:\Synthetic\private name");
        var log = VaultDiagnostics.ExportCurrentSession();
        Require(log.Contains("session_lock_protection", StringComparison.Ordinal) && log.Contains("session_registration", StringComparison.Ordinal) &&
                log.Contains("1722", StringComparison.Ordinal) && !log.Contains("private name", StringComparison.Ordinal), "1.1.9 session lock: sanitized diagnostics");
    }
}
