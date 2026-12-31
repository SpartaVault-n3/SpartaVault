using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SpartaVault;

// MainWindow, part: issue #11 diagnostics for the packaged workflow check (build verification only).
// A heartbeat thread posts to the dispatcher and records, in a separate bounded log, how long the UI thread takes to
// answer and which check step was current; it also records Windows session or power locks and workspace state changes.
// With --check-deadline-seconds an independent deadline thread fails the check before the build's workflow deadline:
// it records the stalled step, removes only the synthetic fixture and the resources in the run's ownership ledger, and
// ends the process with code 3, so a stall no longer ends in a forced kill that skips cleanup. Every step of that path is
// bounded (EmergencyCleanupBudget in all), because a stall may also hold the file system or the dispatcher. The deadline
// stays armed while the normal path cleans up. When its first step runs (window loaded, dispatcher answering) the check
// writes a run-specific readiness file, from which the build measures its separate workflow deadline; the in-application
// deadline starts at the same moment, so startup time counts against neither. Traces hold step names and numbers only.
public sealed partial class MainWindow
{
    private const int CheckDeadlineExitCode = 3;
    private const int WatchdogLineLimit = 200;
    private static readonly TimeSpan DeadlineStepLimit = TimeSpan.FromSeconds(1.5);
    // Four bounded steps: trace, ownership cleanup, fixture removal, trace. The build passes an in-application deadline
    // that leaves this budget and a margin inside its own workflow deadline (36 s + 6 s + 3 s = 45 s).
    internal static readonly TimeSpan EmergencyCleanupBudget = DeadlineStepLimit * 4;
    private const int Running = 0, FinishingNormally = 1, FinishingAtDeadline = 2;
    private CheckWatchdog? watchdog;
    private string? checkFixtureFolder;
    private string? externalLockDuringCheck;
    private int checkFinishing;

    /// <summary>
    /// Packaged check only: records the step and the UI thread's last sign of life, to explain a check that stops.
    /// </summary>
    private sealed class CheckWatchdog
    {
        private readonly string path;
        private readonly long started = Stopwatch.GetTimestamp();
        private long lastBeat = Stopwatch.GetTimestamp();
        private long lastPost = Stopwatch.GetTimestamp();
        private int lines;
        private volatile string step = "starting";
        private readonly object gate = new();

        internal CheckWatchdog(string path) => this.path = path;

        internal string Step => step;
        internal long ElapsedMs => (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        internal long BeatAgeMs => (long)Stopwatch.GetElapsedTime(Interlocked.Read(ref lastBeat)).TotalMilliseconds;
        internal long PostAgeMs => (long)Stopwatch.GetElapsedTime(Interlocked.Read(ref lastPost)).TotalMilliseconds;
        internal void Beat() => Interlocked.Exchange(ref lastBeat, Stopwatch.GetTimestamp());
        internal void Posted() => Interlocked.Exchange(ref lastPost, Stopwatch.GetTimestamp());

        internal void Enter(string name)
        {
            step = name;
            Write("step " + name);
        }

        internal void Write(string line)
        {
            lock (gate)
            {
                if (lines >= WatchdogLineLimit) return;
                lines++;
                try { File.AppendAllText(path, $"{ElapsedMs,7} {line}{Environment.NewLine}"); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    private static string CheckLog(string suffix = "") =>
        Path.Combine(Path.GetTempPath(), $"Sparta080-ui-{Environment.ProcessId}{suffix}.log");

    /// <summary>The optional in-application deadline for a workflow check, bounded to 5 to 600 seconds.</summary>
    private static TimeSpan? CheckDeadline()
    {
        var args = Environment.GetCommandLineArgs();
        var index = Array.IndexOf(args, "--check-deadline-seconds");
        return index > 0 && index + 1 < args.Length && int.TryParse(args[index + 1], out var seconds) && seconds is >= 5 and <= 600
            ? TimeSpan.FromSeconds(seconds) : null;
    }

    private void CheckStep(string name) => watchdog?.Enter(name);

    /// <summary>
    /// Tells the build that startup is over and the workflow begins: an atomically created file in the run's folder that
    /// names the run and this process, so a file from another run or process is never taken as this run's signal. It also
    /// starts the in-application deadline.
    /// </summary>
    private void SignalCheckReady()
    {
        var folder = CheckRunFolder(CheckRunId);
        var staged = Path.Combine(folder, $"ready.{Environment.ProcessId}.tmp");
        File.WriteAllText(staged, $"ready run={CheckRunId:N} pid={Environment.ProcessId}");
        File.Move(staged, Path.Combine(folder, "ready"));
        if (watchdog is not { } current) return;
        current.Write("check_ready");
        if (CheckDeadline() is not { } limit) return;
        // The deadline thread waits on nothing but the clock, so a blocked heartbeat or log write cannot delay it.
        new Thread(() =>
        {
            Thread.Sleep(limit);
            FailCheckAtDeadline(current);
        })
        { IsBackground = true, Name = "Sparta check deadline" }.Start();
    }

    private void StartCheckWatchdog()
    {
        // Process identifiers are reused and these traces are kept for diagnosis, so a check starts both of its own
        // trace files empty instead of appending to an earlier process's lines.
        foreach (var trace in new[] { CheckLog(), CheckLog(".watchdog") })
        {
            try { File.WriteAllText(trace, ""); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
        var current = watchdog = new CheckWatchdog(CheckLog(".watchdog"));
        var deadline = CheckDeadline();
        current.Write($"watchdog_started deadline_s={(deadline is { } value ? (int)value.TotalSeconds : 0)}");
        // The view model raises one change notification for every property, so record transitions of the observed pair.
        var observed = (model.IsUnlocked, model.IsEditingEntry);
        model.PropertyChanged += (_, _) =>
        {
            var state = (model.IsUnlocked, model.IsEditingEntry);
            if (state == observed) return;
            observed = state;
            current.Write($"workspace_state unlocked={state.IsUnlocked} editing={state.IsEditingEntry} busy={busy} lockRequested={lockRequested}");
        };
        // Captured on the UI thread: the queue is agile, the window is not.
        var queue = DispatcherQueue;
        new Thread(() =>
        {
            var stalled = false;
            while (Volatile.Read(ref checkFinishing) == 0)
            {
                Thread.Sleep(250);
                queue.TryEnqueue(current.Beat);
                current.Posted();
                var age = current.BeatAgeMs;
                if (age >= 2000 && !stalled)
                {
                    stalled = true;
                    current.Write($"dispatcher_unresponsive age_ms={age} step={current.Step}");
                }
                else if (age < 1000 && stalled)
                {
                    stalled = false;
                    current.Write($"dispatcher_responsive step={current.Step}");
                }
            }
        })
        { IsBackground = true, Name = "Sparta check heartbeat" }.Start();
    }

    /// <summary>Records that Windows locked the session or suspended while a check ran; the check then fails.</summary>
    private void NoteExternalLock(string reason)
    {
        if (watchdog is not { } current) return;
        externalLockDuringCheck ??= reason;
        current.Write($"external_lock reason={reason} step={current.Step} unlocked={model.IsUnlocked} busy={busy}");
    }

    /// <summary>
    /// Runs on the deadline thread. The dispatcher, the log and the file system may be stalled, so every action is
    /// thread-safe and bounded, and the process ends with TerminateProcess rather than a managed shutdown that could
    /// wait for the stalled UI thread.
    /// </summary>
    private void FailCheckAtDeadline(CheckWatchdog current)
    {
        var state = Interlocked.CompareExchange(ref checkFinishing, FinishingAtDeadline, Running);
        if (state == FinishingNormally)
        {
            // The workflow finished but its cleanup and exit have not completed by the deadline. Give that cleanup the
            // same budget as an emergency cleanup, then fail: Environment.Exit on the normal path ends this wait first.
            Task.Factory.StartNew(() => current.Write($"check_deadline_during_cleanup step={current.Step} elapsed_ms={current.ElapsedMs}"),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Wait(DeadlineStepLimit);
            Thread.Sleep(EmergencyCleanupBudget);
            TerminateProcess(-1, CheckDeadlineExitCode);
            return;
        }
        if (state != Running) return;
        var summary = $"check_deadline_exceeded step={current.Step} elapsed_ms={current.ElapsedMs} dispatcher_age_ms={current.BeatAgeMs} " +
            $"heartbeat_age_ms={current.PostAgeMs} external_lock={externalLockDuringCheck ?? "none"}";
        Bounded(() => current.Write(summary), "watchdog_log");
        var cleanup = new List<string>();
        if (!Bounded(() =>
        {
            try { var result = DiscardCheckResidue(CheckRunId); lock (cleanup) cleanup.Add(result); }
            catch (Exception error) { lock (cleanup) cleanup.Add("check_residue_failed " + error.GetType().Name); }
        }, "residue")) lock (cleanup) cleanup.Add("check_residue_timed_out");
        if (checkFixtureFolder is { } folder && !Bounded(() =>
        {
            try { Directory.Delete(folder, recursive: true); lock (cleanup) cleanup.Add("fixture_removed"); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { lock (cleanup) cleanup.Add("fixture_remove_failed " + error.GetType().Name); }
        }, "fixture")) lock (cleanup) cleanup.Add("fixture_remove_timed_out");
        string[] results;
        lock (cleanup) results = [.. cleanup];
        Bounded(() =>
        {
            foreach (var line in results) current.Write(line);
            try { File.AppendAllText(CheckLog(), summary + Environment.NewLine + string.Join(Environment.NewLine, results) + Environment.NewLine); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }, "trace");
        TerminateProcess(-1, CheckDeadlineExitCode);

        static bool Bounded(Action action, string name) =>
            Task.Factory.StartNew(action, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Wait(DeadlineStepLimit);
    }

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool TerminateProcess(nint process, uint exitCode);
}
