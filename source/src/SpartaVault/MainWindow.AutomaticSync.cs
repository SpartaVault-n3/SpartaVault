using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: automatic synchronization scheduling (after saves, on activation, on a timer) and its retries.
public sealed partial class MainWindow
{
    private CancellationTokenSource? automaticSync;
    private CancellationTokenSource? activeAutomaticRequest;
    private readonly Queue<(string Trigger, LocalSaveReceipt? Save)> requestedSyncs = new();
    private long lastAutomaticCheck;

    private bool WindowMinimized => AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter
        { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized };

    /// <summary>S-1: the configured interval while visible, five minutes while minimized.</summary>
    private TimeSpan BackgroundInterval() => TimeSpan.FromSeconds(WindowMinimized
        ? Math.Max(VaultPreferences.MinimizedAutoSyncSeconds, preferences.AutoSyncSeconds)
        : preferences.AutoSyncSeconds);

    private void WindowActivated(object sender, Microsoft.UI.Xaml.WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState != Microsoft.UI.Xaml.WindowActivationState.Deactivated)
            RequestActivationCheck("window_activated");
    }

    private void WindowPresenterChanged(Microsoft.UI.Windowing.AppWindow sender, Microsoft.UI.Windowing.AppWindowChangedEventArgs args)
    {
        if (args.DidPresenterChange && !WindowMinimized) RequestActivationCheck("window_restored");
    }

    /// <summary>An immediate background check when the user returns to the window, coalesced to one per 10 s.</summary>
    private void RequestActivationCheck(string reason)
    {
        if (lockRequested || closing || !model.IsUnlocked || model.Review is not null || manualSynchronization is not null ||
            requestedSyncs.Count > 0 || profile is not { } stored || !PeriodicSyncEnabled(stored) ||
            lastAutomaticCheck != 0 && System.Diagnostics.Stopwatch.GetElapsedTime(lastAutomaticCheck) <
                TimeSpan.FromSeconds(VaultPreferences.ActivationDebounceSeconds))
            return;
        lastAutomaticCheck = System.Diagnostics.Stopwatch.GetTimestamp();
        VaultDiagnostics.RecordAutomaticSync("activation", reason);
        QueueAutomaticSync(trigger: "activation");
    }

    private void StopAutomaticSync(bool preserveRequests = false)
    {
        automaticSync?.Cancel();
        if (!preserveRequests) requestedSyncs.Clear();
    }

    private bool QueueAutomaticSync(bool reconnect = false, string? trigger = null, LocalSaveReceipt? save = null)
    {
        if (lockRequested || closing || !model.CanReconnect ||
            profile is not { Endpoint: not null, ManagedVaultDirectory: not null } stored) return false;

        if (trigger is not null) requestedSyncs.Enqueue((trigger, save));
        var immediate = requestedSyncs.TryPeek(out var requested);
        if (!immediate && (model.Review is not null || !reconnect && !PeriodicSyncEnabled(stored))) return false;

        var reason = immediate ? requested.Trigger : reconnect ? "reconnection" : "interval";
        var delay = immediate ? 0 : (long)BackgroundInterval().TotalMilliseconds;
        VaultDiagnostics.RecordAutomaticSync("queued", trigger ?? reason, delayMs: delay, save: save);
        if (manualSynchronization is not null ||
            automaticSync is { IsCancellationRequested: false } current && ReferenceEquals(activeAutomaticRequest, current))
            return true;
        StopAutomaticSync(preserveRequests: true);
        var timer = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        automaticSync = timer;
        _ = RunAutomaticSync(stored.Id, timer, reason, TimeSpan.FromMilliseconds(delay));
        return true;
    }

    // WebDAV vaults are always checked at the Settings interval; the former on/off switches (per vault and global) are
    // gone and their stored values are ignored. Only the packaged checks suspend periodic checks.
    private bool periodicChecksSuspended;
    private bool PeriodicSyncEnabled(VaultProfile stored) => !periodicChecksSuspended;

    /// <summary>
    /// The background synchronization loop of the open vault: wait, run, then wait again. A requested run (for example
    /// after a save) goes next; a failed one is retried with a doubling delay of up to a minute; otherwise the next
    /// check follows at the chosen interval. Ends when the vault locks, the window closes or a newer loop replaces it.
    /// </summary>
    private async Task RunAutomaticSync(Guid profileId, CancellationTokenSource timer, string trigger, TimeSpan delay)
    {
        var token = timer.Token;
        var attempt = 1;
        LocalSaveReceipt? save = null;
        try
        {
            // Allow the originating Save or restore to finish refreshing the local workspace.
            await Task.Yield();
            while (true)
            {
                await Task.Delay(delay, token);
                // S-2: a background check runs while a draft is open; only the install step consults the draft.
                // After a deferral for the drafted entry, the retry waits for the draft to close instead of polling.
                bool Blocked() => busy || serverChangedDraft is not null && model.IsEditingEntry;
                if (Blocked())
                    VaultDiagnostics.RecordAutomaticSync("deferred", busy ? "workspace_busy" : "draft_open", attempt, save: save);
                while (Blocked())
                    await Task.Delay(TimeSpan.FromMilliseconds(300), token);
                token.ThrowIfCancellationRequested();
                if (lockRequested || closing || !model.CanReconnect || profile is not { } stored || stored.Id != profileId) return;

                if (requestedSyncs.TryDequeue(out var requested))
                {
                    trigger = requested.Trigger;
                    save = requested.Save;
                    attempt = 1;
                }
                else if (trigger == "interval" && (model.Review is not null || !PeriodicSyncEnabled(stored))) return;

                var retry = false;
                if (SavedSyncRequest(stored) is { } request)
                {
                    VaultDiagnostics.RecordAutomaticSync("started", trigger, attempt, save: save);
                    lastAutomaticCheck = System.Diagnostics.Stopwatch.GetTimestamp();
                    activeAutomaticRequest = timer;
                    try { retry = await SynchronizeManaged(request, trigger, token, save, attempt); }
                    finally
                    {
                        if (ReferenceEquals(activeAutomaticRequest, timer)) activeAutomaticRequest = null;
                    }
                }
                else
                {
                    model.SetStatus("WebDAV sign-in required · Local database available");
                    VaultDiagnostics.RecordAutomaticSync("skipped", "webdav_credentials_unavailable", attempt, save: save);
                    if (requestedSyncs.Count == 0) return;
                }

                if (requestedSyncs.Count > 0)
                {
                    delay = TimeSpan.Zero;
                    continue;
                }

                if (retry)
                {
                    delay = TimeSpan.FromSeconds(Math.Min(Math.Max(delay.TotalSeconds * 2, 5), 60));
                    trigger = "reconnection";
                    attempt = attempt == int.MaxValue ? attempt : attempt + 1;
                    VaultDiagnostics.RecordAutomaticSync("retry", "publication_pending_or_connection_unavailable",
                        attempt, (long)delay.TotalMilliseconds, save);
                    continue;
                }

                if (model.Review is not null || !PeriodicSyncEnabled(stored)) return;
                trigger = "interval";
                delay = BackgroundInterval();
                attempt = 1;
                save = null;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            VaultDiagnostics.RecordAutomaticSync("cancelled", lockRequested ? "vault_lock" : closing ? "shutdown" : "superseded", attempt, save: save);
        }
        finally
        {
            if (ReferenceEquals(automaticSync, timer)) automaticSync = null;
            timer.Dispose();
        }
    }
}
