using System.Net.Http;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: manual synchronization, first upload and the WebDAV sign-in prompts.
public sealed partial class MainWindow
{
    private SyncRequest? sessionSyncCredentials;
    private CancellationTokenSource? manualSynchronization;
    private HttpMessageHandler? openingTransport;
    private bool workspaceRefreshPending;
    private Guid? serverChangedDraft;
    private Guid? editingEntryId;
    private readonly object editorGate = new();
    private bool refreshingInPlace;

    // Read by the synchronization worker thread.
    internal const string RestorePausedStatus = "Sync paused after restore · Select Synchronize to replace the WebDAV version";

    // D-095-02: after a restore that replaces the WebDAV version, nothing is sent until the user selects Synchronize.
    private bool restorePauseShown;

    private void ShowRestorePause()
    {
        restorePauseShown = true;
        if (model.SyncStatus == RestorePausedStatus) return;
        model.SetStatus(RestorePausedStatus);
        model.Report("Sync is paused after the restore",
            "Check the restored version. Nothing is sent to WebDAV until you select Synchronize, which then replaces the WebDAV " +
            "version with this one. The WebDAV copy from before the restore is in Recovery.", InfoBarSeverity.Warning);
    }

    private Guid? EditingEntry() { lock (editorGate) return editingEntryId; }

    private void SetEditingEntryId(Guid? id) { lock (editorGate) editingEntryId = id; }

    private async void Synchronize(object sender, RoutedEventArgs args) => await StartManualSynchronization(SyncMode.Intelligent);

    private async void LocalMergeOnly(object sender, RoutedEventArgs args) => await StartManualSynchronization(SyncMode.LocalOnly);

    private async Task StartManualSynchronization(SyncMode mode)
    {
        if (manualSynchronization is not null) return;
        SyncRequest? request = null;
        await Execute(async () => request = await GetSyncRequest(mode));
        if (request is not null) await RunRequestedSynchronization(request, "manual");
    }

    private async Task RunRequestedSynchronization(SyncRequest request, string trigger)
    {
        if (manualSynchronization is not null || lockRequested || closing || !model.IsUnlocked) return;
        StopAutomaticSync(preserveRequests: true);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        manualSynchronization = lifetime;
        var reconnect = false;
        try
        {
            reconnect = await SynchronizeManaged(request, trigger, lifetime.Token);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            manualSynchronization = null;
            if (!closing && !lockRequested) QueueAutomaticSync(reconnect: !lifetime.IsCancellationRequested && reconnect);
        }
    }

    /// <summary>
    /// Runs one synchronization and shows its result. Background runs stay quiet and never take over the workspace; a
    /// run the user started shows progress. An open draft is never overwritten: if the server changed the entry being
    /// edited, installing the result waits until the draft closes. Returns whether to try again later.
    /// </summary>
    private async Task<bool> SynchronizeManaged(SyncRequest request, string trigger, CancellationToken token,
        LocalSaveReceipt? save = null, int retryAttempt = 1)
    {
        var active = model.Active;
        bool Current() => active is not null && ReferenceEquals(active, model.Active) && request.Endpoint == endpoint &&
            request.UserName == (sessionWebDavUser ?? "") && !lockRequested && !token.IsCancellationRequested && !closing;
        bool CanApplyLocally() => !busy && !model.IsEditingEntry;
        // S-2: automatic checks run in the background. They never mark the workspace busy, never show progress
        // and touch the UI only for server changes, a status change, errors or reviews. Manual runs keep progress.
        var background = trigger is "interval" or "reconnection" or "save" or "open" or "activation";
        if (!Current()) return false;
        if (!background) model.SetStatus(trigger == "reconnection" ? "Synchronizing pending changes" : "Synchronizing");
        var progress = new Progress<SyncProgress>(value =>
        {
            if (!Current()) return;
            // S-11: a save is shown as synchronized once the immediate read-back matched; the follow-up runs on.
            if (value.Stage == SyncProgressStages.PublicationConfirmed)
            {
                if (model.SyncStatus != "All changes synchronized.") model.SetStatus("All changes synchronized.");
                return;
            }
            if (!background && CanApplyLocally()) model.SetStatus(SyncProgressText(value.Stage));
        });

        async Task ApplyToWorkspace(Func<Task> apply)
        {
            if (background)
            {
                if (!Current()) return;
                try { await apply(); }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (Exception error)
                {
                    RecordWorkspaceFailure("BackgroundSync", error);
                    model.Report("Action unavailable", "The background check could not update the workspace. Open Diagnostics for a redacted record.",
                        InfoBarSeverity.Error);
                }
                return;
            }
            while (Current() && !CanApplyLocally()) await Task.Delay(100, token);
            if (Current()) await Execute(apply);
        }

        // Called from the synchronization worker before a reconciled candidate replaces the local vault.
        Guid? draftEntry = null;
        LocalInstallDecision LocalInstall(IReadOnlySet<Guid> changed)
        {
            // Never overwrite an open draft: its entry changed on the server, so the install is deferred.
            if (model.IsEditingEntry && EditingEntry() is Guid open && changed.Contains(open))
            {
                draftEntry = open;
                return LocalInstallDecision.DeferForDraft;
            }
            // A user action is running, or a manual run with a draft open: keep the candidate and ask again.
            return busy || !background && model.IsEditingEntry ? LocalInstallDecision.Wait : LocalInstallDecision.Install;
        }

        try
        {
            var outcome = await model.Session.SynchronizeAsync(request, progress, token, openingTransport, trigger, save, retryAttempt,
                allowLocalUpdate: LocalInstall);
            if (!Current()) return false;
            if (outcome.RestorePaused)
            {
                ShowRestorePause();
                return false;
            }
            if (outcome.DeferredForDraft)
            {
                serverChangedDraft = draftEntry;
                model.Report("Server has a newer version of this entry",
                    "Your draft is kept. Sparta applies the server version after you save or cancel it.", InfoBarSeverity.Warning);
                return false;
            }
            await ApplyToWorkspace(async () =>
            {
                var pendingLocalSave = outcome.IsVerifiedCurrent &&
                    await model.Session.InspectLocalSynchronizationAsync(request.Endpoint, token) == LocalSynchronizationState.ChangesPending;
                if (!Current()) return;
                var status = outcome switch
                {
                    _ when pendingLocalSave => "Saved locally · Synchronization pending",
                    { Protection: WriteProtection.Unconditional } => "Synchronized using optimistic publication.",
                    { IsVerifiedCurrent: true } => "All changes synchronized.",
                    { Result: SyncResult.RemoteChanged } => "Server changed - Synchronization will retry",
                    { Review.Reason: SyncReviewReason.CompetingChanges } => "Conflict requires review · " + outcome.Description,
                    { Review: not null } => outcome.Description,
                    _ => "Saved locally · Synchronization pending"
                };
                var quiet = background && outcome.Review is null && !outcome.InstalledServerChanges;
                if (!quiet && outcome.Result != SyncResult.PublicationPending) model.SetSynchronization(outcome);
                if (!quiet || model.SyncStatus != status) model.SetStatus(status);
                await UpdateProfileStatus(outcome.Result is SyncResult.RemoteAdopted or SyncResult.Published or SyncResult.LocalChangesSaved,
                    outcome.IsVerifiedCurrent && !pendingLocalSave, status,
                    synchronized: outcome.Result == SyncResult.Published ||
                        trigger != "open" && request.Mode == SyncMode.Intelligent && outcome.IsVerifiedCurrent && !pendingLocalSave);
                if (restorePauseShown && outcome.IsVerifiedCurrent)
                {
                    restorePauseShown = false;
                    model.Report("WebDAV version replaced", "The restored version is now the WebDAV version. Sync runs normally again.",
                        InfoBarSeverity.Success);
                }
                if (outcome.InstalledServerChanges)
                {
                    model.Report("Updated from server", $"{outcome.ModifiedEntries} changed, {outcome.AddedEntries} added, " +
                        $"{outcome.DeletedEntries} deleted");
                    await RefreshWorkspaceInPlace();
                }
                else if (!background) await RefreshWorkspace();
            });
            return outcome.Result is SyncResult.PublicationPending or SyncResult.RemoteChanged;
        }
        catch (VaultOperationException error)
        {
            if (!Current()) return false;
            var transient = VaultOperationException.IsNetworkUnavailable(error.Code);
            // A vault that has never synchronized with this connection: explain what the server holds and offer the upload.
            var neverSynchronized = profile is { LastVerified: null, LastSync: null } && profile.Endpoint == request.Endpoint;
            // D-095-11: a master password change made before a restart needs the previous password once to reach WebDAV.
            var keyChangePending = error.Code == "incorrect_database_credentials" &&
                (await model.Session.MasterKeyChangeStateAsync(token)) is (true, false);
            await ApplyToWorkspace(async () =>
            {
                var locallyEditable = await model.Session.CanModifyAsync(token);
                if (!Current()) return;
                model.SetRemoteWritable(locallyEditable);
                if (transient) await SetOfflineStatus(token);
                else model.SetStatus(error.Code switch
                {
                    "webdav_authentication_failed" => "WebDAV authentication failed · Check Vault Settings",
                    "tls_verification_failed" => "WebDAV server identity could not be verified · Check the server certificate",
                    "tls_version_unsupported" => "WebDAV server uses TLS 1.2 · Sparta requires TLS 1.3. Enable TLS 1.3 on the server",
                    "remote_missing" when neverSynchronized => "Not yet on WebDAV · Upload this vault to start synchronizing",
                    "remote_missing" => "WebDAV vault missing · Check the saved address",
                    "incompatible_database_identity" => "Remote vault identity differs · Check the saved address",
                    "incorrect_database_credentials" when keyChangePending =>
                        "Credential change not on WebDAV yet · Finish it in Current Vault Settings > Authentication",
                    "incorrect_database_credentials" when neverSynchronized =>
                        "The WebDAV file is a different vault · Choose a new file name in Vault Settings",
                    "incorrect_database_credentials" or "invalid_data" => "Remote database verification failed · Check the server copy",
                    _ => error.Message
                });
                if (Current()) await UpdateProfileStatus(saved: false, verified: false, model.SyncStatus);
            });
            if (neverSynchronized && Current() && profile is { } target && firstConnectionAdvised.Add((target.Id, error.Code)))
            {
                if (error.Code == "remote_missing")
                    RunWhenIdle(() => OfferFirstUpload(request), execute: false);
                else if (error.Code == "incorrect_database_credentials")
                    model.Report("The WebDAV file is a different vault",
                        $"{Uri.UnescapeDataString(new Uri(request.Endpoint).Segments[^1])} on the server does not open with this vault's master password " +
                        "and key file, so Sparta changed neither file. To upload this vault, enter a new file name in Vault Settings > Synchronization. " +
                        "To use the server file, open it as its own vault.", InfoBarSeverity.Warning);
            }
            return transient;
        }
    }

    /// <summary>
    /// Refreshes the list after server changes without disturbing the user: selection, scroll position and group
    /// expansion are kept. While a draft or a user action is open the refresh waits until it ends.
    /// </summary>
    private async Task RefreshWorkspaceInPlace()
    {
        if (busy || model.IsEditingEntry)
        {
            workspaceRefreshPending = true;
            return;
        }
        workspaceRefreshPending = false;
        var scroller = FindScrollViewer(EntriesList);
        var offset = scroller?.VerticalOffset;
        refreshingInPlace = true;
        try
        {
            await model.Refresh(SearchBox.Text);
            RefreshNavigation();
            if (model.Detail is { } detail)
                EntriesList.SelectedItem = model.Entries.FirstOrDefault(entry => entry.Id == detail.Summary.Id);
        }
        finally { refreshingInPlace = false; }
        if (scroller is not null && offset is double previous)
        {
            EntriesList.UpdateLayout();
            scroller.ChangeView(null, Math.Min(previous, scroller.ScrollableHeight), null, disableAnimation: true);
        }
    }

    private void ResumeDeferredWorkspaceWork()
    {
        if (busy || model.IsEditingEntry || lockRequested || closing || !model.IsUnlocked) return;
        if (workspaceRefreshPending) _ = RefreshWorkspaceInPlace();
        if (serverChangedDraft is not null)
        {
            serverChangedDraft = null;
            QueueAutomaticSync(trigger: "reconnection");
        }
    }

    private static ScrollViewer? FindScrollViewer(DependencyObject root)
    {
        if (root is ScrollViewer viewer) return viewer;
        for (var index = 0; index < Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChildrenCount(root); index++)
            if (FindScrollViewer(Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChild(root, index)) is { } found)
                return found;
        return null;
    }

    private async Task SetOfflineStatus(CancellationToken token)
    {
        var state = await model.Session.InspectLocalSynchronizationAsync(endpoint, token);
        if (token.IsCancellationRequested || lockRequested || closing) return;
        var pending = state is LocalSynchronizationState.ChangesPending or LocalSynchronizationState.PublicationUncertain ||
            state == LocalSynchronizationState.Unverified && profile is { LastSaved: { } saved } &&
                (profile.LastVerified is not { } verified || saved > verified);
        var status = pending
            ? "Offline - Changes saved locally, synchronization pending"
            : "Offline - Local database available";
        if (model.SyncStatus != status) model.SetStatus(status);
    }

    private SyncRequest? SavedSyncRequest(VaultProfile saved)
    {
        if (saved.Endpoint is not { } url) return null;
        var user = saved.WebDavUser ?? "";
        if (sessionSyncCredentials is { } cached && cached.Endpoint == url && cached.UserName == user)
            return cached with { Mode = SyncMode.Intelligent };
        try
        {
            if (profileStore.ReadWebDavPassword(saved) is { } secret) return new(url, user, secret, SyncMode.Intelligent);
        }
        catch (Exception error) when (error is System.Security.Cryptography.CryptographicException or FormatException) { }
        return null;
    }

    private readonly HashSet<(Guid Profile, string Code)> firstConnectionAdvised = [];

    /// <summary>Runs a user-facing step after the current action ends (Execute ignores work while busy).</summary>
    private void RunWhenIdle(Func<Task> action, bool execute = true) => DispatcherQueue.TryEnqueue(async () =>
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while ((busy || currentScreen is not null || activeDialog is not null) && !closing && waited.Elapsed < TimeSpan.FromMinutes(10))
            await Task.Delay(200);
        if (closing) return;
        if (execute) await Execute(action);
        else await action();
    });

    /// <summary>D-095-08: the WebDAV location has no file yet. With the user's consent, upload this vault there.</summary>
    /// <remarks>Runs outside <see cref="Execute"/>: a manual synchronization applies its result only once no user action
    /// is running, so starting it from inside one would wait for itself and leave the workspace disabled.</remarks>
    private async Task OfferFirstUpload(SyncRequest request)
    {
        if (busy || lockRequested || !model.IsUnlocked || endpoint != request.Endpoint) return;
        var uri = new Uri(request.Endpoint);
        var content = Panel();
        content.Children.Add(SupportingText($"There is no {Uri.UnescapeDataString(uri.Segments[^1])} on {uri.IdnHost} yet. " +
            "Sparta can upload this vault there, check the upload twice, and then keep both copies in sync."));
        content.Children.Add(SupportingText("Sparta uploads only to an empty location. It never replaces a file that is already there."));
        if (await Show("Upload this vault to WebDAV?", content, "Upload", close: "Not now") != ContentDialogResult.Primary || lockRequested) return;
        SyncRequest? current = null;
        await Execute(async () => current = await GetSyncRequest(SyncMode.Intelligent));
        if (current is null || current.Endpoint != request.Endpoint) return;
        await UploadToEmptyLocation(current, "Vault uploaded", $"This vault is now on {uri.IdnHost} and synchronizes automatically.");
    }

    /// <summary>Publishes this vault into an empty WebDAV location as a manual synchronization (never inside Execute).</summary>
    private async Task UploadToEmptyLocation(SyncRequest request, string title, string message)
    {
        await RunRequestedSynchronization(request with { PublishToEmptyLocation = true }, "manual");
        if (model.SyncStatus is "All changes synchronized." or "Synchronized using optimistic publication." && !lockRequested)
            model.Report(title, message, InfoBarSeverity.Success);
    }

    private async Task<SyncRequest?> GetSyncRequest(SyncMode mode)
    {
        if (profile is { Endpoint: not null, ManagedVaultDirectory: null })
        {
            model.Report("Unlock this vault again to connect it", "Lock and unlock this vault once so Sparta can set up its protected local copy for WebDAV.");
            return null;
        }
        if (endpoint is { Length: > 0 } address)
        {
            if (sessionSyncCredentials is { } cached && cached.Endpoint == address && cached.UserName == sessionWebDavUser)
                return cached with { Mode = mode };
            if (profile is { } stored && stored.Endpoint == address && stored.WebDavUser == sessionWebDavUser)
            {
                try
                {
                    if (profileStore.ReadWebDavPassword(stored) is { } secret)
                    {
                        sessionSyncCredentials = new(address, sessionWebDavUser ?? "", secret, mode);
                        return sessionSyncCredentials;
                    }
                }
                catch (Exception error) when (error is System.Security.Cryptography.CryptographicException or FormatException)
                {
                    return await PromptSyncRequest(mode, "Re-enter WebDAV credentials");
                }
            }
        }
        return await PromptSyncRequest(mode, "Connect to the vault server");
    }

    private async Task<SyncRequest?> PromptSyncRequest(SyncMode mode, string title, string? actionLabel = null)
    {
        // A saved connection is shown read-only; a new one is entered as a folder plus this vault's file name.
        var saved = profile?.Endpoint is not null;
        var fixedAddress = new TextBox { Header = "WebDAV vault URL", Text = endpoint ?? "", IsReadOnly = true };
        var localName = model.Active is { } open ? Path.GetFileName(open.Path) : "vault.kdbx";
        var address = WebDavAddressFields(saved ? null : endpoint, () => localName);
        var user = new TextBox { Header = "WebDAV username", Text = sessionWebDavUser ?? "", MaxLength = 255, IsReadOnly = saved };
        var pass = new PasswordBox { Header = "WebDAV password", MaxLength = 512 };
        var remember = new CheckBox { Content = "Store the WebDAV password for this Windows user", IsChecked = false };
        var panel = Panel();
        foreach (var field in new FrameworkElement[] { saved ? fixedAddress : address.View, user, pass, remember, StoredPasswordWarning() })
            panel.Children.Add(field);
        try
        {
            while (true)
            {
                if (await Show(title, panel, actionLabel ?? (mode == SyncMode.Intelligent ? "Synchronize" : "Merge locally")) != ContentDialogResult.Primary ||
                    lockRequested || model.Active is null)
                    return null;
                if (saved || address.Validate() is null) break;
                await Show("Check the WebDAV address", address.Validate()!, close: "OK");
                if (lockRequested) return null;
            }
            var vault = model.Active;
            var resource = saved ? fixedAddress.Text.Trim() : address.Read()!.AbsoluteUri;
            var changed = endpoint != resource || sessionWebDavUser != user.Text;
            if (remember.IsChecked == true)
            {
                var savedProfile = profile ?? new(Guid.NewGuid(), ProfileName(vault), vault.Path, null, null);
                profile = profileStore.Save(savedProfile with
                {
                    Endpoint = resource, WebDavUser = user.Text,
                    LastSync = changed ? null : savedProfile.LastSync,
                    LastVerified = changed ? null : savedProfile.LastVerified,
                    LastStatus = changed ? null : savedProfile.LastStatus
                }, pass.Password);
                if (profile.ManagedVaultDirectory is null)
                {
                    model.Report("Connection settings saved", "Reopen this vault to move its encrypted local copy into managed storage before synchronization.");
                    return null;
                }
                await model.Session.UpdateManagedPolicyAsync(profile, credentialsChanged: true, shutdown.Token);
            }
            if (endpoint is null && profile?.Endpoint is null) return null;
            endpoint = resource;
            sessionWebDavUser = user.Text;
            return sessionSyncCredentials = new(resource, user.Text, pass.Password, mode);
        }
        finally { pass.Password = ""; }
    }

    private static string SyncProgressText(string stage) => stage switch
    {
        "Verifying published database" => "Verifying server copy…",
        "Comparing database entries" => "Comparing database entries…",
        "Saving encrypted local database" => "Saving encrypted local database…",
        "Checking remote stability" => "Checking remote stability…",
        "Publishing" => "Publishing…",
        "Remote changed — reconciling again" => "Remote changed — reconciling again…",
        _ => "Synchronizing…"
    };

    private static string LocalSyncText(LocalSynchronizationState state) => state switch
    {
        LocalSynchronizationState.Unconfigured => "Vault open locally",
        LocalSynchronizationState.ChangesPending => "Local changes pending synchronization",
        LocalSynchronizationState.PublicationUncertain => "Previous publication needs verification",
        LocalSynchronizationState.ReviewRequired => "Recovery needs review before publishing",
        LocalSynchronizationState.MatchesLastVerification => "Local vault matches the last verification",
        _ => "Remote state has not been verified"
    };

    private async Task RefreshLocalSyncStatus()
    {
        if (model.Active is null) return;
        try
        {
            model.SetStatus(LocalSyncText(await model.Session.InspectLocalSynchronizationAsync(endpoint, shutdown.Token)));
        }
        catch (VaultOperationException error)
        {
            model.SetStatus(error.Message);
        }
    }
}
