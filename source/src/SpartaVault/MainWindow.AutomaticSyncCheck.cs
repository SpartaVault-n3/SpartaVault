using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: packaged check of automatic synchronization (build verification only).
public sealed partial class MainWindow
{
    private async Task CheckAutomaticSync(string folder, string password, Func<string, Task> capture)
    {
        var profilePath = Path.Combine(folder, "automatic-fixture.kdbx");
        var initialPath = Path.Combine(folder, "automatic-seed.kdbx");
        var sharedEntries = new List<Guid>();
        await using (var generator = new VaultSession())
        {
            var generated = await generator.CreateAsync(initialPath, "Automatic sync demo", password);
            for (var index = 1; index <= 4; index++)
                sharedEntries.Add(await generator.UpdateEntryAsync(new(null, generated.RootGroup,
                    $"Conflict fixture {index}", "", "", "", "Synthetic initial revision")));
            await generator.SaveAsync();
        }
        // Start the newly configured profile with only its encrypted KDBX. Preparing the seed
        // creates a historical fallback that belongs to the seed path, outside this fixture.
        var initial = await File.ReadAllBytesAsync(initialPath);
        await File.WriteAllBytesAsync(profilePath, initial);
        using var server = new OpeningFixture(initial) { AllowPublication = true };
        var beforeTransport = openingTransport;
        var beforePreferences = preferences;
        var saved = profileStore.Save(new(Guid.NewGuid(), "Automatic sync demo", profilePath,
            "https://example.test/automatic.kdbx", "test"), "synthetic WebDAV password");
        openingTransport = server;
        preferences = preferences with { AutoSyncSeconds = 2 };
        try
        {
            await OpenSavedProfile(saved, password, null, true);
            var root = model.Active!.RootGroup;
            await WaitUntil(() => BackgroundSyncIdle && server.Requests >= 1, "R3 background open verification");
            if (server.Requests != 1 || !model.CanEditVault)
                throw new InvalidOperationException("R3 unchanged opening must use one GET and enable editing.");
            var existingPeerPath = Path.Combine(folder, "automatic-peer.kdbx");
            await File.WriteAllBytesAsync(existingPeerPath, initial);
            await using var peer = new VaultSession();
            await peer.OpenAsync(existingPeerPath, password);
            var remoteFirst = await peer.UpdateEntryAsync(new(null, root, "Remote entry A", "", "", "", null));
            await peer.SaveAsync();
            var first = await File.ReadAllBytesAsync(existingPeerPath);
            var remoteSecond = await peer.UpdateEntryAsync(new(null, root, "Remote entry B", "", "", "", null));
            await peer.SaveAsync();
            var second = await File.ReadAllBytesAsync(existingPeerPath);
            server.Bytes = first;
            server.OnGet = read => { if (read == 3) server.Bytes = second; };
            server.OnPut = () =>
            {
                if (server.Gets != 4) throw new InvalidOperationException("Publication began before the repeated hash comparison.");
            };
            Guid localEntry = default;
            await Execute(async () =>
            {
                localEntry = await model.Session.UpdateEntryAsync(new(null, root, "Local confirmed entry", "", "", "", null));
                await SaveAndRefresh("Entry saved");
            });
            await WaitUntil(() => BackgroundSyncIdle && server.VaultPuts == 1 && model.CanEditVault, "R3 automatic publication");
            if (server.Gets != 6 || activeDialog is not null || profileStore.FindByVaultPath(profilePath)!.OptimisticPublication)
                throw new InvalidOperationException("R3 did not publish without a prompt or changed the disabled historical policy value.");
            foreach (var id in new[] { remoteFirst, remoteSecond, localEntry })
                if ((await model.Session.DetailsAsync(id)).Summary.Id != id)
                    throw new InvalidOperationException("R3 dropped an independent entry.");
            await capture("43-r3-automatic-publication");
            server.OnPut = null;
            server.OnGet = null;

            await peer.LockAsync();
            await File.WriteAllBytesAsync(existingPeerPath, server.Bytes);
            await peer.OpenAsync(existingPeerPath, password);
            await Execute(() => BeginEntryEditor(null));
            await WaitUntil(() => model.IsEditingEntry && VisibleElements(EntryEditorHost)
                .OfType<Microsoft.UI.Xaml.Controls.TextBox>().Any(input => (string?)input.Header == "Title"), "draft title field loaded");
            var draftTitle = VisibleElements(EntryEditorHost).OfType<Microsoft.UI.Xaml.Controls.TextBox>()
                .Single(input => (string?)input.Header == "Title");
            draftTitle.Text = "Draft kept across an unrelated peer change";
            var unrelated = await peer.UpdateEntryAsync(new(null, root, "Peer addition during draft", "", "", "", null));
            await peer.SaveAsync();
            server.Bytes = await File.ReadAllBytesAsync(existingPeerPath);
            var beforeDraftPublish = server.VaultPuts;
            var submitDraft = VisibleElements(EntryEditorHost).OfType<Microsoft.UI.Xaml.Controls.Button>()
                .Single(button => ControlText(button) == "Save Changes");
            InvokeControl(submitDraft);
            await WaitUntil(() => !model.IsEditingEntry && BackgroundSyncIdle && server.VaultPuts == beforeDraftPublish + 1 &&
                model.CanEditVault, "draft retained across peer reconciliation");
            if (activeDialog is not null || (await model.Session.SearchAsync("Draft kept across an unrelated peer change")).Count != 1 ||
                (await model.Session.DetailsAsync(unrelated)).Summary.Id != unrelated)
                throw new InvalidOperationException("The draft and unrelated peer entry did not both survive.");
            await capture("47-r3-draft-preserved");
            var activePath = model.Active!.Path;
            var activeKey = Generation(activePath);
            var hashesBefore = (await model.Session.RecoveryAsync()).Where(item => item.Store == RecoveryStore.PreviousVersions)
                .Select(item => item.Hash).ToHashSet();
            await RequestLock();
            var beforeVerifiedReopen = server.Gets;
            await OpenSavedProfile(profileStore.FindByVaultPath(profilePath)!, password, null, true);
            await WaitUntil(() => BackgroundSyncIdle && server.Gets > beforeVerifiedReopen, "R3 background verified reopening");
            var reopenedKey = Generation(activePath);
            if (server.Gets != beforeVerifiedReopen + 1 || activeKey == reopenedKey ||
                !(await model.Session.RecoveryAsync()).Where(item => item.Store == RecoveryStore.PreviousVersions)
                    .Select(item => item.Hash).ToHashSet().SetEquals(hashesBefore))
                throw new InvalidOperationException("Verified reopening did not rotate Key B without adding a routine backup.");

            var before = server.VaultPuts;
            await Execute(async () =>
            {
                await model.Session.CreateGroupAsync(root, "Committed before lock");
                await SaveAndRefresh("Group saved");
            });
            await RequestLock();
            if (server.VaultPuts != before) throw new InvalidOperationException("Lock did not stop the queued publication.");
            await OpenSavedProfile(profileStore.FindByVaultPath(profilePath)!, password, null, true);
            await WaitUntil(() => BackgroundSyncIdle && server.VaultPuts > before, "R3 background publication on opening");
            if (server.VaultPuts != before + 1 || !model.CanEditVault)
                throw new InvalidOperationException("R3 opening did not publish a previously committed local change.");
            reopenedKey = Generation(activePath);

            before = server.VaultPuts;
            await Execute(async () =>
            {
                await model.Session.CreateGroupAsync(root, "Confirmed before disconnect");
                await SaveAndRefresh("Group saved");
            });
            var offlineHash = await model.Session.LocalEncryptedHashAsync();
            server.Offline = true;
            await WaitUntil(() => model.CanEditVault && model.SyncStatus.StartsWith("Offline", StringComparison.Ordinal), "disconnect after commit");
            if (await model.Session.LocalEncryptedHashAsync() != offlineHash || server.VaultPuts != before)
                throw new InvalidOperationException("Connectivity failure changed a durable local edit.");
            await Execute(async () =>
            {
                await model.Session.CreateGroupAsync(root, "Saved during outage");
                await SaveAndRefresh("Group saved locally");
            });
            offlineHash = await model.Session.LocalEncryptedHashAsync();
            if (server.VaultPuts != before) throw new InvalidOperationException("A local save attempted to publish while offline.");
            await capture("40-r3-offline-local-save");
            server.Offline = false;
            await WaitUntil(() => BackgroundSyncIdle && model.CanEditVault && server.VaultPuts == before + 1, "R3 reconnection");
            if (await model.Session.LocalEncryptedHashAsync() != offlineHash)
                throw new InvalidOperationException("Reconnection replaced verified locally committed bytes.");
            await capture("39-r3-reconnection");
            await peer.LockAsync();
            await File.WriteAllBytesAsync(existingPeerPath, server.Bytes);
            await peer.OpenAsync(existingPeerPath, password);
            var conflicts = new[] { localEntry }.Concat(sharedEntries).ToArray();
            for (var index = 0; index < conflicts.Length; index++)
                await peer.UpdateEntryAsync(new(conflicts[index], root, $"Conflict fixture {index}", "", "", "", "Synthetic peer revision"));
            await peer.SaveAsync();
            server.Bytes = await File.ReadAllBytesAsync(existingPeerPath);
            before = server.VaultPuts;
            await Execute(async () =>
            {
                for (var index = 0; index < conflicts.Length; index++)
                    await model.Session.UpdateEntryAsync(new(conflicts[index], root, $"Conflict fixture {index}", "", "", "", "Synthetic local revision"));
                await SaveAndRefresh("Entries saved");
            });
            await WaitUntil(() => BackgroundSyncIdle && model.Review?.Reason == SyncReviewReason.CompetingChanges, "R3 targeted conflict");
            // Since ab1d826 the local vault stays available during a review; the conflict itself is never published.
            if (server.VaultPuts != before ||
                (await model.Session.InspectConflictAsync(model.Review!)).Count(entry => entry.CanChooseRemote) != 5)
                throw new InvalidOperationException($"R3 did not preserve five reviewable conflicts without publication (editable {model.CanEditVault}, " +
                    $"puts {server.VaultPuts - before}, reviewable {(await model.Session.InspectConflictAsync(model.Review!)).Count(entry => entry.CanChooseRemote)}).");
            var conflictHash = await model.Session.LocalEncryptedHashAsync();
            async Task OpenConflictReview()
            {
                ReviewConflict(this, new Microsoft.UI.Xaml.RoutedEventArgs());
                await WaitUntil(() => currentScreen is not null &&
                    Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(ScreenHost) == "Synchronization conflict review", "R3 conflict workspace");
                await WaitUntil(() => ConflictButton("Keep remote").IsEnabled, "side-by-side revisions");
            }
            Microsoft.UI.Xaml.Controls.Button ConflictButton(string name) => VisibleElements(ScreenHost)
                .OfType<Microsoft.UI.Xaml.Controls.Button>().Single(button => ControlText(button) == name);
            await OpenConflictReview();
            var toggle = VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.CheckBox>()
                .Single(box => ControlText(box) == "Show differences only");
            if (toggle.IsChecked != true || ConflictButton("Apply all decisions (5 remaining)").IsEnabled)
                throw new InvalidOperationException("Conflict comparison defaults or Apply state were incorrect.");
            toggle.IsChecked = false;
            await WaitUntil(() => VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.TextBlock>()
                .Any(block => block.Text == "Title · Identical"), "identical fields visible after filter change");
            toggle.IsChecked = true;
            await capture("44-r3-entry-conflict");
            var rows = VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.ListView>()
                .Single(list => list.Items.OfType<Microsoft.UI.Xaml.Controls.ListViewItem>().Any(item => item.Tag is ConflictEntry));
            var selected = (Microsoft.UI.Xaml.Controls.ListViewItem)rows.SelectedItem;
            InvokeControl(ConflictButton("Keep local"));
            await WaitUntil(() => rows.SelectedIndex == 1 &&
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetItemStatus(selected) == "Keep local",
                "checked row announces its choice and advances to the next pending entry");
            await capture("49-r3-conflict-progress");
            InvokeControl(ConflictButton("Cancel"));
            await WaitUntil(() => !busy && currentScreen is null, "cancelled conflict batch");
            if (server.VaultPuts != before || await model.Session.LocalEncryptedHashAsync() != conflictHash)
                throw new InvalidOperationException("Cancelling conflict review changed the active database or server.");
            Microsoft.UI.Xaml.Controls.ListView CurrentConflictRows() =>
                VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.ListView>().Single(list =>
                    list.Items.OfType<Microsoft.UI.Xaml.Controls.ListViewItem>().Any(item => item.Tag is ConflictEntry));
            const string ApplyDecisions = "Apply all decisions and synchronize";
            bool ApplyEnabled() => VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.Button>()
                .Any(button => ControlText(button) == ApplyDecisions && button.IsEnabled);

            async Task<Dictionary<Guid, bool>> ReviewAll()
            {
                var choices = new Dictionary<Guid, bool>();
                var current = CurrentConflictRows();
                for (var index = 0; index < conflicts.Length; index++)
                {
                    await WaitUntil(() => current.SelectedIndex == index && ConflictButton("Keep remote").IsEnabled,
                        "loaded next pending conflict");
                    var entry = (ConflictEntry)((Microsoft.UI.Xaml.Controls.ListViewItem)current.SelectedItem).Tag;
                    var keepRemote = index % 2 == 0;
                    choices.Add(entry.Id, keepRemote);
                    InvokeControl(ConflictButton(keepRemote ? "Keep remote" : "Keep local"));
                }
                await WaitUntil(ApplyEnabled, "all decisions marked");
                return choices;
            }

            await OpenConflictReview();
            _ = await ReviewAll();
            InvokeControl(ConflictButton("Cancel"));
            await WaitUntil(() => !busy && currentScreen is null, "cancel after all decisions");
            if (server.VaultPuts != before || await model.Session.LocalEncryptedHashAsync() != conflictHash)
                throw new InvalidOperationException("Cancelling all decisions changed the active database or server.");

            await OpenConflictReview();
            var independent = await peer.UpdateEntryAsync(new(null, root, "Peer addition during review", "", "", "", null));
            await peer.SaveAsync();
            server.Bytes = await File.ReadAllBytesAsync(existingPeerPath);
            var selectedDecisions = await ReviewAll();
            var conflictRows = CurrentConflictRows();
            InvokeControl(ConflictButton("Previous"));
            await WaitUntil(() => conflictRows.SelectedIndex == conflicts.Length - 2 &&
                ConflictButton("Keep remote").IsEnabled, "revisit an already reviewed entry");
            var revised = (ConflictEntry)((Microsoft.UI.Xaml.Controls.ListViewItem)conflictRows.SelectedItem).Tag;
            selectedDecisions[revised.Id] = !selectedDecisions[revised.Id];
            InvokeControl(ConflictButton(selectedDecisions[revised.Id] ? "Keep remote" : "Keep local"));
            if (server.VaultPuts != before || await model.Session.LocalEncryptedHashAsync() != conflictHash)
                throw new InvalidOperationException("Selecting conflict decisions changed encrypted bytes before Apply.");
            server.Offline = true;
            InvokeControl(ConflictButton(ApplyDecisions));
            await WaitUntil(() => ApplyEnabled() && VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.InfoBar>()
                .Any(bar => bar.IsOpen && bar.Message.Contains("could not be reached", StringComparison.Ordinal)),
                "offline Apply retains the decisions and reports the failure");
            if (server.VaultPuts != before || await model.Session.LocalEncryptedHashAsync() != conflictHash)
                throw new InvalidOperationException("Offline Apply partially committed the decisions.");
            server.Offline = false;

            var changedConflict = selectedDecisions.Keys.First();
            var changedEntry = await peer.DetailsAsync(changedConflict);
            await peer.UpdateEntryAsync(new(changedConflict, root, changedEntry.Summary.Title, "", "", "", "Synthetic later peer revision"));
            await peer.SaveAsync();
            server.Bytes = await File.ReadAllBytesAsync(existingPeerPath);
            InvokeControl(ConflictButton(ApplyDecisions));
            await WaitUntil(() => currentScreen is not null &&
                VisibleElements(ScreenHost).OfType<Microsoft.UI.Xaml.Controls.TextBlock>()
                    .Any(block => block.Text == "4 of 5 reviewed · 1 pending"),
                "fresh review carries four decisions and asks again for only the changed entry");
            await WaitUntil(() => ConflictButton("Keep remote").IsEnabled, "changed revision comparison");
            var newSelection = (ConflictEntry)((Microsoft.UI.Xaml.Controls.ListViewItem)CurrentConflictRows().SelectedItem).Tag;
            if (newSelection.Id != changedConflict || server.VaultPuts != before ||
                await model.Session.LocalEncryptedHashAsync() != conflictHash)
                throw new InvalidOperationException("Fresh review lost decision identity or performed a partial commit.");
            await capture("50-r3-conflict-revalidated");
            selectedDecisions[changedConflict] = true;
            InvokeControl(ConflictButton("Keep remote"));
            await WaitUntil(ApplyEnabled, "fresh decisions marked");
            InvokeControl(ConflictButton(ApplyDecisions));
            await WaitUntil(() => !busy && currentScreen is null, "verified conflict batch");
            // Apply commits the decisions locally; the queued sync then publishes them once with verified read-backs.
            await WaitUntil(() => BackgroundSyncIdle && server.VaultPuts > before, "conflict batch publication");
            foreach (var (id, useRemote) in selectedDecisions)
                if (await model.Session.RevealPasswordAsync(id) != (id == changedConflict ? "Synthetic later peer revision" :
                        useRemote ? "Synthetic peer revision" : "Synthetic local revision"))
                    throw new InvalidOperationException("R3 did not retain a selected revision.");
            if (server.VaultPuts != before + 1 || !model.CanEditVault || model.Review is not null ||
                (await model.Session.DetailsAsync(independent)).Summary.Id != independent || Generation(activePath) != reopenedKey)
                throw new InvalidOperationException($"R3 did not revalidate the batch, retain an independent peer addition and publish once " +
                    $"(puts {server.VaultPuts - before}, editable {model.CanEditVault}, review {model.Review?.Cause}, " +
                    $"independent {(await model.Session.SearchAsync("")).Any(item => item.Id == independent)}, key rotated {Generation(activePath) != reopenedKey}).");

            await peer.LockAsync();
            await File.WriteAllBytesAsync(existingPeerPath, server.Bytes);
            await peer.OpenAsync(existingPeerPath, password);
            var stream = new List<byte[]>();
            var incoming = new List<Guid>();
            for (var index = 0; index < 6; index++)
            {
                incoming.Add(await peer.UpdateEntryAsync(new(null, root, $"Successive peer entry {index}", "", "", "", null)));
                await peer.SaveAsync();
                stream.Add(await File.ReadAllBytesAsync(existingPeerPath));
            }
            var firstChangingRead = server.Gets + 1;
            server.OnGet = read =>
            {
                if (read >= firstChangingRead) server.Bytes = stream[Math.Min(read - firstChangingRead, stream.Count - 1)];
            };
            before = server.VaultPuts;
            await Execute(async () =>
            {
                await model.Session.CreateGroupAsync(root, "Edit during remote activity");
                await SaveAndRefresh("Group saved");
            });
            // Since 5a05834 the five-iteration bound reports RemoteChanged and schedules a retry.
            await WaitUntil(() => !busy && model.CanEditVault && BackgroundSyncIdle &&
                model.SyncStatus == "Server changed - Synchronization will retry",
                "R3 five-iteration bound keeps the verified local vault editable");
            StopAutomaticSync();
            server.OnGet = null;
            if (server.Gets != firstChangingRead + 5 || server.VaultPuts != before)
                throw new InvalidOperationException("A repeatedly changing peer did not stop after six reads with no PUT.");
            foreach (var id in incoming.Take(5))
                if ((await model.Session.DetailsAsync(id)).Summary.Id != id)
                    throw new InvalidOperationException("The retry bound lost an already validated peer revision.");
            var versions = (await model.Session.RecoveryAsync()).Where(item => item.Store == RecoveryStore.PreviousVersions).ToArray();
            var liveHash = await model.Session.LocalEncryptedHashAsync();
            if (versions.Length != 5 || versions.Select(item => item.Hash).Distinct().Count() != 5 ||
                versions.Any(item => item.Hash == liveHash) ||
                Generation(activePath) != reopenedKey)
                throw new InvalidOperationException("Routine iterations did not retain exactly five distinct previous versions under the existing generation.");
            await capture("45-r3-bounded-remote-changes");
            await StartManualSynchronization(SyncMode.Intelligent);
            if (!model.CanEditVault || server.VaultPuts != before + 1)
                throw new InvalidOperationException("Stable peer did not resume publication after the bound.");

            before = server.VaultPuts;
            server.OnPut = () => server.Offline = true;
            await Execute(async () =>
            {
                await model.Session.CreateGroupAsync(root, "Verified after uncertain publication");
                await SaveAndRefresh("Group saved");
            });
            await WaitUntil(() => !busy && model.CanEditVault && server.VaultPuts == before + 1 &&
                model.SyncStatus.StartsWith("Offline", StringComparison.Ordinal), "readback interrupted with saved changes");
            server.OnPut = null;
            server.Offline = false;
            await WaitUntil(() => BackgroundSyncIdle && model.CanEditVault, "R3 interrupted publication verification");
            if (server.VaultPuts != before + 1)
                throw new InvalidOperationException("The interrupted publication was sent again.");
            await capture("46-r3-interrupted-publication-recovered");
            var inventory = Path.GetDirectoryName(activePath)!;
            if (Directory.EnumerateFiles(Path.Combine(inventory, "sync-state"), "*.kdbx", SearchOption.AllDirectories).Any() ||
                Directory.EnumerateFiles(inventory, "*.kdbx").Count() != 1)
                throw new InvalidOperationException("Routine managed R3 work created a duplicate active fallback or a baseline KDBX.");

            server.Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
            var sync = StartManualSynchronization(SyncMode.Intelligent);
            await server.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(8));
            await RequestLock();
            await sync;
            await WaitUntil(() => model.Active is null, "lock cancels in-flight synchronization");
        }
        finally
        {
            StopAutomaticSync();
            openingTransport = beforeTransport;
            preferences = beforePreferences;
        }

        static Guid Generation(string path)
        {
            var bytes = File.ReadAllBytes(path);
            if (!bytes.AsSpan(0, 4).SequenceEqual("SVE!"u8))
                throw new InvalidOperationException("Managed local copy did not contain an authenticated envelope.");
            return new Guid(bytes.AsSpan(8, 16));
        }

        static async Task WaitUntil(Func<bool> condition, string phase)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try { while (!condition()) await Task.Delay(50, deadline.Token); }
            catch (OperationCanceledException) { throw new InvalidOperationException("R3 packaged check did not reach " + phase); }
        }
    }
}
