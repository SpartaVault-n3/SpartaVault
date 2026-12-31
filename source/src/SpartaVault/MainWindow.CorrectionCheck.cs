using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: packaged walkthrough of the 0.95 correction screens (build verification only).
public sealed partial class MainWindow
{
    private async Task<int> CheckCorrectionWorkspace(string evidence, string log)
    {
        Directory.CreateDirectory(evidence);
        var scratch = Directory.CreateTempSubdirectory("Sparta095-targeted-");
        var previousTransport = openingTransport;
        var previousPreferences = preferences;
        const string Password = "Disposable correction fixture!";
        try
        {
            VaultDiagnostics.Configure(DiagnosticLevel.Verbose, 7);
            periodicChecksSuspended = true;
            var source = Path.Combine(scratch.FullName, "managed-demo.kdbx");
            var peerPath = Path.Combine(scratch.FullName, "peer.kdbx");
            var conflicts = new List<Guid>();
            await using (var seed = new VaultSession())
            {
                var created = await seed.CreateAsync(source, "Recovery and conflict demonstration", Password);
                for (var number = 1; number <= 5; number++)
                    conflicts.Add(await seed.UpdateEntryAsync(new(null, created.RootGroup, $"Synthetic account {number}",
                        "", "", "", "Synthetic original")));
                await seed.SaveAsync();
            }
            File.Copy(source, peerPath);
            var initial = await File.ReadAllBytesAsync(source);
            var initialHash = Convert.ToHexString(SHA256.HashData(initial));
            using var server = new OpeningFixture(initial) { AllowPublication = true };
            var saved = profileStore.Save(new(Guid.NewGuid(), "Demo WebDAV vault", source,
                "https://example.test/recovery.kdbx", "fixture"), "Synthetic WebDAV credential");
            openingTransport = server;
            await OpenSavedProfile(saved, Password, null, true);
            var root = model.Active!.RootGroup;
            await WaitForOpenSync(() => server.Gets >= 1, () => $"the background open verification (GETs {server.Gets}, status {model.SyncStatus})");
            if (!model.CanEditVault || server.Gets != 1)
                throw new InvalidOperationException($"Synthetic managed fixture did not verify on open (editable {model.CanEditVault}, GETs {server.Gets}).");

            await using (var peer = new VaultSession())
            {
                await peer.OpenAsync(peerPath, Password);
                for (var index = 0; index < conflicts.Count; index++)
                {
                    var title = $"Synthetic account {index + 1}";
                    await peer.UpdateEntryAsync(new(conflicts[index], root, title, "", "", "", "Synthetic remote revision"));
                    await model.Session.UpdateEntryAsync(new(conflicts[index], root, title, "", "", "", "Synthetic local revision"));
                }
                await peer.SaveAsync();
            }
            await model.Session.CommitChangesAsync();
            server.Bytes = await File.ReadAllBytesAsync(peerPath);
            await StartManualSynchronization(SyncMode.Intelligent);
            if (model.Review is not { Reason: SyncReviewReason.CompetingChanges } || server.VaultPuts != 0)
                throw new InvalidOperationException("Five independently changed entries did not present genuine conflicts.");

            ReviewConflict(this, new RoutedEventArgs());
            await WaitFor(() => Button("Keep remote") is { IsEnabled: true }, "authenticated comparison");
            var rows = VisibleElements(ScreenHost).OfType<ListView>().Single(list => list.Items.Count == conflicts.Count);
            if (rows.SelectedIndex != 0 || Button("Apply all decisions (5 remaining)") is not { IsEnabled: false })
                throw new InvalidOperationException("The first conflict and disabled Apply state were not loaded.");
            await Capture("01-conflict-comparison");
            await ResizeWorkspaceForCheck(620);
            await WaitFor(() => Button("Keep remote") is { IsEnabled: true }, "narrow authenticated comparison");
            await Capture("02-conflict-narrow");
            await ResizeWorkspaceForCheck(1130);

            for (var index = 0; index < conflicts.Count; index++)
            {
                var expected = index;
                await WaitFor(() => rows.SelectedIndex == expected && Button("Keep remote") is { IsEnabled: true },
                    "advance to conflict " + (index + 1));
                await Click(index % 2 == 0 ? "Keep local" : "Keep remote");
            }
            await Click("Previous");
            await WaitFor(() => rows.SelectedIndex == conflicts.Count - 2 && Button("Keep local") is { IsEnabled: true },
                "revisit previous decision");
            await Click("Keep local");
            const string apply = "Apply all decisions and synchronize";
            await WaitFor(() => Button(apply) is { IsEnabled: true }, "completed conflict decisions");
            await Capture("03-conflict-decisions-complete");
            await Click(apply);
            await WaitFor(() => !busy && currentScreen is null && model.Review is null && server.VaultPuts == 1,
                "one verified batch publication");
            if (await model.Session.RevealPasswordAsync(conflicts[^2]) != "Synthetic local revision")
                throw new InvalidOperationException("The revised decision was lost during batch publication.");

            var latestHash = await model.Session.LocalEncryptedHashAsync();
            var beforePuts = server.VaultPuts;
            var beforeGets = server.Gets;
            var recovery = Execute(() => RecoveryWorkspace(initialHash));
            await WaitFor(() => Button("Restore over WebDAV") is { IsEnabled: true } && Button("Restore locally") is null,
                "recovery list and the renamed restore action");
            await Capture("04-recovery-center");
            await Click("Restore over WebDAV");
            // Decision D-095-02: restoring a WebDAV vault overwrites the server version after a typed confirmation,
            // and the current server version is first kept in Recovery as "WebDAV copy before restore".
            await WaitFor(() => activeDialog?.Title as string == "Overwrite the WebDAV version?", "overwrite confirmation");
            var overwriteDialog = (ContentDialog)activeDialog!;
            var confirmation = VisibleElements(overwriteDialog).OfType<TextBox>().Single();
            if (overwriteDialog.IsPrimaryButtonEnabled)
                throw new InvalidOperationException("The overwrite could be confirmed without typing the confirmation word.");
            confirmation.Text = "yes";
            if (overwriteDialog.IsPrimaryButtonEnabled)
                throw new InvalidOperationException("A word other than the confirmation word enabled the overwrite.");
            confirmation.Text = OverwriteConfirmationWord;
            await WaitFor(() => overwriteDialog.IsPrimaryButtonEnabled, "typed confirmation");
            await Capture("05-restore-confirmation");
            await Click("Restore and overwrite WebDAV");
            await recovery;
            // Sync pauses after the restore so it can be inspected: nothing is sent until the user selects Synchronize.
            await WaitFor(() => model.SyncStatus == RestorePausedStatus && model.CanEditVault, "paused sync after restore");
            await WaitFor(() => BackgroundSyncIdle, "restore settled");
            var pausedGets = server.Gets;
            QueueAutomaticSync(trigger: "interval");
            await Task.Delay(1500);
            await WaitFor(() => BackgroundSyncIdle, "paused automatic check");
            if (server.VaultPuts != beforePuts || server.Gets != pausedGets || model.SyncStatus != RestorePausedStatus ||
                await model.Session.LocalEncryptedHashAsync() != initialHash || !await model.Session.RestorePublicationPausedAsync())
                throw new InvalidOperationException($"Sync did not pause after the restore (gets while paused {server.Gets - pausedGets}, " +
                    $"puts {server.VaultPuts - beforePuts}, status {model.SyncStatus}).");
            if (!(await model.Session.RecoveryAsync()).Any(item => item.Hash == latestHash && item.Origin == VaultSession.RestoreServerCopyRole))
                throw new InvalidOperationException("The WebDAV version before the restore is missing from Recovery or is not labelled.");
            await Capture("06-restored-vault-sync-paused");

            var labelled = Execute(() => RecoveryWorkspace(latestHash));
            await WaitFor(() => VisibleElements(ScreenHost).OfType<TextBlock>()
                .Any(block => block.Text.Contains("WebDAV copy before restore", StringComparison.Ordinal)), "labelled WebDAV copy in Recovery");
            var listed = VisibleElements(ScreenHost).OfType<ListView>()
                .Select(view => view.ItemsSource).OfType<IEnumerable<RecoveryRow>>().Single().ToArray();
            if (listed.Length != listed.Select(row => row.Item.Hash).Distinct(StringComparer.OrdinalIgnoreCase).Count() ||
                listed.Count(row => row.Item.Hash == latestHash) != 1 ||
                listed.Single(row => row.Item.Hash == latestHash).Title != "WebDAV copy before restore")
                throw new InvalidOperationException("Recovery Center lists the same copy more than once or hides the WebDAV label.");
            await Capture("06b-webdav-copy-in-recovery");
            InvokeScreenButton("Close");
            await labelled;

            await StartManualSynchronization(SyncMode.Intelligent);
            try
            {
                await WaitFor(() => model.CanEditVault && model.Review is null && BackgroundSyncIdle &&
                    server.VaultPuts == beforePuts + 1, "Synchronize replaces the WebDAV version");
            }
            catch (InvalidOperationException timeout)
            {
                throw new InvalidOperationException($"{timeout.Message} (editable {model.CanEditVault}, review {model.Review?.Cause}, " +
                    $"idle {BackgroundSyncIdle}, gets {server.Gets - beforeGets}, puts {server.VaultPuts - beforePuts}, status {model.SyncStatus})");
            }
            var restoredValues = await Task.WhenAll(conflicts.Select(id => model.Session.RevealPasswordAsync(id)));
            var localHash = await model.Session.LocalEncryptedHashAsync();
            if (restoredValues.Any(value => value != "Synthetic original") || localHash != initialHash ||
                Convert.ToHexString(SHA256.HashData(server.Bytes)) != localHash || model.SyncStatus == RestorePausedStatus ||
                await model.Session.RestorePublicationPausedAsync())
                throw new InvalidOperationException("Synchronize did not replace the WebDAV version exactly: " +
                    string.Join(" | ", restoredValues) + $" (status {model.SyncStatus})");
            await WaitFor(() => model.StatusTitle == "WebDAV version replaced", "paused notice replaced after Synchronize");
            await Capture("06c-restore-published");

            var diagnostics = Execute(LoggingSettings);
            await WaitFor(() => VisibleElements(ScreenHost).OfType<NumberBox>().Any(box => box.Value == 7) &&
                VisibleElements(ScreenHost).OfType<TextBlock>().Any(block => block.Text.Contains("250 MB used")), "diagnostics storage controls");
            await Capture("07-diagnostics-retention");
            await Click("Back");
            await diagnostics;
            await File.AppendAllTextAsync(log, "PASS targeted 0.95 conflicts, typed overwrite restore, paused sync until Synchronize, single-listed WebDAV copy, and diagnostics.\n");
            return 0;

            Button? Button(string name)
            {
                var container = activeDialog as DependencyObject ?? ScreenHost;
                return VisibleElements(container).OfType<Button>().FirstOrDefault(button => ControlText(button) == name ||
                    button.Content is not string && Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(button) == name);
            }
            async Task Click(string name)
            {
                await WaitFor(() => Button(name) is { IsEnabled: true }, name);
                InvokeControl(Button(name)!);
            }
            async Task Capture(string name)
            {
                Shell.UpdateLayout();
                await Task.Delay(300);
                await CaptureWorkspace(Path.Combine(evidence, name + ".png"));
                await File.AppendAllTextAsync(log, name + "\n");
            }
        }
        catch (Exception error)
        {
            await File.AppendAllTextAsync(log, error + Environment.NewLine);
            return 1;
        }
        finally
        {
            StopAutomaticSync();
            openingTransport = previousTransport;
            preferences = previousPreferences;
            periodicChecksSuspended = false;
            await model.Session.DisposeAsync();
            scratch.Delete(recursive: true);
        }
    }

    private static async Task WaitFor(Func<bool> condition, string phase)
    {
        var elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.Elapsed > TimeSpan.FromSeconds(25))
                throw new InvalidOperationException("Targeted packaged check timed out at " + phase);
            await Task.Delay(15);
        }
    }
}
