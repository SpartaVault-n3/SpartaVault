using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.1.9: the group menu's Export to new vault and Import vault here, with synthetic vaults. Every run opens
// the export screen and checks its summary and what holds it back. The rest (both copies, changes on the way, locking)
// derives several vault keys and does not fit the build's workflow deadline (issue #11): it runs with --group-copy
// (tests/Test-GroupCopyUi119.ps1) and in the walkthrough.
public sealed partial class MainWindow
{
    private async Task<bool> CheckGroupCopy119(string log)
    {
        const string password = "Synthetic UI fixture!", other = "Synthetic other vault 119!";
        var vaultPath = model.Active!.Path;
        var folder = Path.Combine(Path.GetDirectoryName(vaultPath)!, "copy119");
        Directory.CreateDirectory(folder);
        var results = new List<string>();
        var ok = true;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        void Record(string name, bool passed)
        {
            results.Add($"{name}={passed}");
            ok &= passed;
        }
        Button DialogButton(string name) => VisibleElements(activeDialog!).OfType<Button>().First(button => button.Name == name);
        Task WaitDialog(string title) => WaitFor(() => activeDialog?.Title as string == title &&
            VisibleElements(activeDialog).OfType<Button>().Any(button => button.Name is "CloseButton" or "PrimaryButton"), title);
        Task WaitScreen(string title) => WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == title, title);
        bool Shows(DependencyObject root, string text) => VisibleElements(root).OfType<TextBlock>().Any(block => block.Text.Contains(text, StringComparison.Ordinal)) ||
            VisibleElements(root).OfType<InfoBar>().Any(bar => bar.IsOpen && (bar.Title + " " + bar.Message).Contains(text, StringComparison.Ordinal));
        PasswordBox Secret(string header) => VisibleElements(ScreenHost).OfType<PasswordBox>().Single(box => (string?)box.Header == header);
        async Task Picture(string name)
        {
            var args = Environment.GetCommandLineArgs();
            var at = Array.IndexOf(args, "--release-ux");
            if (at < 0 || at + 1 >= args.Length || !Path.IsPathFullyQualified(args[at + 1])) return;
            Directory.CreateDirectory(args[at + 1]);
            foreach (var theme in new[] { ElementTheme.Dark, ElementTheme.Light })
            {
                Shell.RequestedTheme = theme;
                Shell.UpdateLayout();
                await Task.Delay(300);
                await CaptureWorkspace(Path.Combine(args[at + 1], $"copy119-{name}-{theme}.png"));
            }
        }

        var known = profileStore.List().Select(item => item.Id).ToHashSet();
        try
        {
            var session = model.Session;
            var root = model.Active.RootGroup;
            var group = await session.CreateSubgroupAsync(root, "Synthetic 119 group", shutdown.Token);
            var kept = await session.UpdateEntryAsync(new(null, group, "Synthetic 119 kept", "kept-user", "https://kept.example.test/", "", "kept secret 119"), shutdown.Token);
            await session.UpdateCustomFieldAsync(kept, "KPEX_PASSKEY_USERNAME", "synthetic", false, shutdown.Token);
            await session.UpdateCustomFieldAsync(kept, "Reference", "{REF:P@T:Synthetic}", false, shutdown.Token);
            await SaveAndRefresh("Saved");

            // Export: the summary, what holds it back, and two changes of the group on the way.
            async Task Rename(string user)
            {
                await session.UpdateEntryAsync(new(kept, group, "Synthetic 119 kept", user, "https://kept.example.test/", "", null), shutdown.Token);
                await session.CommitChangesAsync(cancellationToken: shutdown.Token);
            }
            var keyFile = Path.Combine(folder, "synthetic-119.key");
            await File.WriteAllBytesAsync(keyFile, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var occupied = Path.Combine(folder, "Occupied.kdbx");
            await File.WriteAllTextAsync(occupied, "synthetic existing file");
            var asked = 0;
            checkGroupExport = (folder, keyFile, async () =>
            {
                if (asked++ == 0) await Rename("changed after confirming");
                return await session.VerifyCredentialsAsync(password, null, true, token: shutdown.Token);
            });
            var before = await session.GroupDetailsAsync(group, shutdown.Token);
            var exporting = Execute(() => ExportGroupToVault(before));
            await WaitScreen("Export to new vault");
            Shell.UpdateLayout();
            var boxes = VisibleElements(ScreenHost).OfType<CheckBox>().ToArray();
            Record("export_summary", Shows(ScreenHost, "will be copied.") && Shows(ScreenHost, "The entries also stay in") && Shows(ScreenHost, "has not verified that a copied passkey") &&
                Shows(ScreenHost, "Some references point outside the copy") && Shows(ScreenHost, "keeps at most") &&
                Shows(ScreenHost, "Older sensitive information"));
            Record("export_archived_hidden", !boxes.Any(box => ControlText(box)?.StartsWith("Include ", StringComparison.Ordinal) == true));
            Record("export_focus", FocusManager.GetFocusedElement(Shell.XamlRoot) is TextBox { Header: "Vault name", Text: "Synthetic 119 group" });
            await Picture("export");
            InvokeScreenButton("Export");
            await Task.Delay(100);
            var heldBack = currentScreen is not null && Shows(ScreenHost, "Enter matching master passwords.");
            Secret("Master password for the new vault").Password = Secret("Confirm master password").Password = other;
            var name = VisibleElements(ScreenHost).OfType<TextBox>().Single(box => (string?)box.Header == "Vault name");
            name.Text = "Occupied";
            InvokeScreenButton("Export");
            await Task.Delay(100);
            Record("export_held_back", heldBack && asked == 0 && currentScreen is not null && Shows(ScreenHost, "is never replaced") && File.ReadAllText(occupied) == "synthetic existing file");
            if (!Environment.GetCommandLineArgs().Any(argument => argument is "--group-copy" or "--release-ux"))
            {
                InvokeScreenButton("Back");
                await exporting;
                await WaitFor(() => !busy && currentScreen is null, "export cancelled");
                Record("export_cancelled", asked == 0 && Directory.GetFiles(folder, "*.kdbx").Length == 1);
                return ok;
            }
            name.Text = "Exported 119";
            await Rename("changed while open");
            InvokeScreenButton("Export");
            await WaitFor(() => Shows(ScreenHost, "The content changed."), "changed summary in the screen");
            Record("export_change_while_open", currentScreen is not null && asked == 0);
            InvokeScreenButton("Export");
            await WaitDialog("The content changed");
            var exported = Path.Combine(folder, "Exported 119.kdbx");
            Record("export_change_after_confirming", asked == 1 && !File.Exists(exported));
            InvokeControl(DialogButton("PrimaryButton"));
            await WaitDialog("Export to new vault");
            var told = Shows(activeDialog!, "The entries are still in");
            await Picture("exported");
            InvokeControl(DialogButton("CloseButton"));
            await exporting;
            await WaitFor(() => !busy && activeDialog is null && currentScreen is null, "export closed");
            var remembered = profileStore.List().SingleOrDefault(item => item.VaultPath == exported);
            await using (var check = new VaultSession())
            {
                await check.OpenAsync(exported, other, keyFile, cancellationToken: shutdown.Token);
                var copied = await check.SearchAsync("", null, shutdown.Token);
                Record("export_written", told && remembered is { UsesKeyFile: true, KeyFilePath: null } && copied.Count == 1 && copied[0].Id != kept &&
                    copied[0].UserName == "changed after confirming" && await check.RevealPasswordAsync(copied[0].Id, shutdown.Token) == "kept secret 119" &&
                    model.Active?.Path == vaultPath && (await session.DetailsAsync(kept, shutdown.Token)).Summary.Title == "Synthetic 119 kept");
            }

            // Import: a wrong password stays in the screen, then one new group and a possible duplicate.
            var source = Path.Combine(folder, "Source 119.kdbx");
            await using (var writer = new VaultSession())
            {
                var top = (await writer.CreateAsync(source, "Source 119", other, cancellationToken: shutdown.Token)).RootGroup;
                await writer.UpdateEntryAsync(new(null, top, "Synthetic 119 kept", "changed after confirming", "https://kept.example.test/", "", "source secret"), shutdown.Token);
                await writer.UpdateEntryAsync(new(null, top, "Synthetic 119 new", "", "", "", "source secret"), shutdown.Token);
                var old = await writer.UpdateEntryAsync(new(null, top, "Synthetic 119 archived", "", "", "", "source secret"), shutdown.Token);
                await writer.CommitChangesAsync(cancellationToken: shutdown.Token);
                await writer.ArchiveEntryAsync(old, shutdown.Token);
                await writer.CommitChangesAsync(cancellationToken: shutdown.Token);
            }
            var sourceBytes = await File.ReadAllBytesAsync(source);
            async Task Unlock(string secret)
            {
                await WaitScreen("Unlock Vault");
                VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = secret;
                InvokeScreenButton("Unlock");
            }
            checkVaultSource = source;
            var destination = await session.GroupDetailsAsync(group, shutdown.Token);
            var importing = Execute(() => ImportVaultHere(destination));
            await Unlock("wrong password");
            await WaitFor(() => Shows(ScreenHost, "Vault unlock failed"), "refused password");
            await Unlock(other);
            await WaitScreen("Import vault here");
            var include = VisibleElements(ScreenHost).OfType<CheckBox>().Single(box => ControlText(box) == "Include 1 archived entry");
            var leftOut = include.IsChecked == false && Shows(ScreenHost, "2 entries and 0 subgroups will be copied.") && Shows(ScreenHost, "1 archived entry (not selected)");
            include.IsChecked = true;
            await WaitFor(() => Shows(ScreenHost, "3 entries and 1 subgroup will be copied."), "summary with archived entries");
            include.IsChecked = false;
            await WaitFor(() => Shows(ScreenHost, "2 entries and 0 subgroups will be copied."), "summary without archived entries");
            Record("import_summary", leftOut && Shows(ScreenHost, "Possible duplicates") &&
                Shows(ScreenHost, "New group “Source 119” in Synthetic 119 group"));
            await Picture("import");
            BeginSessionLockRefusal119();
            await Picture("session-lock-warning");
            Record("session_lock_over_screen", EndSessionLockRefusal119());
            InvokeScreenButton("Import");
            await WaitDialog("Import vault here");
            await Picture("imported");
            InvokeControl(DialogButton("CloseButton"));
            await importing;
            await WaitFor(() => !busy && activeDialog is null && currentScreen is null, "import closed");
            var sourceAfter = await File.ReadAllBytesAsync(source);
            var added = model.Groups.SingleOrDefault(item => item.Name == "Source 119" && item.ParentId == group);
            Record("import_added", added is not null && (await session.SearchAsync("", added.Id, shutdown.Token)).Count == 2 && model.DuplicateReview is { Pending.Count: 1 } &&
                sourceBytes.AsSpan().SequenceEqual(sourceAfter) && !profileStore.List().Any(item => item.VaultPath == source));
            model.SetDuplicateReview(null);

            // Locking while each screen is open closes it; nothing is written and the imported vault is closed.
            var stored = profileStore.List().FirstOrDefault(item => item.VaultPath == vaultPath) ??
                profileStore.Save(new VaultProfile(Guid.NewGuid(), "Synthetic 119", vaultPath, null, null));
            var file = await File.ReadAllBytesAsync(vaultPath);
            checkVaultSource = source;
            importing = Execute(() => ImportVaultHere(destination));
            await Unlock(other);
            await WaitScreen("Import vault here");
            await RequestLock();
            await importing;
            await WaitFor(() => !busy && !model.IsUnlocked && currentScreen is null, "locked during the import screen");
            var fileAfter = await File.ReadAllBytesAsync(vaultPath);
            Record("lock_import_screen", file.AsSpan().SequenceEqual(fileAfter));
            await OpenSavedProfile(stored, password, null, true);
            try { await session.VaultImportSummaryAsync(group, false, shutdown.Token); Record("lock_closes_source", false); }
            catch (VaultOperationException error) { Record("lock_closes_source", error.Code == "import_source_closed"); }
            var filesBefore = Directory.GetFiles(folder).Order().ToArray();
            checkGroupExport = (folder, keyFile, () => Task.FromResult(true));
            exporting = Execute(() => ExportGroupToVault(destination));
            await WaitScreen("Export to new vault");
            await RequestLock();
            await exporting;
            await WaitFor(() => !busy && !model.IsUnlocked && currentScreen is null, "locked during the export screen");
            Record("lock_export_screen", Directory.GetFiles(folder).Order().SequenceEqual(filesBefore));
            await OpenSavedProfile(stored, password, null, true);
            await CheckSessionLock119(stored, password, Record);
            Record("reopened", model.IsUnlocked && model.CanEditVault);
            return ok;
        }
        catch (Exception error)
        {
            await File.AppendAllTextAsync(log, $"v119_copy_failed {error.GetType().Name} {error.Message}\n");
            return false;
        }
        finally
        {
            await File.AppendAllTextAsync(log, "v119_copy_" + string.Join(" ", results) + $" ms={clock.ElapsedMilliseconds}\n");
            foreach (var item in profileStore.List().Where(item => !known.Contains(item.Id)).ToArray()) profileStore.Remove(item.Id);
            Directory.Delete(folder, recursive: true);
        }
    }
}
