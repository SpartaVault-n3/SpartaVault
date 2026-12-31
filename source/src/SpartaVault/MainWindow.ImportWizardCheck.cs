using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.7): the packaged check of the 1Password import wizard as the menu runs it (Execute, so the app is
// busy while the screen is open). The 1.1.6 check called ImportIntoAsync directly and missed that "Add to the open vault"
// never appeared. Synthetic 1PUX in the check's disposable folder; no file picker.
public sealed partial class MainWindow
{
    private static string WriteSyntheticPux(string folder)
    {
        var pux = Path.Combine(folder, "synthetic-wizard-" + Guid.NewGuid().ToString("N") + ".1pux");
        using var zip = System.IO.Compression.ZipFile.Open(pux, System.IO.Compression.ZipArchiveMode.Create);
        void Put(string name, string text)
        {
            using var stream = zip.CreateEntry(name).Open();
            stream.Write(System.Text.Encoding.UTF8.GetBytes(text));
        }
        Put("export.attributes", "{\"version\":3}");
        Put("export.data", "{\"accounts\":[{\"attrs\":{\"accountName\":\"Synthetic account\"},\"vaults\":[" +
            "{\"attrs\":{\"name\":\"Synthetic wizard\"},\"items\":[{\"overview\":{\"title\":\"Synthetic wizard login\"},\"details\":{}}," +
            "{\"overview\":{\"title\":\"Synthetic wizard login\"},\"details\":{}}]}]}]}");
        return pux;
    }

    /// <summary>Opens the import wizard through Execute and reports whether "Add to the open vault" is visible and
    /// selected; <paramref name="import"/> submits it, otherwise the screen is left with Back.</summary>
    private async Task<(bool Visible, bool Selected)> RunImportWizard(string folder, bool import)
    {
        var pux = WriteSyntheticPux(folder);
        try
        {
            checkImportSource = pux;
            var running = Execute(ImportOnePassword);
            await WaitFor(() => currentScreen is not null && AutomationProperties.GetName(ScreenHost) == "Import from 1Password", "import wizard");
            var add = VisibleElements(ScreenHost).OfType<RadioButton>()
                .FirstOrDefault(radio => radio.Content is string text && text.StartsWith("Add to the open vault", StringComparison.Ordinal));
            var state = (add is not null, add?.IsChecked == true);
            if (import && state.Item1 && state.Item2)
            {
                InvokeScreenButton("Import");
                await WaitFor(() => activeDialog?.Title as string == "1Password import" &&
                    VisibleElements(activeDialog).OfType<Button>().Any(button => button.Name == "CloseButton"), "import report");
                InvokeControl(VisibleElements(activeDialog!).OfType<Button>().First(button => button.Name == "CloseButton"));
            }
            else InvokeScreenButton("Back");
            await running;
            await WaitFor(() => !busy && activeDialog is null && currentScreen is null, "import wizard closed");
            return state;
        }
        finally { checkImportSource = null; File.Delete(pux); }
    }

    // Locked: called while no vault is unlocked.
    private async Task<bool> CheckImportWizardLocked117(string folder, string log)
    {
        var (visible, _) = await RunImportWizard(folder, import: false);
        await File.AppendAllTextAsync(log, $"v117_import_wizard_locked add_option_shown={visible}\n");
        return !model.IsUnlocked && !visible;
    }

    // Read-only and editable: called with the check's synthetic vault unlocked and saved.
    private async Task<bool> CheckImportWizard117(string log)
    {
        var folder = Path.GetDirectoryName(model.Active!.Path)!;
        // Read-only: the vault cannot be changed (as when the server copy may not be modified).
        model.SetRemoteWritable(false);
        bool readOnlyShown;
        try { (readOnlyShown, _) = await RunImportWizard(folder, import: false); }
        finally { model.SetRemoteWritable(await model.Session.CanModifyAsync(shutdown.Token)); }

        var before = (await model.Session.SearchAsync("Synthetic wizard login", null, shutdown.Token)).Count;
        var (shown, selected) = await RunImportWizard(folder, import: true);
        var after = await model.Session.SearchAsync("Synthetic wizard login", null, shutdown.Token);
        var imported = after.Count == before + 2 && after.Count(entry => entry.Title == "Synthetic wizard login (Imported Duplicate)") == 1 &&
            after.All(entry => VaultSession.SplitTags(entry.Tags).Contains("imported")) &&
            (await model.Session.RecoveryAsync(shutdown.Token)).Any(copy => copy.Origin == VaultSession.ImportSnapshotRole) &&
            model.CanEditVault && !busy;
        await File.AppendAllTextAsync(log, $"v117_import_wizard read_only_add_shown={readOnlyShown} editable_add_shown={shown} " +
            $"editable_add_selected={selected} imported={imported}\n");
        return !readOnlyShown && shown && selected && imported;
    }
}
