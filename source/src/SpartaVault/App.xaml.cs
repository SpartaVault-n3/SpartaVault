using Microsoft.UI.Xaml;

namespace SpartaVault;

/// <summary>The WinUI application: starts the app and opens the main window.</summary>
public partial class App : Application
{
    private MainWindow? window;

    public App() => InitializeComponent();

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // Build verification only: after the build stopped a check process, remove the resources in that run's ownership
        // ledger, without opening a window. Repeating it is harmless. The result goes to the run's folder.
        var arguments = Environment.GetCommandLineArgs();
        if (arguments is [_, "--discard-check-residue", var runText])
        {
            var code = 1;
            if (Guid.TryParseExact(runText, "N", out var run) && run != Guid.Empty && Directory.Exists(MainWindow.CheckRunFolder(run)))
            {
                string result;
                try
                {
                    result = MainWindow.DiscardCheckResidue(run);
                    code = result.Contains(" refused=0 failed=0 ", StringComparison.Ordinal) ? 0 : 1;
                }
                catch (Exception error) { result = "check_residue_failed " + error.GetType().Name; }
                File.AppendAllText(Path.Combine(MainWindow.CheckRunFolder(run), "cleanup.log"), result + Environment.NewLine);
            }
            Environment.Exit(code);
            return;
        }
        var verification = Environment.GetCommandLineArgs().Contains("--ui-check", StringComparer.Ordinal);
        try
        {
            window = new MainWindow();
            window.Activate();
            if (verification)
                window.QueuePackagedWorkspaceCheck();
        }
        catch (Exception error) when (verification)
        {
            var log = Path.Combine(Path.GetTempPath(), $"Sparta080-ui-{Environment.ProcessId}.log");
            File.AppendAllText(log, $"Synthetic workspace startup failed{Environment.NewLine}{error}{Environment.NewLine}");
            Environment.Exit(1);
        }
    }
}
