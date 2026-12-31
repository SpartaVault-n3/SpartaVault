using System.Runtime.InteropServices;
using Sparta.Core;

namespace SpartaVault;

// Packaged walkthroughs create synthetic managed vaults, which put envelope keys in Windows Credential Manager and
// folders under %LOCALAPPDATA%\SpartaVault080. Left behind, they grew to hundreds of credentials until writes failed.
// Ownership is explicit: before Sparta creates such a folder or credential in a check process, the check records it in
// its run's write-ahead ledger (SyntheticResourceLedger), and cleanup removes only ledger entries. A resource another
// Sparta instance creates during the run is never in the ledger, so it is never removed, even before its profile is
// saved. The same cleanup runs at the normal end, at the in-application deadline, and from the build after a forced
// stop (--discard-check-residue), and it is safe to repeat.
public sealed partial class MainWindow
{
    private const string LedgerName = "ownership.ledger";

    /// <summary>The run identifier from --check-run, or a new one; the build passes one so it can find the run's files.</summary>
    internal static Guid CheckRunId { get; } = ParseCheckRun() ?? Guid.NewGuid();

    internal static string CheckRunFolder(Guid run) => Path.Combine(Path.GetTempPath(), "SpartaVault-check-" + run.ToString("N"));

    private static Guid? ParseCheckRun()
    {
        var args = Environment.GetCommandLineArgs();
        var index = Array.IndexOf(args, "--check-run");
        return index > 0 && index + 1 < args.Length && Guid.TryParseExact(args[index + 1], "N", out var run) && run != Guid.Empty
            ? run : null;
    }

    /// <summary>
    /// Starts the run's ledger and records every managed folder and credential this process creates from now on. A run
    /// identifier is used once: an existing ledger fails the check instead of being reused.
    /// </summary>
    private static void BeginCheckOwnership()
    {
        var folder = CheckRunFolder(CheckRunId);
        Directory.CreateDirectory(folder);
        var ledger = SyntheticResourceLedger.Create(Path.Combine(folder, LedgerName), CheckRunId);
        ManagedResourceCreation.Observe(ledger.Record);
    }

    /// <summary>Removes what the run's ledger records. Without a ledger the run created nothing that cleanup may remove.</summary>
    internal static string DiscardCheckResidue(Guid run)
    {
        var ledger = Path.Combine(CheckRunFolder(run), LedgerName);
        if (!File.Exists(ledger)) return "check_residue_removed credentials=0 folders=0 absent=0 refused=0 failed=0 ledger_entries=none";
        var owned = SyntheticResourceLedger.Read(ledger, run);
        // Belt and braces: a folder or credential of a profile in the user's real settings is never removed.
        var profiles = new ProfileStore().List();
        var protectedIds = profiles.Select(item => item.Id.ToString("N"))
            .Concat(profiles.Where(item => item.ManagedVaultDirectory is not null).Select(item => item.ManagedVaultDirectory!.Value.ToString("N")))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080");
        return SyntheticResourceLedger.Discard(owned, root, protectedIds, DeleteCredential).ToString();
    }

    private static bool? DeleteCredential(string target)
    {
        const int NotFound = 1168;
        if (CredDelete(target, 1, 0)) return true;
        return Marshal.GetLastPInvokeError() == NotFound ? null : false;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredDelete(string target, uint type, uint flags);
}
