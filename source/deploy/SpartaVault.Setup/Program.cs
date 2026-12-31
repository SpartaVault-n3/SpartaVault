using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

namespace SpartaVault.Setup;

// Sparta Vault per-user setup (with the embedded release package) and uninstaller (the same program without it).
// It changes only what it owns: the program folder %LOCALAPPDATA%\Programs\Sparta Vault (replaced or removed only
// when it carries this setup's marker file), the Start Menu and desktop shortcuts that point into that folder, and the
// per-user uninstall entry. Vaults, key files, settings, recovery data (%LOCALAPPDATA%\SpartaVault080) and Windows
// Credential Manager entries are never read, changed or removed. It runs as the signed-in user and never elevates.
//
// 1.2.0: before anything is unpacked, setup shows Sparta Vault's own notices (information only) and asks for acceptance of Microsoft's terms for
// Microsoft's components. Both texts come from the package. They are shown again only when they have changed; the acceptance is noted
// in the marker file (SHA-256 of the texts, date, setup version) and sent nowhere.
//
// Arguments: /quiet (no questions; for scripts), /accept-microsoft-terms (needed with /quiet unless the same texts were accepted before),
// /desktop (create the desktop shortcut), /log <file>.
// Exit codes: 0 done, 1 failed, 2 cancelled, 3 Sparta Vault is running, 4 the program folder was not made by setup, 5 Microsoft's terms were not
// accepted.
internal static class Program
{
    private const string Product = "Sparta Vault";
    private const string AppExe = "SpartaVault.exe";
    private const string UninstallerName = "Uninstall Sparta Vault.exe";
    private const string Marker = "sparta-install.json";
#if SETUP_TEST
    // tests/Test-Setup120.ps1 only: every place setup changes is inside one test folder and one test key. Never compiled into a release.
    private static readonly string TestRoot = Environment.GetEnvironmentVariable("SPARTA_SETUP_TEST_ROOT") ?? throw new InvalidOperationException("No test folder.");
    private static readonly string UninstallKey = @"Software\SpartaVaultSetupTest\" + Path.GetFileName(TestRoot);
    private static string Folder(Environment.SpecialFolder folder) => Path.Combine(TestRoot, folder.ToString());
#else
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\SpartaVault";
    private static string Folder(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder);
#endif

    private static readonly string LocalAppData = Folder(Environment.SpecialFolder.LocalApplicationData);
    private static readonly string Programs = Path.Combine(LocalAppData, "Programs");
    private static readonly string InstallDir = Path.Combine(Programs, Product);
    private static readonly string DataDir = Path.Combine(LocalAppData, "SpartaVault080");
    private static readonly string StartMenuLink = Path.Combine(Folder(Environment.SpecialFolder.Programs), Product + ".lnk");
    private static readonly string DesktopLink = Path.Combine(Folder(Environment.SpecialFolder.DesktopDirectory), Product + ".lnk");
    private static string KeptNotice => "Your vaults, key files, Sparta Vault settings and recovery data (" + DataDir +
        ") and saved Windows credentials are not changed. Setup only manages the program files in " + InstallDir + " and their shortcuts.";

    // The folder as the pages name it. The pictures of the user guide show an invented one.
    private static string ShownDir =>
#if SETUP_TEST
        Environment.GetEnvironmentVariable("SPARTA_SETUP_TEST_SHOWN") ??
#endif
        InstallDir;

    private static bool quiet;
    private static string logPath = Path.Combine(Path.GetTempPath(), $"SpartaVault-Setup-{DateTime.Now:yyyyMMdd-HHmmss}.log");

    [STAThread]
    private static int Main(string[] args)
    {
        quiet = args.Contains("/quiet", StringComparer.OrdinalIgnoreCase);
        var log = Array.FindIndex(args, a => a.Equals("/log", StringComparison.OrdinalIgnoreCase));
        if (log >= 0 && log + 1 < args.Length) logPath = Path.GetFullPath(args[log + 1]);
        try
        {
            using var payload = typeof(Program).Assembly.GetManifestResourceStream("payload.zip");
            var code = payload is null ? Uninstall(args) : Install(payload, args.Contains("/desktop", StringComparer.OrdinalIgnoreCase),
                args.Contains("/accept-microsoft-terms", StringComparer.OrdinalIgnoreCase));
            Log(code < 0 ? "continued in a temporary copy" : $"result={code}");
            return Math.Max(code, 0);
        }
        catch (Exception error)
        {
            Log("error " + error);
            Tell($"Setup did not complete: {error.Message}\n\nNothing outside the program folder was changed. Details: {logPath}", MessageBoxIcon.Error);
            Log("result=1");
            return 1;
        }
    }

    private static int Install(Stream payloadStream, bool desktopRequested, bool termsAccepted)
    {
        using var payload = new ZipArchive(payloadStream, ZipArchiveMode.Read);
        var info = ReadJson(payload, "package/build-info.json");
        var version = info.GetProperty("version").GetString()!;
        var commit = info.GetProperty("sourceCommit").GetString()!;
        Log($"setup {version} commit {commit}");
        GuardLocations();
        var installed = InstalledVersion();
        if (installed is null && Directory.Exists(InstallDir) && Directory.EnumerateFileSystemEntries(InstallDir).Any())
            return Refuse(4, $"{InstallDir} already exists and was not created by Sparta Vault setup, so it was left unchanged.");
        var action = installed is null ? $"Install Sparta Vault {version}" :
            installed == version ? $"Reinstall Sparta Vault {version}" : $"Upgrade Sparta Vault {installed} to {version}";
        Log($"action: {action}");
        var record = new Dictionary<string, string>
            { ["product"] = Product, ["version"] = version, ["sourceCommit"] = commit, ["installedUtc"] = DateTime.UtcNow.ToString("O") };
        if (ShowTerms(payload, action, version, termsAccepted, record) is { } refused) return refused;
        var desktop = LinkPointsToApp(DesktopLink) || desktopRequested || !quiet && Ask("Add a Sparta Vault shortcut to the desktop?");
        if (WaitForAppToClose() is { } busy) return busy;

        // Extract and verify beside the program folder (same volume), then swap folders so a failure leaves the
        // previous installation in place.
        var staging = Path.Combine(Programs, $"{Product}.setup-{Guid.NewGuid():N}");
        try
        {
            Extract(payload, "package/", staging);
            VerifyPackage(staging);
            var expected = ReadJson(payload, "setup.json").GetProperty("uninstallerSha256").GetString();
            var uninstaller = Path.Combine(staging, UninstallerName);
            (payload.GetEntry(UninstallerName) ?? throw new InvalidDataException("The setup payload has no uninstaller.")).ExtractToFile(uninstaller);
            if (!string.Equals(Sha256(uninstaller), expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The uninstaller does not match the setup's SHA-256 record.");
            File.WriteAllText(Path.Combine(staging, Marker), JsonSerializer.Serialize(record));
            Log("package extracted and verified against package-sha256.json");

            string? previous = null;
            if (Directory.Exists(InstallDir))
            {
                previous = Path.Combine(Programs, $"{Product}.previous-{Guid.NewGuid():N}");
                MoveFolder(InstallDir, previous);
            }
            try { MoveFolder(staging, InstallDir); }
            catch
            {
                if (previous is not null) MoveFolder(previous, InstallDir);
                throw;
            }
            if (previous is not null) TryDelete(previous);
            Log("program folder activated");
        }
        finally
        {
            if (Directory.Exists(staging)) TryDelete(staging);
        }

        var app = Path.Combine(InstallDir, AppExe);
        CreateLink(StartMenuLink, app);
        if (desktop) CreateLink(DesktopLink, app);
        var uninstall = Path.Combine(InstallDir, UninstallerName);
        using (var key = Registry.CurrentUser.CreateSubKey(UninstallKey))
        {
            key.SetValue("DisplayName", Product);
            key.SetValue("DisplayVersion", version);
            key.SetValue("Publisher", "Sparta Vault Project");
            key.SetValue("Comments", $"Source commit {commit}");
            key.SetValue("DisplayIcon", app);
            key.SetValue("InstallLocation", InstallDir);
            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
            key.SetValue("UninstallString", $"\"{uninstall}\"");
            key.SetValue("QuietUninstallString", $"\"{uninstall}\" /quiet");
            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            var size = new DirectoryInfo(InstallDir).EnumerateFiles("*", SearchOption.AllDirectories).Sum(file => file.Length);
            key.SetValue("EstimatedSize", (int)(size / 1024), RegistryValueKind.DWord);
        }
        Log($"shortcuts: start menu, desktop={desktop}; uninstall entry registered");
        if (!quiet && Ask($"Sparta Vault {version} is installed.\n\nOpen it now?", MessageBoxIcon.Information))
            Process.Start(new ProcessStartInfo(app) { WorkingDirectory = InstallDir, UseShellExecute = true });
        return 0;
    }

    private const string TermsHash = "microsoftTermsSha256", TermsDate = "microsoftTermsAcceptedUtc", TermsSetup = "microsoftTermsSetupVersion", NoticesHash = "noticesSha256";

    /// <summary>The two pages, or the short question when both texts are those of the last installation. Returns the exit code when setup must stop.
    /// Fills in what the marker file keeps.</summary>
    private static int? ShowTerms(ZipArchive payload, string action, string version, bool accepted, Dictionary<string, string> record)
    {
        var setup = ReadJson(payload, "setup.json");
        var (notices, noticesHash) = Texts(payload, setup, "notices");
        var (terms, termsHash) = Texts(payload, setup, "microsoftTerms");
        var before = MarkerValues();
        record[NoticesHash] = noticesHash;
        record[TermsHash] = termsHash;
        var known = before.GetValueOrDefault(TermsHash) == termsHash && before.ContainsKey(TermsDate) && before.ContainsKey(TermsSetup);
        if (known) (record[TermsDate], record[TermsSetup]) = (before[TermsDate], before[TermsSetup]);
        Log($"microsoft terms {termsHash}, accepted before: {known}, switch: {accepted}");

        if (quiet)
        {
            if (!known && !accepted) return Refuse(5, "Microsoft's terms for its components were not accepted. Read them in SpartaVault-<version>-licenses.zip, then add /accept-microsoft-terms.");
        }
        else
        {
            if (before.GetValueOrDefault(NoticesHash) == noticesHash)
            {
                if (!Ask($"{action} for this Windows user?\n\nProgram folder: {InstallDir}\n\n{KeptNotice}")) return 2;
            }
            else if (!NoticeWindow.Show("Sparta Vault license and important notices",
                $"{action} for this Windows user, in {ShownDir}. This page is information: you do not have to accept anything on it.",
                [("Important notices", Important), .. notices], "&Continue", "Cancel", firstIsDefault: true)) return 2;
            if (!known && !NoticeWindow.Show("Microsoft Components \u2014 License Terms",
                "Sparta Vault contains components of Microsoft, which are not covered by Sparta Vault's own license. Microsoft requires that you accept " +
                "its terms for them. If you decline, nothing is installed or changed.",
                [("Complete terms (" + string.Join(", ", terms.Select(item => item.Title)) + "):",
                    string.Join("\n\n\n", terms.Select((item, index) => $"PART {index + 1} OF {terms.Length}: {item.Title.ToUpperInvariant()}\n\n{item.Text}")))],
                "&Accept", "&Decline", firstIsDefault: false))
            {
                Log("microsoft terms declined");
                Tell("Sparta Vault was not installed, because Microsoft's terms were declined.\n\nNothing on this computer was changed.", MessageBoxIcon.Information);
                return 5;
            }
        }
        if (!known) (record[TermsDate], record[TermsSetup]) = (DateTime.UtcNow.ToString("O"), version);
        return null;
    }

    private const string Important =
        "FREE SOFTWARE\n" +
        "Sparta Vault is free, open-source software under the GNU General Public License. The license gives you the right to use, study, change and share " +
        "it. You do not have to accept it to use the program. Choose \u201CLicense\u201D above to read it.\n\n" +
        "NO WARRANTY\n" +
        "Sparta Vault is provided as-is, without warranty, to the maximum extent permitted by applicable law. The Legal Notice has the details. It takes " +
        "away no right that the license or the law gives you.\n\n" +
        "YOUR BACKUPS\n" +
        "Nobody can recover a lost master password or key file. Protect both, and keep independent encrypted backups of your vaults in another place.\n\n" +
        "COMMUNITY SUPPORT\n" +
        "Help comes from the community. There is no guaranteed response and no service-level agreement. Sparta Vault does not look for updates: on its " +
        "GitHub page, choose Watch > Custom > Releases to hear about security corrections.\n\n" +
        "DEVELOPED WITH THE HELP OF AI TOOLS\n" +
        "Choose \u201CAI-Assisted Development\u201D above to learn more. The program itself uses no AI service.\n\n" +
        "WHAT SETUP CHANGES\n" +
        "Setup manages only the program files and their shortcuts. Your vaults, key files, settings, recovery data and saved Windows credentials are not " +
        "changed. All documents shown here are installed with the program: application menu > Help > Licenses and Acknowledgements.";

    /// <summary>The texts that setup.json names, read from the package's own files, and one SHA-256 over all of them.</summary>
    private static ((string Title, string Text)[] Texts, string Hash) Texts(ZipArchive payload, JsonElement setup, string list)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var texts = new List<(string, string)>();
        foreach (var item in setup.GetProperty(list).EnumerateArray())
        {
            var (title, file) = (item.GetProperty("title").GetString()!, item.GetProperty("file").GetString()!);
            using var stream = (payload.GetEntry("package/" + file) ?? throw new InvalidDataException($"The setup payload has no {file}.")).Open();
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            hash.AppendData(SHA256.HashData(memory.ToArray()));
            memory.Position = 0;
            using var reader = new StreamReader(memory);
            var text = reader.ReadToEnd().ReplaceLineEndings("\n");
            texts.Add((title, string.Join(file.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? "\n\n" : "\n", DocumentText.Rows(file, text.Split('\n')))));
        }
        return texts.Count > 0 ? ([.. texts], Convert.ToHexString(hash.GetHashAndReset())) : throw new InvalidDataException($"The setup payload has no {list}.");
    }

    private static Dictionary<string, string> MarkerValues()
    {
        var marker = Path.Combine(InstallDir, Marker);
        if (InstalledVersion() is null) return [];
        using var document = JsonDocument.Parse(File.ReadAllBytes(marker));
        return document.RootElement.EnumerateObject().Where(item => item.Value.ValueKind == JsonValueKind.String).ToDictionary(item => item.Name, item => item.Value.GetString()!);
    }

    private static int Uninstall(string[] args)
    {
        GuardLocations();
        var self = Environment.ProcessPath!;
        var parent = Array.FindIndex(args, a => a.Equals("/parent", StringComparison.OrdinalIgnoreCase));
        if (parent < 0 && IsInside(self, InstallDir))
        {
            // Windows cannot delete a running program, so the uninstaller continues from a temporary copy of itself.
            var temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "SpartaVault-Uninstall-" + Guid.NewGuid().ToString("N"))).FullName;
            var copy = Path.Combine(temp, UninstallerName);
            File.Copy(self, copy);
            var start = new ProcessStartInfo(copy) { UseShellExecute = false, WorkingDirectory = temp };
            foreach (var argument in args) start.ArgumentList.Add(argument);
            if (!args.Contains("/log", StringComparer.OrdinalIgnoreCase)) { start.ArgumentList.Add("/log"); start.ArgumentList.Add(logPath); }
            start.ArgumentList.Add("/parent");
            start.ArgumentList.Add(Environment.ProcessId.ToString());
            Process.Start(start);
            return -1;
        }
        if (parent >= 0 && parent + 1 < args.Length && int.TryParse(args[parent + 1], out var id))
        {
            try { using var waiting = Process.GetProcessById(id); waiting.WaitForExit(30000); }
            catch (ArgumentException) { }
        }
        try
        {
            var installed = InstalledVersion();
            using (var existing = Registry.CurrentUser.OpenSubKey(UninstallKey))
                if (installed is null && existing is null) { Tell("Sparta Vault is not installed for this Windows user.", MessageBoxIcon.Information); return 0; }
            Log($"uninstall {installed ?? "(no setup marker)"}");
            if (!Ask($"Remove Sparta Vault {installed} from this Windows user?\n\n{KeptNotice}")) return 2;
            if (WaitForAppToClose() is { } busy) return busy;

            foreach (var link in new[] { StartMenuLink, DesktopLink })
                if (LinkPointsToApp(link)) { File.Delete(link); Log($"removed shortcut {link}"); }
            if (installed is not null)
            {
                var removing = Path.Combine(Programs, $"{Product}.removing-{Guid.NewGuid():N}");
                MoveFolder(InstallDir, removing);
                TryDelete(removing);
                Log("program folder removed");
            }
            else if (Directory.Exists(InstallDir)) Log("program folder has no setup marker and was left in place");
            Registry.CurrentUser.DeleteSubKeyTree(UninstallKey, throwOnMissingSubKey: false);
            Log("uninstall entry removed");
            Tell("Sparta Vault was removed.\n\nYour vaults, key files, settings, recovery data and saved credentials were kept.", MessageBoxIcon.Information);
            return 0;
        }
        finally
        {
            RemoveTemporaryCopy(self);
        }
    }

    // The program folder must be the per-user Programs location and never contain or sit inside the data folder.
    private static void GuardLocations()
    {
        if (string.IsNullOrEmpty(LocalAppData) || !Path.IsPathFullyQualified(LocalAppData)) throw new InvalidOperationException("The local application data folder is unavailable.");
        if (IsInside(DataDir, InstallDir) || IsInside(InstallDir, DataDir) || string.Equals(InstallDir, DataDir, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The program folder overlaps the Sparta Vault data folder.");
    }

    private static string? InstalledVersion()
    {
        var marker = Path.Combine(InstallDir, Marker);
        if (!File.Exists(marker)) return null;
        using var document = JsonDocument.Parse(File.ReadAllBytes(marker));
        return document.RootElement.GetProperty("product").GetString() == Product ? document.RootElement.GetProperty("version").GetString() : null;
    }

    private static int? WaitForAppToClose()
    {
        while (Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppExe)).Any(RunsFromInstallDir))
        {
            if (quiet || !AskRetry("Sparta Vault is open. Lock your vault, close Sparta Vault, then select Retry.")) return quiet ? Refuse(3, "Sparta Vault is running.") : 2;
        }
        return null;

        static bool RunsFromInstallDir(Process process)
        {
            using (process)
            {
                try { return process.MainModule?.FileName is { } path && IsInside(path, InstallDir); }
                catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException) { return false; }
            }
        }
    }

    private static void Extract(ZipArchive zip, string prefix, string target)
    {
        var root = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(root);
        foreach (var entry in zip.Entries.Where(entry => entry.FullName.StartsWith(prefix, StringComparison.Ordinal) && entry.FullName.Length > prefix.Length))
        {
            var path = Path.GetFullPath(Path.Combine(root, entry.FullName[prefix.Length..]));
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("The setup payload contains an unsafe path.");
            if (entry.FullName.EndsWith('/')) { Directory.CreateDirectory(path); continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            entry.ExtractToFile(path);
        }
    }

    // The release package's own manifest: every file listed exactly once, nothing extra, every SHA-256 equal.
    private static void VerifyPackage(string folder)
    {
        using var manifest = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folder, "package-sha256.json")));
        var expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in manifest.RootElement.EnumerateArray())
            expected.Add(item.GetProperty("file").GetString()!, item.GetProperty("sha256").GetString()!);
        var files = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
            .Select(file => Path.GetRelativePath(folder, file)).Where(file => file != "package-sha256.json").ToList();
        if (files.Count != expected.Count || files.Any(file => !expected.ContainsKey(file)))
            throw new InvalidDataException("The package files do not match its SHA-256 manifest.");
        foreach (var file in files)
            if (!string.Equals(Sha256(Path.Combine(folder, file)), expected[file], StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"SHA-256 of {file} does not match the package manifest.");
    }

    // Windows refuses to rename a folder for a short time after a program in it has exited (measured 0.4 to 1.0 s after
    // the uninstaller itself exits; the holder was not identified). Wait for that, bounded, instead of failing.
    private static void MoveFolder(string from, string to)
    {
        var timer = Stopwatch.StartNew();
        for (var refusals = 0; ; refusals++)
        {
            try
            {
                Directory.Move(from, to);
                if (refusals > 0) Log($"folder move succeeded after {refusals} refusals in {timer.ElapsedMilliseconds} ms");
                return;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException && timer.ElapsedMilliseconds < 30000 && Directory.Exists(from) && !Directory.Exists(to))
            {
                Thread.Sleep(250);
            }
        }
    }

    private static JsonElement ReadJson(ZipArchive zip, string name)
    {
        using var stream = (zip.GetEntry(name) ?? throw new InvalidDataException($"The setup payload has no {name}.")).Open();
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    private static string Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static bool IsInside(string path, string folder) =>
        Path.GetFullPath(path).StartsWith(Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    // Only folders this program created (staging, previous or removed program folders) are deleted.
    private static void TryDelete(string folder)
    {
        try { Directory.Delete(folder, recursive: true); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { Log($"could not remove {folder}: {error.Message}"); }
    }

    private static void RemoveTemporaryCopy(string self)
    {
        var folder = Path.GetDirectoryName(self)!;
        if (!IsInside(self, Path.GetTempPath()) || !Path.GetFileName(folder).StartsWith("SpartaVault-Uninstall-", StringComparison.Ordinal)) return;
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            $"/d /c ping -n 4 127.0.0.1 >nul & rd /s /q \"{folder}\"") { CreateNoWindow = true, UseShellExecute = false });
    }

    private static int Refuse(int code, string message)
    {
        Log(message);
        Tell(message, MessageBoxIcon.Warning);
        return code;
    }

    private static void Log(string line)
    {
        try { File.AppendAllText(logPath, $"{DateTime.Now:O} {line}{Environment.NewLine}"); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    private static bool Ask(string text, MessageBoxIcon icon = MessageBoxIcon.Question) =>
        quiet || MessageBoxW(IntPtr.Zero, text, Product + " Setup", 0x4 | (uint)icon | 0x10000) == 6;

    private static bool AskRetry(string text) => MessageBoxW(IntPtr.Zero, text, Product + " Setup", 0x5 | (uint)MessageBoxIcon.Warning | 0x10000) == 4;

    private static void Tell(string text, MessageBoxIcon icon)
    {
        if (!quiet) MessageBoxW(IntPtr.Zero, text, Product + " Setup", (uint)icon | 0x10000);
    }

    private static void CreateLink(string link, string target)
    {
        var shell = (IShellLinkW)new ShellLink();
        try
        {
            shell.SetPath(target);
            shell.SetWorkingDirectory(Path.GetDirectoryName(target)!);
            shell.SetIconLocation(target, 0);
            shell.SetDescription("Sparta Vault password manager");
            Directory.CreateDirectory(Path.GetDirectoryName(link)!);
            ((System.Runtime.InteropServices.ComTypes.IPersistFile)shell).Save(link, true);
        }
        finally { Marshal.FinalReleaseComObject(shell); }
    }

    private static bool LinkPointsToApp(string link)
    {
        if (!File.Exists(link)) return false;
        var shell = (IShellLinkW)new ShellLink();
        try
        {
            ((System.Runtime.InteropServices.ComTypes.IPersistFile)shell).Load(link, 0);
            var path = new char[1024];
            shell.GetPath(path, path.Length, IntPtr.Zero, 4);
            return string.Equals(new string(path).TrimEnd('\0'), Path.Combine(InstallDir, AppExe), StringComparison.OrdinalIgnoreCase);
        }
        catch (COMException) { return false; }
        finally { Marshal.FinalReleaseComObject(shell); }
    }

    private enum MessageBoxIcon : uint { Error = 0x10, Question = 0x20, Warning = 0x30, Information = 0x40 }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr window, string text, string caption, uint type);

    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink { }

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] char[] file, int size, IntPtr findData, uint flags);
        void GetIDList(out IntPtr list);
        void SetIDList(IntPtr list);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] char[] name, int size);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] char[] folder, int size);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string folder);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] char[] arguments, int size);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotkey(out short hotkey);
        void SetHotkey(short hotkey);
        void GetShowCmd(out int show);
        void SetShowCmd(int show);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] char[] path, int size, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string path, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string file);
    }
}
