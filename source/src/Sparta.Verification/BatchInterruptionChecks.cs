using System.Diagnostics;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static async Task CheckR3BatchProcessInterruption()
    {
        using var ancestor = KdbxDocument.Create("Synthetic interrupted batch", Quick);
        ancestor.Metadata.SetElementValue("HistoryMaxSize", "0");
        var id = Add(ancestor, "Competing synthetic entry");
        using var local = ancestor.Clone();
        using var remote = ancestor.Clone();
        KdbxDocument.SetField(local.FindEntry(id)!, "Password", "Local synthetic selection", true);
        KdbxDocument.SetField(remote.FindEntry(id)!, "Password", "Remote synthetic selection", true);
        var independent = Add(remote, "Independent synthetic entry");
        using var key = Key();
        var left = Save(local, key);
        var right = Save(remote, key);
        var scratch = Directory.CreateTempSubdirectory("Sparta-r3-batch-process-");
        try
        {
            foreach (var stop in new[] { "install_local", "local_installed" })
            {
                var directory = scratch.CreateSubdirectory(stop).FullName;
                var activePath = Path.Combine(directory, "active.kdbx");
                Vault.SaveEncryptedCopy(activePath, left);
                Vault.SaveEncryptedCopy(Path.Combine(directory, "peer.kdbx"), right);
                await StopAtCheckpoint(directory, id, stop);
                using var restarted = Vault.Open(activePath, Key(), default);
                var beforeInstall = stop == "install_local";
                Require((Vault.ReadFile(activePath).Hash == left.Hash) == beforeInstall,
                    "interruption preserves the old encrypted vault or the entire installed candidate");
                var recovery = restarted.Recovery();
                Require(recovery.ReadSnapshot(left.Hash)?.Hash == left.Hash && recovery.ReadSnapshot(right.Hash)?.Hash == right.Hash,
                    "both exact encrypted inputs remain available after process termination");
                using var peer = new DavFixture(right.Bytes);
                using var client = new HttpClient(peer);
                var options = new SyncOptions(SyncMode.Intelligent) { StateDirectory = Path.Combine(directory, "sync") };
                var result = await TwoInputSync.Run(restarted, client, Remote, options, false, default);
                if (beforeInstall)
                {
                    Require(result.Review?.AuthoritativeEntries?.SequenceEqual(new[] { id }) == true && peer.VaultPuts == 0,
                        "restart before install preserves review with zero writes");
                }
                else
                {
                    Require(result.IsVerifiedCurrent && peer.VaultPuts == 1 && restarted.Document.FindEntry(independent) is not null &&
                        KdbxDocument.Field(restarted.Document.FindEntry(id)!, "Password") == "Local synthetic selection",
                        "restart after install publishes the already approved whole candidate without asking again");
                    var repeat = await TwoInputSync.Run(restarted, client, Remote, options, false, default);
                    Require(repeat.IsVerifiedCurrent && peer.VaultPuts == 1, "another sync never repeats the approved publication");
                }
            }
        }
        finally { scratch.Delete(recursive: true); }
        Console.WriteLine("PASS R3 process termination before and after durable batch installation.");
    }

    private static async Task StopAtCheckpoint(string directory, Guid id, string checkpoint)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(typeof(CoreChecks).Assembly.Location);
        foreach (var arg in new[] { "--r3-batch-child", directory, id.ToString(), checkpoint })
            start.ArgumentList.Add(arg);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("The batch verification process could not be started.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var stderr = process.StandardError.ReadToEndAsync();
        try
        {
            var reached = await process.StandardOutput.ReadLineAsync(timeout.Token);
            if (reached != checkpoint)
                throw new InvalidOperationException("Batch verification missed its checkpoint. " + (process.HasExited ? await stderr : ""));
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            await stderr;
        }
    }

    internal static void RunR3BatchChild(string directory, Guid id, string checkpoint)
    {
        var activePath = Path.Combine(directory, "active.kdbx");
        var left = Vault.ReadFile(activePath);
        var right = Vault.ReadFile(Path.Combine(directory, "peer.kdbx"));
        using var vault = Vault.Open(activePath, Key(), default);
        var trace = new ConflictResolutionTrace(new PilotOperation(record =>
        {
            if (!Equals(record["event"], "conflict_" + checkpoint)) return;
            Console.WriteLine(checkpoint);
            Console.Out.Flush();
            using var stopped = new ManualResetEventSlim();
            stopped.Wait(TimeSpan.FromSeconds(25));
            throw new TimeoutException("The verifier parent missed the checkpoint.");
        }));
        var decisions = new Dictionary<Guid, bool> { [id] = false };
        vault.ResolveTwoInputEntries(left, right, right, decisions, vault.Recovery(), default, trace, authoritative: [id],
            beforeInstall: (candidate, at) => TwoInputSync.RecordApprovedResolution(vault, Remote, null,
                left, right, candidate, at, decisions, false, false, Path.Combine(directory, "sync")));
        throw new InvalidOperationException("The requested batch checkpoint was not reached.");
    }
}
