using Sparta.Core;
using Sparta.Kdbx;

/// <summary>
/// 1.1 Recovery Center: "Replace local copy with the WebDAV version" with a vault open. The current WebDAV copy must
/// authenticate with the vault's credentials and carry its identity; it becomes the local copy; the replaced local copy
/// (with edits never synchronized) stays recoverable; automatic synchronization waits for an explicit Synchronize.
/// Synthetic vaults, a temporary folder and in-memory credentials only; no server is contacted.
/// </summary>
internal static partial class CoreChecks
{
    internal static async Task Recovery110()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try { await CheckReplaceLocalFromWebDav(folder); }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task CheckReplaceLocalFromWebDav(string folder)
    {
        const string password = "Synthetic replace local copy";
        var profiles = new ProfileStore(Path.Combine(folder, "profiles.json"));
        var credentials = new MemoryCredentials();
        var manager = new ManagedVaults(() => Directory.CreateDirectory(Path.Combine(folder, "managed")).FullName, credentials);
        var keys = new ManagedKeys(() => Path.Combine(folder, "keyfiles"), credentials, _ => { });
        using var key = KdbxKey.Create(password);
        using var seed = KdbxDocument.Create("Disposable replace-local vault", Quick);
        Add(seed, "On the server");
        var initial = Save(seed, key);
        var path = Path.Combine(folder, "replace.kdbx");
        Vault.SaveEncryptedCopy(path, initial);
        var profile = profiles.Save(new(Guid.NewGuid(), "Disposable replace-local vault", path, Remote.AbsoluteUri, "test"));
        await using var session = new VaultSession();
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default);
        using var server = new DavFixture(initial.Bytes);
        var request = new SyncRequest(Remote.AbsoluteUri, "test", "synthetic server secret", SyncMode.Intelligent);
        Require((await session.SynchronizeAsync(request, transport: server)).IsVerifiedCurrent, "1.1 Recovery: vault synchronized");

        // A local edit that never reached the server, and a newer server version from another device.
        var root = seed.Entries().First().GroupId;
        await session.UpdateEntryAsync(new(null, root, "Local only edit", "", "", "", "synthetic"));
        await session.SaveAsync();
        var localBefore = await session.LocalEncryptedHashAsync();
        using (var peer = KdbxFile.Open(server.Contents, key))
        {
            Add(peer, "Peer edit on the server");
            server.Contents = Save(peer, key).Bytes;
        }
        var serverBytes = server.Contents.ToArray();
        var putsBefore = server.VaultPuts;

        // Refusals change nothing: server unreachable; a different vault at the address.
        server.Offline = true;
        try { await session.ReplaceLocalWithServerAsync(request, server); throw new InvalidOperationException("Offline replace succeeded."); }
        catch (VaultOperationException failure) when (VaultOperationException.IsNetworkUnavailable(failure.Code)) { }
        server.Offline = false;
        using (var other = KdbxDocument.Create("Another vault", Quick))
        {
            Add(other, "Not this vault");
            server.Contents = Save(other, key).Bytes;
        }
        try { await session.ReplaceLocalWithServerAsync(request, server); throw new InvalidOperationException("A different vault replaced the local copy."); }
        catch (VaultOperationException) { }
        Require(await session.LocalEncryptedHashAsync() == localBefore, "1.1 Recovery: after a refusal the local copy is unchanged");
        server.Contents = serverBytes;

        // Replace: the local copy becomes the WebDAV version; the server is not written.
        await session.ReplaceLocalWithServerAsync(request, server);
        var titles = (await session.SearchAsync()).Select(entry => entry.Title).ToArray();
        Require(titles.Contains("Peer edit on the server") && !titles.Contains("Local only edit") && server.VaultPuts == putsBefore &&
                server.Contents.SequenceEqual(serverBytes) && await session.CanModifyAsync(),
            $"1.1 Recovery: the local copy is replaced with the WebDAV version and the server is not written, observed [{string.Join(", ", titles)}]");

        // Both copies are in Recovery: the WebDAV copy and the replaced local copy (with its unsynchronized edit).
        var kept = await session.RecoveryAsync();
        Require(kept.Any(item => item.Origin == VaultSession.RestoreServerCopyRole && item.Hash == Snapshot.ComputeHash(serverBytes)) &&
                kept.Any(item => item.Origin == "before_restore"),
            "1.1 Recovery: the WebDAV copy and the replaced local copy are both kept in Recovery");
        var previous = kept.First(item => item.Origin == "before_restore");
        var comparison = await session.CompareSnapshotAsync(previous);
        Require(comparison.Differences.Any(item => item.Title == "Local only edit"),
            "1.1 Recovery: the replaced local copy still holds the edit that was never synchronized");

        // Then synchronization settles with no write.
        var settled = await session.SynchronizeAsync(request, transport: server, trigger: "manual");
        Require(server.VaultPuts == putsBefore && server.Contents.SequenceEqual(serverBytes),
            $"1.1 Recovery: the next Sync does not write the server, observed {settled.Result}/{settled.Review?.Cause}");
        Console.WriteLine($"PASS 1.1 Recovery Center: replace the local copy with the WebDAV version (offline and other-vault refusals, local copy kept, no PUT; next Sync {settled.Result}).");
        CheckLargeTypePreference(folder);
    }
    /// <summary>Settings > Security > Close large type after: default 20 s (the former fixed value), 5 to 300 s, persisted.</summary>
    private static void CheckLargeTypePreference(string folder)
    {
        var store = new ProfileStore(Path.Combine(folder, "large-type-settings.json"));
        Require(store.Preferences().LargeTypeSeconds == 20 && new VaultPreferences().LargeTypeSeconds == 20,
            "1.1 Large type: 20 seconds by default (settings written before 1.1 read as 20)");
        store.SavePreferences(store.Preferences() with { LargeTypeSeconds = 300 });
        Require(new ProfileStore(Path.Combine(folder, "large-type-settings.json")).Preferences().LargeTypeSeconds == 300,
            "1.1 Large type: the chosen duration is kept");
        foreach (var invalid in new[] { 4, 301, 0, -1 })
        {
            var refused = false;
            try { store.SavePreferences(store.Preferences() with { LargeTypeSeconds = invalid }); }
            catch (ArgumentException) { refused = true; }
            Require(refused && store.Preferences().LargeTypeSeconds == 300, $"1.1 Large type: {invalid} seconds is refused");
        }
    }
}
