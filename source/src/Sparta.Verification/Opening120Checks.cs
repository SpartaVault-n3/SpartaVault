using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.2.0 WP1: opening a vault can be cancelled, runs once, and never unlocks anything after a lock, a cancel or a
// failure. Synthetic vaults in a temporary folder only, no network.
internal static partial class CoreChecks
{
    internal static async Task Opening120()
    {
        var folder = Directory.CreateTempSubdirectory("sparta-120-").FullName;
        try
        {
            // About a second of key derivation, so that a cancel, lock or second request falls inside it.
            var slow = KdbxSettings.Default with { Rounds = 12 };
            var a = Path.Combine(folder, "a.kdbx");
            var b = Path.Combine(folder, "b.kdbx");
            var keyFile = Path.Combine(folder, "synthetic.key");
            File.WriteAllBytes(keyFile, RandomNumberGenerator.GetBytes(32));
            await using (var create = new VaultSession())
            {
                await create.CreateAsync(a, "Synthetic A", PasswordA, settings: slow);
                await create.SaveAsync();
                await create.CreateAsync(b, "Synthetic B", PasswordB, keyFile, settings: slow);
                await create.SaveAsync();
            }
            ImportSizes120();
            VaultList120(folder);
            Console.WriteLine("PASS 1.2.0 WP1: the vault opened last and the places of the background are kept in the local settings; older settings keep their background.");
            await OpeningErrors120(folder, b, keyFile);
            Console.WriteLine("PASS 1.2.0 WP1: wrong credentials, a damaged file and a missing file are told apart, without saying which credential was wrong.");
            await OpeningInterrupted120(a, b, keyFile);
            Console.WriteLine("PASS 1.2.0 WP1: cancel, lock, dispose and a second request while opening; the late result is discarded and wiped.");
            await OpeningHello120(folder, a, b, keyFile);
            Console.WriteLine("PASS 1.2.0 WP1 review: a lock or cancel ends the wait for Windows Hello; a late answer is cleared; a released key is always wiped.");
            await OpeningOnboarding120(folder, a);
            Console.WriteLine("PASS 1.2.0 WP1 review: adding a WebDAV vault leaves the open vault open until the new copy is installed.");
            await OpeningRecovery120(folder);
            Console.WriteLine("PASS 1.2.0 WP1 review: a recovery cancelled before its commit changes nothing; afterwards it is reported as done.");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static void VaultList120(string folder)
    {
        var file = Path.Combine(folder, "settings.json");
        var store = new ProfileStore(file);
        VaultProfile Vault(string name, DateTimeOffset? saved = null) => store.Save(new(Guid.NewGuid(), name, Path.Combine(folder, name + ".kdbx"), null, null, LastSaved: saved));
        Require(store.LastOpenedVault() is null, "1.2.0: no vault opened yet");
        var never = Vault("never");
        Require(store.LastOpenedVault() is null, "1.2.0: a vault never opened is not the last one");
        var older = Vault("older", DateTimeOffset.UtcNow.AddDays(-2));
        var newer = Vault("newer", DateTimeOffset.UtcNow.AddDays(-1));
        Require(store.LastOpenedVault() == newer.Id, "1.2.0: before the first opening, the last save counts");
        store.NoteOpened(older.Id);
        store.Save(older with { Name = "older, renamed" }, null);
        Require(new ProfileStore(file).LastOpenedVault() == older.Id, "1.2.0: the vault opened last is kept, also when its profile is saved again");
        store.NoteOpened(never.Id);
        Require(store.LastOpenedVault() == never.Id, "1.2.0: the latest opening counts");
        store.Remove(never.Id);
        Require(store.LastOpenedVault() == older.Id, "1.2.0: a removed vault is not offered");
        store.NoteOpened(Guid.NewGuid());
        Require(store.LastOpenedVault() == older.Id && store.List().Count == 2, "1.2.0: an unknown vault changes nothing");

        // Each place is stored by itself.
        for (var places = 0; places < 8; places++)
        {
            var (locked, opening, workspace) = ((places & 1) != 0, (places & 2) != 0, (places & 4) != 0);
            store.SavePreferences(new() { HomeBackground = 4, BackgroundOnLocked = locked, BackgroundOnOpening = opening, BackgroundOnWorkspace = workspace });
            var read = new ProfileStore(file).Preferences();
            Require(read.HomeBackground == 4 && (read.BackgroundOnLocked, read.BackgroundOnOpening, read.BackgroundOnWorkspace) == (locked, opening, workspace), "1.2.0: places of the background");
        }
        // The welcome screen: once for each released version, corrected ones included, never for the same or an older one.
        foreach (var (seen, running, due) in new[]
        {
            (null, "1.2.0", true), ("", "1.2.0", true), ("damaged", "1.2.0", true), ("1.1.9", "1.2.0", true),
            ("1.2.0", "1.2.0", false), ("1.2.0", "1.2.1", true), ("1.2.1", "1.2.1", false), ("1.2.1", "1.2.0", false),
            ("1.2.9", "1.3.0", true), ("1.3.0", "1.2.4", false), ("1.9.2", "1.10.0", true), ("1.10.0", "2.0.0", true)
        })
        {
            store.SavePreferences(new() { WelcomeSeen = seen });
            Require(new ProfileStore(file).Preferences().WelcomeDue(running) == due, $"1.2.0: welcome screen for {running} after {seen}");
        }

        // Settings written by 1.1.9 have none of these values: their background stays, Plain included, and every place is on.
        foreach (var background in new[] { 0, 7 })
        {
            store.SavePreferences(new() { HomeBackground = background, BackgroundOnLocked = false, BackgroundOnOpening = false, BackgroundOnWorkspace = false });
            var older119 = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file))!;
            var stored = older119["Preferences"]!.AsObject();
            foreach (var name in new[] { "BackgroundOnLocked", "BackgroundOnOpening", "BackgroundOnWorkspace" }) Require(stored.Remove(name), "1.2.0: stored place");
            foreach (var profile in older119["Profiles"]!.AsArray()) Require(profile!.AsObject().Remove("LastOpened"), "1.2.0: stored opening");
            File.WriteAllText(file, older119.ToJsonString());
            var upgraded = new ProfileStore(file).Preferences();
            Require(upgraded.HomeBackground == background && upgraded is { BackgroundOnLocked: true, BackgroundOnOpening: true, BackgroundOnWorkspace: true }, "1.2.0: upgrade keeps the background");
            Require(new ProfileStore(file).LastOpenedVault() == newer.Id, "1.2.0: upgrade falls back to the last save");
        }
    }

    /// <summary>CVE-2026-133285 (.NET before 10.0.16): an uncompressed ZIP entry can declare a false size. The import counts real bytes.</summary>
    private static void ImportSizes120()
    {
        static byte[] Archive(uint compressed, uint size, int content)
        {
            using var buffer = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
                foreach (var (name, data) in new[] { ("export.attributes", "{\"version\":3}"), ("export.data", "{}" + new string(' ', content)) })
                {
                    using var entry = zip.CreateEntry(name, System.IO.Compression.CompressionLevel.NoCompression).Open();
                    entry.Write(System.Text.Encoding.UTF8.GetBytes(data));
                }
            var bytes = buffer.ToArray();
            // The directory record of export.data is the last one: signature, then the two sizes at 20 and 24.
            var record = bytes.AsSpan().LastIndexOf("PK\u0001\u0002"u8);
            BitConverter.TryWriteBytes(bytes.AsSpan(record + 20), compressed);
            BitConverter.TryWriteBytes(bytes.AsSpan(record + 24), size);
            return bytes;
        }
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (var (compressed, size, content) in new (uint, uint, int)[]
            { (0, 0, 0), (2, 0x7fffffff, 0), (0xfffffffe, 2, 0), (0xfffffffe, 0xfffffffe, 0), (66 << 20, 10, 66 << 20), (66 << 20, 0, 66 << 20) })
        {
            var refused = false;
            try { Sparta.Import.OnePux.Read(new MemoryStream(Archive(compressed, size, content))); }
            catch (Sparta.Import.ImportFormatException) { refused = true; }
            Require(refused, $"1.2.0: a ZIP entry with false sizes is refused ({compressed}, {size}, {content})");
        }
        Require(watch.Elapsed < TimeSpan.FromSeconds(20), "1.2.0: false ZIP sizes cause no long wait");
        Console.WriteLine("PASS 1.2.0: import refuses ZIP entries with false sizes and does not hang.");
    }

    private const string PasswordA = "Synthetic opening A 120", PasswordB = "Synthetic opening B 120";

    private static async Task<(string Code, string Message)> OpeningFailure120(Func<Task> action)
    {
        try { await action(); }
        catch (VaultOperationException error) { return (error.Code, error.Message); }
        catch (OperationCanceledException) { return ("cancelled", ""); }
        return ("", "");
    }

    private static async Task OpeningErrors120(string folder, string vault, string keyFile)
    {
        await using var session = new VaultSession();
        var wrongKey = Path.Combine(folder, "other.key");
        File.WriteAllBytes(wrongKey, RandomNumberGenerator.GetBytes(32));
        var failures = new List<(string Code, string Message)>
        {
            await OpeningFailure120(() => session.OpenAsync(vault, "wrong", keyFile)),
            await OpeningFailure120(() => session.OpenAsync(vault, PasswordB, wrongKey)),
            await OpeningFailure120(() => session.OpenAsync(vault, PasswordB)),
            await OpeningFailure120(() => session.OpenAsync(vault, "wrong", wrongKey))
        };
        Require(failures.Distinct().Count() == 1 && failures[0].Code == "incorrect_database_credentials", "1.2.0: one message for every wrong credential");

        var original = await File.ReadAllBytesAsync(vault);
        // The last byte belongs to the end marker or its authentication; the middle one to the encrypted contents.
        foreach (var damage in new Func<byte[]>[] { () => original[..^20], () => original[..40], () => Flip(original, original.Length - 60) })
        {
            var damaged = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".kdbx");
            await File.WriteAllBytesAsync(damaged, damage());
            var (code, message) = await OpeningFailure120(() => session.OpenAsync(damaged, PasswordB, keyFile));
            Require(code == "invalid_data" && message.Contains("damaged or incomplete", StringComparison.Ordinal) &&
                !message.Contains("WebDAV", StringComparison.Ordinal) && !message.Contains(damaged, StringComparison.OrdinalIgnoreCase),
                $"1.2.0: a damaged file is named as such ({code})");
        }
        var missing = false;
        try { await session.OpenAsync(Path.Combine(folder, "missing.kdbx"), PasswordB, keyFile); }
        catch (Exception error) { missing = error is FileNotFoundException or VaultOperationException { Code: not ("incorrect_database_credentials" or "invalid_data") }; }
        Require(missing, "1.2.0: a missing file is neither damage nor a credential error");
        Require(!await IsOpen120(session), "1.2.0: no failure opens a vault");
        Require((await session.OpenAsync(vault, PasswordB, keyFile)).Name == "Synthetic B", "1.2.0: the right credentials open it afterwards");

        static byte[] Flip(byte[] data, int at) { var copy = data.ToArray(); copy[at] ^= 0x55; return copy; }
    }

    private static async Task OpeningInterrupted120(string a, string b, string keyFile)
    {
        // Lock while the key is derived: the vault ends locked and the late result is never adopted.
        await using (var session = new VaultSession())
        {
            var opening = session.OpenAsync(a, PasswordA);
            await Task.Delay(120);
            Require(!opening.IsCompleted, "1.2.0: the lock arrives while opening");
            await session.LockAsync();
            Require((await OpeningFailure120(() => opening)).Code == "cancelled" && !await IsOpen120(session), "1.2.0: a lock while opening ends locked");
            await session.OpenAsync(a, PasswordA);
            Require(await IsOpen120(session), "1.2.0: the vault opens normally after that");
        }

        // The latest moment: everything is decrypted and only the hand-over is left. Its key and contents are wiped.
        foreach (var how in new Func<VaultSession, CancellationTokenSource, Task>[] { (_, cancel) => { cancel.Cancel(); return Task.CompletedTask; },
            (session, _) => session.LockAsync(), (session, _) => session.DisposeAsync().AsTask() })
        {
            var session = new VaultSession();
            await session.OpenAsync(a, PasswordA);
            var first = await session.CreateGroupAsync((await session.GroupsAsync())[0].Id, "Unsaved synthetic group");
            await session.SaveAsync();
            using var cancel = new CancellationTokenSource();
            Vault? late = null;
            Task? interruption = null;
            session.BeforeAdopt = opened => { late = opened; interruption = how(session, cancel); };
            Require((await OpeningFailure120(() => session.OpenAsync(b, PasswordB, keyFile, cancellationToken: cancel.Token))).Code == "cancelled", "1.2.0: the late result is refused");
            await interruption!;
            Require(late!.Wiped, "1.2.0: the late vault's key and contents are wiped");
            session.BeforeAdopt = null;
            if (cancel.IsCancellationRequested)
                Require((await session.GroupsAsync()).Any(group => group.Id == first), "1.2.0: after a cancel the vault that was open is unchanged");
            await session.DisposeAsync();
        }

        // One opening at a time: the second is refused, the first goes on, and only its vault is shown.
        await using (var session = new VaultSession())
        {
            var opening = session.OpenAsync(a, PasswordA);
            Require((await OpeningFailure120(() => session.OpenAsync(b, PasswordB, keyFile))).Code == "opening_in_progress", "1.2.0: a second opening is refused");
            Require((await opening).Name == "Synthetic A", "1.2.0: the first opening is not disturbed");
            // Each opening keeps its own read-only or local-only choice, whatever other requests ask for in the meantime.
            foreach (var (first, second) in new[] { (new SessionRestrictions(true, false), SessionRestrictions.None),
                (SessionRestrictions.None, new SessionRestrictions(true, true)), (new SessionRestrictions(false, true), new SessionRestrictions(true, false)) })
            {
                opening = session.OpenAsync(a, PasswordA, restrictions: first);
                Require((await OpeningFailure120(() => session.OpenAsync(b, PasswordB, keyFile, restrictions: second))).Code == "opening_in_progress",
                    "1.2.0: the second request is refused");
                await opening;
                Require(session.Restrictions == first, "1.2.0: the first request's choice is kept");
                Require((await OpeningFailure120(() => session.OpenAsync(b, "wrong", keyFile, restrictions: second))).Code == "incorrect_database_credentials" &&
                    session.Restrictions == first, "1.2.0: a failed request changes nothing for the open vault");
                await session.OpenAsync(b, PasswordB, keyFile, restrictions: second);
                Require(session.Restrictions == second, "1.2.0: the next request's choice is applied");
                await session.OpenAsync(b, PasswordB, keyFile);
                Require(!session.Restrictions.Any, "1.2.0: a request without a choice is unrestricted");
            }
            // Cancel A's successor, then open it: the cancelled result never replaces anything.
            using var cancel = new CancellationTokenSource(120);
            Require((await OpeningFailure120(() => session.OpenAsync(b, PasswordB, keyFile, cancellationToken: cancel.Token))).Code == "cancelled", "1.2.0: cancelled switch");
            Require((await session.OpenAsync(b, PasswordB, keyFile)).Name == "Synthetic B", "1.2.0: the switch works when repeated");
            session.CancelOpening();
            Require(await IsOpen120(session), "1.2.0: a cancel with nothing opening does nothing");
        }
    }

    private static async Task<bool> IsOpen120(VaultSession session)
    {
        try { await session.GroupsAsync(); return true; }
        catch (Exception error) when (error is VaultOperationException or InvalidOperationException) { return false; }
    }
}
