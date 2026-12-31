using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.2.0 WP1, after the independent review: what a lock or cancel does while Windows Hello is asked, while a WebDAV vault is
// added and while a managed copy is recovered. Every interruption is placed at a named step, not by time. Synthetic data only.
internal static partial class CoreChecks
{
    /// <summary>The software stand-in, whose signature arrives when the check says so.</summary>
    private sealed class DelayedHello(SoftwareHello inner) : IHelloKeyProvider
    {
        internal TaskCompletionSource<byte[]?>? Answer;
        internal TaskCompletionSource Asked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal byte[]? Signature;
        public Task<bool> IsAvailableAsync() => inner.IsAvailableAsync();
        public Task<HelloKeyCreation> CreateAsync(string name) => inner.CreateAsync(name);
        public Task DeleteAsync(string name) => inner.DeleteAsync(name);
        public Task<bool> ExistsAsync(string name) => inner.ExistsAsync(name);
        public async Task<byte[]?> SignAsync(string name, byte[] data)
        {
            Signature = await inner.SignAsync(name, data);
            if (Answer is null) return Signature;
            Asked.TrySetResult();
            return await Answer.Task;
        }
        internal void Delay() => (Answer, Asked) = (new(), new(TaskCreationOptions.RunContinuationsAsynchronously));
    }

    private static async Task OpeningHello120(string folder, string vault, string other, string otherKey)
    {
        // Generous: only a wait that never ends reaches it.
        var limit = TimeSpan.FromSeconds(20);
        var profiles = new ProfileStore(Path.Combine(folder, "hello-settings.json"));
        var profile = profiles.Save(new(Guid.NewGuid(), "Synthetic A", vault, null, null));
        var manager = new ManagedVaults(() => folder, new MemoryCredentials(), Path.Combine(folder, "sync"));
        using var tpm = new SyntheticTpm();
        var hello = new DelayedHello(new SoftwareHello(tpm));
        var pins = new[] { tpm.RootPin };
        var released = new List<KdbxKey>();
        var unlock = new HelloUnlock(() => Path.Combine(folder, "hello"), hello)
        {
            Managed = manager,
            VerifyAttestation = creation => HelloAttestation.Verify(creation, pins, DateTimeOffset.UtcNow),
            KeyReleased = released.Add
        };
        await using var session = new VaultSession();
        await session.OpenAsync(vault, PasswordA);
        await unlock.EnrollAsync(session, profile, PasswordA, null, true, null, false);

        // Windows Hello answers after a lock, after a cancel, or fails after a cancel. Another vault is open meanwhile.
        foreach (var how in new[] { "lock", "cancel", "cancel, then a failure" })
        {
            await session.OpenAsync(other, PasswordB, otherKey);
            hello.Delay();
            using var cancel = new CancellationTokenSource();
            var told = false;
            var opening = unlock.UnlockAsync(session, profiles, profile, cancel.Token, () => told = true);
            await hello.Asked.Task.WaitAsync(limit);
            Require((await OpeningFailure120(() => session.OpenAsync(vault, PasswordA))).Code == "opening_in_progress",
                "1.2.0 review: the wait for Windows Hello is part of the opening");
            if (how == "lock") await session.LockAsync().WaitAsync(limit); else cancel.Cancel();
            Require((await OpeningFailure120(() => opening.WaitAsync(limit))).Code == "cancelled", $"1.2.0 review: {how}: the wait ends without an answer");
            Require(await IsOpen120(session) == (how != "lock"), $"1.2.0 review: {how}: locked at once, or the open vault stays open");
            // Only now the user answers the prompt.
            var signature = hello.Signature!;
            Require(signature.Any(value => value != 0), "1.2.0 review: the late answer is a real one");
            if (how.EndsWith("failure", StringComparison.Ordinal)) hello.Answer!.SetException(new VaultOperationException("hello_key_missing", "late"));
            else
            {
                hello.Answer!.SetResult(signature);
                Require(signature.All(value => value == 0), $"1.2.0 review: {how}: the late answer is cleared");
            }
            Require(!told && released.Count == 0 && unlock.Status(profile.Id).Enrolled, $"1.2.0 review: {how}: the late answer releases no key and turns nothing off");
            if (how == "lock") Require(!await IsOpen120(session), "1.2.0 review: a late answer never unlocks");
            else Require((await session.PropertiesAsync()).Name == "Synthetic B", "1.2.0 review: the open vault is unchanged");
            await session.LockAsync();
        }
        hello.Answer = null;

        // The key is released: it is wiped when the callback fails, when it cancels, and when the opening is cancelled afterwards.
        foreach (var how in new[] { "throws", "cancels", "locks" })
        {
            released.Clear();
            using var cancel = new CancellationTokenSource();
            Task? locking = null;
            var opening = unlock.UnlockAsync(session, profiles, profile, cancel.Token, () =>
            {
                if (how == "throws") throw new InvalidOperationException("synthetic callback failure");
                if (how == "cancels") cancel.Cancel(); else locking = session.LockAsync();
            });
            var failure = "";
            try { await opening; } catch (Exception error) { failure = error.GetType().Name; }
            await (locking ?? Task.CompletedTask);
            Require(failure == (how == "throws" ? nameof(InvalidOperationException) : nameof(TaskCanceledException)) || how != "throws" && failure == nameof(OperationCanceledException),
                $"1.2.0 review: the callback {how}: {failure}");
            Require(released.Count == 1 && released[0].Wiped && !await IsOpen120(session), $"1.2.0 review: the callback {how}: the released key is wiped");
        }
        released.Clear();
        var opened = await unlock.UnlockAsync(session, profiles, profile, restrictions: new SessionRestrictions(true, false));
        Require(opened?.Name == "Synthetic A" && session.Restrictions == new SessionRestrictions(true, false), "1.2.0 review: Windows Hello opens afterwards, with its own choice");
        await session.LockAsync();
        Require(released.Single().Wiped, "1.2.0 review: a lock wipes the key the vault received");
    }

    private static async Task OpeningOnboarding120(string folder, string current)
    {
        const string password = "Synthetic onboarding 120";
        using var key = KdbxKey.Create(password);
        using var model = KdbxDocument.Create("Synthetic remote", Quick);
        var remote = new Snapshot(KdbxFile.Save(model, key));
        var state = Path.Combine(folder, "onboarding-state");
        foreach (var how in new[] { "cancel before", "lock before", "failure before", "cancel after", "lock after" })
        {
            await using var session = new VaultSession();
            await session.OpenAsync(current, PasswordA);
            var unsaved = await session.CreateGroupAsync((await session.GroupsAsync())[0].Id, "Synthetic edit " + how);
            var destination = Path.Combine(folder, "added " + how + ".kdbx");
            var download = new RemoteVaultDownload(session, Remote, remote, null);
            using var cancel = new CancellationTokenSource();
            Task? locking = null;
            void Interrupt()
            {
                if (how.StartsWith("cancel", StringComparison.Ordinal)) cancel.Cancel();
                else if (how.StartsWith("lock", StringComparison.Ordinal)) locking = session.LockAsync();
                else throw new IOException("synthetic storage failure");
            }
            var before = how.EndsWith("before", StringComparison.Ordinal);
            if (!before) session.BeforeAdopt = _ => Interrupt();
            var adding = session.CompleteRemoteAsync(download, destination, password, null, true, state, cancel.Token,
                before ? () => { Interrupt(); return null!; } : null);
            var failure = await OpeningFailure120(() => adding);
            await (locking ?? Task.CompletedTask);
            session.BeforeAdopt = null;
            Require(File.Exists(destination) == !before, $"1.2.0 review: adding, {how}: the copy exists only when it was installed");
            if (before) Require(failure.Code.Length > 0, $"1.2.0 review: adding, {how}: not reported as done");
            else Require(failure.Code.Length == 0 && (await adding).Name == "Synthetic remote", $"1.2.0 review: adding, {how}: the installed copy is reported");
            if (locking is not null) Require(!await IsOpen120(session), $"1.2.0 review: adding, {how}: ends locked");
            else if (before) Require((await session.GroupsAsync()).Any(group => group.Id == unsaved), $"1.2.0 review: adding, {how}: the vault that was open is still open");
            else Require((await session.PropertiesAsync()).Name == "Synthetic remote", $"1.2.0 review: adding, {how}: the new vault is open");
        }
    }

    private static async Task OpeningRecovery120(string folder)
    {
        const string password = "Synthetic recovery 120";
        using var key = KdbxKey.Create(password);
        using var model = KdbxDocument.Create("Synthetic managed", Quick);
        Add(model, "Synthetic first");
        var initial = Save(model, key);
        Add(model, "Synthetic second");
        var newer = Save(model, key);
        foreach (var step in new[] { "credential_provisioned", "candidate_verified", "anchor_committed", "adopt" })
            foreach (var locks in new[] { false, true })
            {
                var area = Directory.CreateDirectory(Path.Combine(folder, "recovery " + step + locks)).FullName;
                var source = Path.Combine(area, "source.kdbx");
                Vault.SaveEncryptedCopy(source, initial);
                var profiles = new ProfileStore(Path.Combine(area, "profiles.json"));
                var credentials = new MemoryCredentials();
                var manager = new ManagedVaults(() => Directory.CreateDirectory(Path.Combine(area, "managed")).FullName, credentials);
                var keys = new ManagedKeys(() => Path.Combine(area, "keyfiles"), credentials, _ => { });
                var profile = profiles.Save(new(Guid.NewGuid(), "Synthetic managed", source, Remote.AbsoluteUri, "test"));
                await using var session = new VaultSession();
                Task<VaultSummary> Open() => session.OpenProfileAsync(profiles, profile, keys, manager, password, null, true, false, default);
                for (var time = 0; time < 2; time++)
                {
                    await Open();
                    await session.LockAsync();
                    profile = profiles.List().Single(item => item.Id == profile.Id);
                }
                bool Marked() => Directory.GetFiles(area, "restore-review.json", SearchOption.AllDirectories).Length > 0;
                var active = Hash(profile.VaultPath);
                var download = new RemoteVaultDownload(session, Remote, newer, null);
                using var cancel = new CancellationTokenSource();
                Task? locking = null;
                void Interrupt() { if (locks) locking = session.LockAsync(); else cancel.Cancel(); }
                manager.RecoveryStep = at => { if (at == step) Interrupt(); };
                if (step == "adopt") session.BeforeAdopt = _ => Interrupt();
                var recovering = session.RecoverManagedProfileAsync(profiles, profile, manager, password, null, true, null, download, cancel.Token);
                var failure = await OpeningFailure120(() => recovering);
                await (locking ?? Task.CompletedTask);
                (manager.RecoveryStep, session.BeforeAdopt) = (null, null);
                var name = $"1.2.0 review: recovery, {(locks ? "lock" : "cancel")} at {step}: ";
                var committed = step is "anchor_committed" or "adopt";
                Require(failure.Code == (committed ? "" : "cancelled"), name + $"reported truthfully ({failure.Code})");
                Require((Hash(profile.VaultPath) == active) == !committed, name + "the existing copy is replaced only by a commit");
                Require(Marked() == committed, name + "a restore is recorded only when it happened");
                Require(await IsOpen120(session) == (committed && !locks), name + "open only when recovered and not locked");
                await session.LockAsync();
                await Open();
                Require(EntryCount(session) == (committed ? 2 : 1), name + "the copy opens with the expected contents");
            }
    }
}
