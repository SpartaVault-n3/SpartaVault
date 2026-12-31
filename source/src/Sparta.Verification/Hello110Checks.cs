using System.Security.Cryptography;
using System.Text;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>
/// 1.1 D1: Windows Hello quick unlock with a software stand-in for the Hello key (the TPM mechanism itself was validated by
/// prototypes/HelloKeyWrap in the test account). Synthetic vaults and a temporary folder only; no Credential Manager writes.
/// </summary>
internal static partial class CoreChecks
{
    private sealed class SoftwareHello(SyntheticTpm tpm) : IHelloKeyProvider
    {
        public bool Available = true, CancelNext, DeleteFails, DeleteNoop, ExistsFails, NoAttestation;
        public SyntheticTpm.Flaw Flaw = SyntheticTpm.Flaw.None;
        public readonly Dictionary<string, RSA> Keys = [];
        public int Created, Signs, Deletes;
        public Task<bool> IsAvailableAsync() => Task.FromResult(Available);
        public Task<HelloKeyCreation> CreateAsync(string name)
        {
            var rsa = RSA.Create(2048);
            if (Keys.Remove(name, out var replaced)) replaced.Dispose();
            Keys[name] = rsa;
            Created++;
            // Like the Windows provider: Windows reports no attestation (software key); Core then deletes the key.
            if (NoAttestation) throw new VaultOperationException("hello_not_hardware_backed", "not TPM-backed");
            return Task.FromResult(tpm.Attest(rsa, Flaw));
        }
        public Task<byte[]?> SignAsync(string name, byte[] data)
        {
            Signs++;
            if (CancelNext) { CancelNext = false; return Task.FromResult<byte[]?>(null); }
            if (!Keys.TryGetValue(name, out var rsa)) throw new VaultOperationException("hello_key_missing", "missing");
            return Task.FromResult<byte[]?>(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        public Task DeleteAsync(string name)
        {
            if (DeleteFails) throw new System.Runtime.InteropServices.COMException("injected deletion failure");
            if (DeleteNoop) return Task.CompletedTask;
            if (Keys.Remove(name, out var removed)) { removed.Dispose(); Deletes++; }
            return Task.CompletedTask;
        }
        public Task<bool> ExistsAsync(string name) =>
            ExistsFails ? throw new System.Runtime.InteropServices.COMException("injected query failure") : Task.FromResult(Keys.ContainsKey(name));
    }
    internal static async Task Hello110()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-hello-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try { await CheckHello(folder); }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static async Task CheckHello(string folder)
    {
        static async Task<string?> Code(Func<Task> action)
        {
            try { await action(); return null; }
            catch (VaultOperationException error) { return error.Code; }
        }
        const string password = "Synthetic Hello fixture";
        var keyFile = Path.Combine(folder, "synthetic.key");
        File.WriteAllBytes(keyFile, RandomNumberGenerator.GetBytes(32));
        var storage = Directory.CreateDirectory(Path.Combine(folder, "Vaults")).FullName;
        var manager = new ManagedVaults(() => storage, new MemoryCredentials(), Path.Combine(folder, "sync"));
        var keys = new ManagedKeys(() => folder, new MemoryCredentials(), _ => { });
        var profiles = new ProfileStore(Path.Combine(folder, "settings.json"));
        using var tpm = new SyntheticTpm();
        var hello = new SoftwareHello(tpm);
        var pins = new[] { tpm.RootPin };
        var unlock = new HelloUnlock(() => Path.Combine(folder, "hello"), hello)
        {
            Managed = manager,
            VerifyAttestation = creation => HelloAttestation.Verify(creation, pins, DateTimeOffset.UtcNow)
        };
        CheckAttestationVerifier(tpm);

        // A standalone vault with password and key file.
        var path = Path.Combine(folder, "Family.kdbx");
        byte[] composite;
        using (var key = KdbxKey.Create(password, true, File.ReadAllBytes(keyFile)))
        {
            composite = key.CopyComposite();
            using var vault = Vault.Create(path, "Hello", key.CopyComposite() is var copy ? KdbxKey.FromComposite(copy) : null!, default, Quick);
            CryptographicOperations.ZeroMemory(copy);
            vault.SetEntry(new(null, vault.Document.Identity, "Synthetic entry", "demo", "https://example.test", "", "synthetic"));
            vault.Save();
        }
        var profile = profiles.Save(new(Guid.NewGuid(), "Hello local", path, null, null) { UsesKeyFile = true });
        await using var session = new VaultSession();

        Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "vault_locked",
            "D1: enrollment needs the vault open");
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
        hello.Available = false;
        Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_unavailable" &&
                hello.Created == 0, "D1: Hello unavailable: nothing is created");
        hello.Available = true;
        Require(await Code(() => unlock.EnrollAsync(session, profile, "wrong password", keyFile, true, null, false)) == "incorrect_database_credentials" &&
                await Code(() => unlock.EnrollAsync(session, profile, password, null, true, null, false)) == "incorrect_database_credentials" &&
                hello.Created == 0, "D1: full credentials (password and key file) are proven before any Hello key is created");
        hello.NoAttestation = true;
        Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_not_hardware_backed" &&
                hello.Keys.Count == 0 && unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: false },
            "D1: a key without TPM attestation is refused and its deletion confirmed; no software-only fallback");
        hello.NoAttestation = false;
        foreach (var flaw in new[] { SyntheticTpm.Flaw.OtherKey, SyntheticTpm.Flaw.BadSignature, SyntheticTpm.Flaw.Exportable,
                     SyntheticTpm.Flaw.UntrustedRoot, SyntheticTpm.Flaw.NotAik, SyntheticTpm.Flaw.Truncated, SyntheticTpm.Flaw.NoChain })
        {
            hello.Flaw = flaw;
            var signsBefore = hello.Signs;
            Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_not_hardware_backed" &&
                    hello.Keys.Count == 0 && hello.Signs == signsBefore && unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: false },
                $"D1: attestation flaw {flaw}: Core refuses (fail closed) before any signature, and deletes the key");
        }
        hello.Flaw = SyntheticTpm.Flaw.None;
        // Deleting the refused key fails: the refusal is still reported, and the deletion stays pending until confirmed.
        hello.Flaw = SyntheticTpm.Flaw.OtherKey;
        hello.DeleteFails = true;
        Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_not_hardware_backed" &&
                hello.Keys.Count == 1 && unlock.Status(profile.Id).RevocationPending && unlock.PendingRevocations().Contains(profile.Id),
            "D1: when the refused key cannot be deleted, a retryable revocation is kept");
        hello.DeleteFails = false;
        hello.Flaw = SyntheticTpm.Flaw.None;
        Require((await unlock.RetryPendingRevocationsAsync()).Count == 0 && hello.Keys.Count == 0 &&
                unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: false }, "D1: the retry deletes the key and confirms it");
        hello.CancelNext = true;
        Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_cancelled" &&
                hello.Keys.Count == 0 && !unlock.Status(profile.Id).Enrolled, "D1: cancelling enrollment leaves nothing behind");

        var vaultBefore = Hash(path);
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        Require(Hash(path) == vaultBefore && !(await session.CommitChangesAsync("check")).Changed,
            "D1: turning Windows Hello on changes nothing in the vault, so there is nothing to synchronize");
        var record = Directory.GetFiles(Path.Combine(folder, "hello")).Single();
        var stored = File.ReadAllBytes(record);
        Require(unlock.Status(profile.Id).Enrolled && hello.Keys.Count == 1 &&
                stored.AsSpan().IndexOf(composite) < 0 && stored.AsSpan().IndexOf(Encoding.UTF8.GetBytes(password)) < 0 &&
                stored.AsSpan().IndexOf(File.ReadAllBytes(keyFile)) < 0,
            "D1: enrolled; the record holds no composite key, password or key-file bytes (wrapped and DPAPI-protected)");
        await session.LockAsync();

        var signs = hello.Signs;
        var opened = await unlock.UnlockAsync(session, profiles, profile);
        Require(opened?.Path == path && hello.Signs == signs + 1, "D1: Hello unlock opens the vault without the password or key file");
        await session.LockAsync();
        Require((await unlock.UnlockAsync(session, profiles, profile))?.Path == path && hello.Signs == signs + 2,
            "D1: after locking, Hello is asked again (nothing cached)");
        await session.LockAsync();
        hello.CancelNext = true;
        Require(await unlock.UnlockAsync(session, profiles, profile) is null && unlock.Status(profile.Id).Enrolled,
            "D1: cancelling Hello returns to the password; the enrollment stays");
        Require((await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default)).Path == path,
            "D1: password and key file still unlock");
        await session.LockAsync();

        // Tampered record: refused and turned off.
        var tampered = (byte[])stored.Clone();
        tampered[^5] ^= 1;
        File.WriteAllBytes(record, tampered);
        Require(await Code(() => unlock.UnlockAsync(session, profiles, profile)) == "hello_record_invalid" &&
                !unlock.Status(profile.Id).Enrolled && hello.Keys.Count == 0, "D1: a damaged record turns Hello off and deletes its key");

        // Hello or TPM reset: the key is gone.
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        await session.LockAsync();
        hello.Keys.Clear();
        Require(await Code(() => unlock.UnlockAsync(session, profiles, profile)) == "hello_reset" && !unlock.Status(profile.Id).Enrolled,
            "D1: a reset Hello key turns Hello off and asks for the password");

        // Re-enrolling replaces the previous key; credentials changed elsewhere turn Hello off.
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        var first = hello.Keys.Values.Single();
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        Require(hello.Keys.Count == 1 && !ReferenceEquals(hello.Keys.Values.Single(), first), "D1: enrolling again replaces the previous Hello key");
        await session.LockAsync();
        File.Copy(path, path + ".synthetic-saved");
        using (var changed = Vault.Create(path + ".new", "Hello", KdbxKey.Create("Another synthetic password"), default, Quick)) { }
        File.Move(path + ".new", path, overwrite: true);
        Require(await Code(() => unlock.UnlockAsync(session, profiles, profile)) == "hello_credentials_changed" &&
                !unlock.Status(profile.Id).Enrolled && hello.Keys.Count == 0,
            "D1: when the vault's credentials changed, Hello is turned off and its key deleted");
        File.Move(path + ".synthetic-saved", path, overwrite: true);

        // A record copied to another profile does not decrypt (bound to the profile).
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        await session.LockAsync();
        var other = profiles.Save(new(Guid.NewGuid(), "Other", Path.Combine(folder, "Other.kdbx"), null, null));
        File.Copy(Path.Combine(folder, "hello", profile.Id.ToString("N") + ".hello"), Path.Combine(folder, "hello", other.Id.ToString("N") + ".hello"));
        Require(await Code(() => unlock.UnlockAsync(session, profiles, other)) == "hello_record_invalid" && unlock.Status(profile.Id).Enrolled,
            "D1: a record copied to another vault is refused; the original enrollment is unaffected");

        // Revocation is reported only once Windows confirms the key is gone (Lead-Eng correction).
        foreach (var (label, inject) in new (string, Action<bool>)[]
                 {
                     ("deletion throws", on => hello.DeleteFails = on),
                     ("deletion silently does nothing", on => hello.DeleteNoop = on),
                     ("the existence check fails", on => hello.ExistsFails = on)
                 })
        {
            inject(true);
            Require(await Code(() => unlock.RevokeAsync(profile.Id)) == "hello_revocation_pending" &&
                    unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: true } && hello.Keys.Count == (hello.ExistsFails ? 0 : 1) &&
                    await Code(() => unlock.UnlockAsync(session, profiles, profile)) == "hello_not_enrolled",
                $"D1: when {label}, revocation is not reported as done; Hello can no longer unlock (the wrapped key is gone); it stays pending");
            Require((await unlock.RetryPendingRevocationsAsync()).SequenceEqual([profile.Id]) && unlock.Status(profile.Id).RevocationPending,
                $"D1: when {label}, a retry stays pending");
            await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
            var created = hello.Created;
            Require(await Code(() => unlock.EnrollAsync(session, profile, password, keyFile, true, null, false)) == "hello_revocation_pending" &&
                    hello.Created == created, $"D1: when {label}, turning Hello on again first requires the old key deleted");
            inject(false);
            Require((await unlock.RetryPendingRevocationsAsync()).Count == 0 && hello.Keys.Count == 0 &&
                    unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: false }, $"D1: after {label}, the retry confirms deletion");
            await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
            await session.LockAsync();
        }
        // Credentials changed while the key cannot be deleted: Hello is off, and the message says deletion is pending.
        File.Copy(path, path + ".synthetic-saved");
        using (var changed = Vault.Create(path + ".new", "Hello", KdbxKey.Create("Another synthetic password"), default, Quick)) { }
        File.Move(path + ".new", path, overwrite: true);
        hello.DeleteFails = true;
        string? pendingMessage = null;
        try { await unlock.UnlockAsync(session, profiles, profile); }
        catch (VaultOperationException error) when (error.Code == "hello_credentials_changed") { pendingMessage = error.Message; }
        Require(pendingMessage?.Contains("could not yet confirm") == true && unlock.Status(profile.Id).RevocationPending,
            "D1: an automatic revocation that cannot delete the key says so and stays pending");
        hello.DeleteFails = false;
        File.Move(path + ".synthetic-saved", path, overwrite: true);
        Require((await unlock.RetryPendingRevocationsAsync()).Count == 0 && hello.Keys.Count == 0, "D1: and is completed by the retry");

        // Explicit revocation.
        await session.OpenProfileAsync(profiles, profile, keys, manager, password, keyFile, true, false, default);
        await unlock.EnrollAsync(session, profile, password, keyFile, true, null, false);
        await session.LockAsync();
        await unlock.RevokeAsync(profile.Id);
        Require(unlock.Status(profile.Id) is { Enrolled: false, RevocationPending: false } && hello.Keys.Count == 0 &&
                await Code(() => unlock.UnlockAsync(session, profiles, profile)) == "hello_not_enrolled",
            "D1: turning Hello off removes the record and the Hello key, confirmed");

        // A WebDAV vault's managed copy, offline (no server is contacted by unlock).
        var source = Path.Combine(folder, "Converted.kdbx");
        using (var vault = Vault.Create(source, "Managed", KdbxKey.Create(password), default, Quick)) { }
        var webdav = profiles.Save(new(Guid.NewGuid(), "Hello WebDAV", source, Remote.AbsoluteUri, "synthetic"));
        using (manager.Open(profiles, webdav, KdbxKey.Create(password), default)) { }
        webdav = profiles.List().Single(item => item.Id == webdav.Id);
        await session.OpenProfileAsync(profiles, webdav, keys, manager, password, null, true, false, default);
        await unlock.EnrollAsync(session, webdav, password, null, true, null, false);
        await session.LockAsync();
        opened = await unlock.UnlockAsync(session, profiles, webdav);
        Require(opened?.Path == webdav.VaultPath && File.ReadAllBytes(webdav.VaultPath).AsSpan(0, 4).SequenceEqual("SVE!"u8),
            "D1: Hello unlocks a WebDAV vault's protected copy offline");
        await session.LockAsync();
        await unlock.RevokeAsync(webdav.Id);
        CryptographicOperations.ZeroMemory(composite);
        foreach (var rsa in hello.Keys.Values) rsa.Dispose();
        Console.WriteLine("PASS 1.1 D1 Windows Hello: proof of credentials, verified TPM attestation (9 refusals), cancel, no caching, reset, changed credentials, tampering, binding, confirmed and retryable revocation, WebDAV offline.");
    }

    /// <summary>The production verifier against a synthetic chain: accepts only a complete, bound, TPM-resident key.</summary>
    private static void CheckAttestationVerifier(SyntheticTpm tpm)
    {
        using var key = RSA.Create(2048);
        string[] pins = [tpm.RootPin];
        var now = DateTimeOffset.UtcNow;
        Require(HelloAttestation.Verify(tpm.Attest(key), pins, now) is null, "D1 attestation: a valid synthetic attestation verifies");
        Require(HelloAttestation.Verify(tpm.Attest(key), HelloAttestation.MicrosoftTpmRoots, now) is not null &&
                HelloAttestation.Verify(tpm.Attest(key), [], now) is not null, "D1 attestation: no pinned root, no trust");
        Require(HelloAttestation.Verify(tpm.Attest(key), pins, now.AddYears(10)) is not null, "D1 attestation: an expired chain is refused");
        var bare = tpm.Attest(key);
        Require(HelloAttestation.Verify(bare with { Attestation = bare.Attestation[28..] }, pins, now) is not null,
            "D1 attestation: a PCP blob without Windows' statement wrapper is refused");
        foreach (var flaw in Enum.GetValues<SyntheticTpm.Flaw>().Where(flaw => flaw is not SyntheticTpm.Flaw.None and not SyntheticTpm.Flaw.Sha1Name))
            Require(HelloAttestation.Verify(tpm.Attest(key, flaw), pins, now) is { } reason && reason.Length > 0,
                $"D1 attestation: {flaw} is refused");
        Require(HelloAttestation.Verify(tpm.Attest(key, SyntheticTpm.Flaw.Sha1Name), pins, now) is null,
            "D1 attestation: a TPM name computed with SHA-1 is checked as such");
        var valid = tpm.Attest(key);
        using var stranger = RSA.Create(2048);
        Require(HelloAttestation.Verify(valid with { PublicKey = stranger.ExportSubjectPublicKeyInfo() }, pins, now) is not null,
            "D1 attestation: an attestation for one key does not vouch for another (binding)");
        // Every byte that carries the guarantee: the blob header, the signed certify statement, the signature, the key blob's
        // magic, header size and public size fields, and the certified public area. (The remaining PCP key blob header fields
        // describe private and policy parts the verifier does not use; the key's identity is bound by its certified name.)
        var keyBlobStart = (int)(28 + 24 + BitConverter.ToUInt32(valid.Attestation, 28 + 12) + BitConverter.ToUInt32(valid.Attestation, 28 + 16));
        var bound = Enumerable.Range(0, keyBlobStart).Concat(Enumerable.Range(keyBlobStart, 8)).Concat(Enumerable.Range(keyBlobStart + 16, 4))
            .Concat(Enumerable.Range(keyBlobStart + 56, valid.Attestation.Length - keyBlobStart - 56));
        foreach (var position in bound.Where(position => position % 7 == 0 || position >= keyBlobStart))
        {
            var damaged = (byte[])valid.Attestation.Clone();
            damaged[position] ^= 0x5A;
            Require(HelloAttestation.Verify(valid with { Attestation = damaged }, pins, now) is not null,
                $"D1 attestation: a change at byte {position} is refused");
        }
        Require(HelloAttestation.Verify(valid with { CertificateChain = valid.CertificateChain[..^3] }, pins, now) is not null &&
                HelloAttestation.Verify(valid with { Attestation = [] }, pins, now) is not null,
            "D1 attestation: truncated or missing buffers are refused");
        Require(HelloAttestation.MicrosoftTpmRoots.Count > 0, "D1 attestation: the production pin set is not empty");
        CheckRealAttestation();
    }

    /// <summary>
    /// The production verifier and pins against an attestation captured from a real TPM (test account, public data only),
    /// evaluated at its capture time. Reported as not run when the fixture has not been captured yet.
    /// </summary>
    private static void CheckRealAttestation()
    {
        var path = Environment.GetEnvironmentVariable("SPARTA_HELLO_FIXTURE") is { Length: > 0 } outside
            ? outside : Path.Combine(AppContext.BaseDirectory, "Fixtures", "hello-attestation-fixture.json");
        if (!File.Exists(path))
        {
            Console.WriteLine("NOT RUN 1.1 D1 real TPM attestation: fixture not captured yet (prototypes/HelloKeyWrap --capture in the test account).");
            return;
        }
        using var json = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        var root = json.RootElement;
        var real = new HelloKeyCreation(Convert.FromBase64String(root.GetProperty("publicKey").GetString()!),
            Convert.FromBase64String(root.GetProperty("attestation").GetString()!),
            Convert.FromBase64String(root.GetProperty("certificateChain").GetString()!));
        var at = DateTimeOffset.Parse(root.GetProperty("captured").GetString()!, System.Globalization.CultureInfo.InvariantCulture);
        Require(HelloAttestation.Verify(real, HelloAttestation.MicrosoftTpmRoots, at) is null,
            "D1 real TPM: the production verifier and pinned Microsoft TPM root accept the captured attestation");
        using var stranger = RSA.Create(2048);
        Require(HelloAttestation.Verify(real with { PublicKey = stranger.ExportSubjectPublicKeyInfo() }, HelloAttestation.MicrosoftTpmRoots, at) is not null,
            "D1 real TPM: the captured attestation does not vouch for another key");
        var damaged = (byte[])real.Attestation.Clone();
        damaged[40] ^= 1;
        Require(HelloAttestation.Verify(real with { Attestation = damaged }, HelloAttestation.MicrosoftTpmRoots, at) is not null,
            "D1 real TPM: a modified certify statement is refused");
        Console.WriteLine("PASS 1.1 D1 real TPM attestation: captured device evidence verifies with the production pins; binding and tampering refused.");
    }
}
