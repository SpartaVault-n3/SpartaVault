using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>End-to-end workflow checks (create, save, sync, recover) across Core.</summary>
internal static class WorkflowChecks
{
    private const string Password = "Sparta 070 synthetic fixtures only";
    private static readonly Uri Resource = new("https://isolated.invalid/remote.kdbx");
    private static readonly KdbxSettings Quick = new(KdbxCipher.Aes256, KdbxDerivation.Aes, false, 10);

    internal static async Task Run(string folder)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        using var key = KdbxKey.Create(Password);
        using var model = KdbxDocument.Create("Disposable remote fixture", Quick);
        var seed = new Snapshot(KdbxFile.Save(model, key));
        var path = Path.Combine(folder, "onboarded.kdbx");
        var stateRoot = Path.Combine(folder, "state");
        var before = watch.ElapsedMilliseconds;
        await using var session = new VaultSession();
        using var endpoint = new Endpoint(seed.Bytes);
        using var http = new HttpClient(endpoint);
        var ticket = await session.DownloadRemoteAsync(Resource.AbsoluteUri, http, CancellationToken.None);
        Equal(endpoint.Gets == 1 && endpoint.Writes == 0 && ticket.EncryptedBytes == seed.Bytes.Length, "read-only one-GET onboarding");
        await Reject<VaultOperationException>(() => session.CompleteRemoteAsync(ticket, path, "wrong password", null, true, stateRoot, default),
            "invalid master key");
        Equal(!File.Exists(path), "wrong key creates no copy");
        File.WriteAllBytes(path, [1, 2, 3]);
        await Reject<VaultOperationException>(() => session.CompleteRemoteAsync(ticket, path, Password, null, true, stateRoot, default),
            "existing local file");
        Equal(File.ReadAllBytes(path).SequenceEqual(new byte[] { 1, 2, 3 }), "existing bytes preserved");
        File.Delete(path);
        var summary = await session.CompleteRemoteAsync(ticket, path, Password, null, true, stateRoot, default);
        Equal(Vault.ReadFile(path).Hash == seed.Hash &&
            new VerifiedBaseline(path, Resource, Convert.ToHexString(summary.RootGroup.ToByteArray()), stateRoot, null).Read()?.Encrypted.Hash == seed.Hash &&
            endpoint.Gets == 1 && endpoint.Writes == 0, "copy and baseline use exact remote bytes");
        await Reject<VaultOperationException>(() => session.CompleteRemoteAsync(ticket, Path.Combine(folder, "reused.kdbx"), Password, null, true, stateRoot, default),
            "a completed ticket cannot be reused");
        using (var cached = new HttpClient(new Endpoint(seed.Bytes) { Age = 2 }))
            await Reject<PilotFailure>(() => session.DownloadRemoteAsync(Resource.AbsoluteUri, cached, default), "cached onboarding");
        using (var denied = new HttpClient(new Endpoint(seed.Bytes) { Status = HttpStatusCode.Unauthorized }))
            await Reject<PilotFailure>(() => session.DownloadRemoteAsync(Resource.AbsoluteUri, denied, default), "WebDAV authentication");
        using (var missing = new HttpClient(new Endpoint(seed.Bytes) { Status = HttpStatusCode.NotFound }))
            await Reject<PilotFailure>(() => session.DownloadRemoteAsync(Resource.AbsoluteUri, missing, default), "missing remote");
        using (var bad = new HttpClient(new Endpoint([10, 11, 12])))
            await Reject<InvalidDataException>(() => session.DownloadRemoteAsync(Resource.AbsoluteUri, bad, default), "malformed remote");
        Equal((await session.PropertiesAsync()).Settings == Quick &&
            (await session.PropertiesAsync()).ProtectedStream == "ChaCha20", "legacy AES-KDF properties report authenticated settings");
        var policy = new PasswordOptions(12, ApprovedSymbols: "@!", Excluded: "@", ExcludeAmbiguous: true);
        for (var i = 0; i < 50; i++)
        {
            var sample = PasswordTools.Generate(policy);
            Equal(sample.Length == 12 && sample.Contains('!') && sample.Any(char.IsAsciiDigit) &&
                sample.Any(char.IsAsciiLetterUpper) && sample.Any(char.IsAsciiLetterLower) &&
                !sample.Any("0Oo1lI|@".Contains), "required classes and exclusions");
        }
        foreach (var invalid in new[] { policy with { Excluded = "@!" }, policy with { Length = 11 },
            policy with { Upper = false, Lower = false, Digits = false, Symbols = false } })
        {
            try { PasswordTools.Validate(invalid); throw new InvalidOperationException("Accepted impossible policy."); }
            catch (ArgumentException) { }
        }
        await CreationSettings(folder);
        await EntryTemplatesAndMovement(folder);
        await CompositeOnboarding(folder, stateRoot);
        Console.WriteLine($"PASS onboarding: exact copy, GET only, password plus key file, offline reopening, and rejection cases ({watch.ElapsedMilliseconds - before} ms including filesystem and failures).");

        var group = await session.CreateGroupAsync(summary.RootGroup, "Synthetic group");
        var child = await session.CreateGroupAsync(group, "Nested");
        await Reject<VaultOperationException>(() => session.MoveGroupAsync(group, child), "no hierarchy cycles");
        await session.RenameGroupAsync(group, "Renamed parent");
        var other = await session.CreateGroupAsync(summary.RootGroup, "Destination");
        await session.MoveGroupAsync(child, other);
        Equal((await session.GroupsAsync()).Any(row => row.Id == child && row.ParentId == other), "group parent persisted");
        var entry = await session.UpdateEntryAsync(new(null, child, "Disposable item", "tester", "", "", "synthetic entry secret",
            Template: EntryTemplate.CreditCard));
        Equal((await session.DetailsAsync(entry)).CustomFields.Contains("Card Number"), "standard template fields");
        await session.UpdateEntryAsync(new(entry, child, "Disposable item", "tester", "", "", ""));
        Equal(!(await session.DetailsAsync(entry)).HasPassword, "explicit empty password");
        await session.UpdateEntryAsync(new(entry, child, "Disposable item", "tester", "", "", null));
        Equal(!(await session.DetailsAsync(entry)).HasPassword && (await session.RevisionDetailsAsync(entry)).Count >= 2,
            "blank and unchanged password are distinguished, history recorded");

        var a = Path.Combine(folder, "référence.txt");
        var b = Path.Combine(folder, "replace.bin");
        var empty = Path.Combine(folder, "empty.txt");
        File.WriteAllBytes(a, "synthetic exact text"u8.ToArray());
        File.WriteAllBytes(b, [0, 1, 42, 255]);
        File.WriteAllBytes(empty, []);
        await session.ImportAttachmentAsync(entry, a);
        await session.ImportAttachmentAsync(entry, empty);
        await Reject<VaultOperationException>(() => session.ImportAttachmentAsync(entry, a), "duplicate attachment refused");
        Equal((await session.PreviewAttachmentAsync(entry, "référence.txt")).SequenceEqual("synthetic exact text"u8.ToArray()),
            "view exact original bytes");
        await session.RenameAttachmentAsync(entry, "référence.txt", "renamed.txt");
        await session.ReplaceAttachmentAsync(entry, "renamed.txt", b);
        await session.RemoveAttachmentAsync(entry, "empty.txt");
        var duplicate = await session.DuplicateEntryAsync(entry);
        await session.SaveAsync();
        await session.LockAsync();
        await session.OpenAsync(path, Password);
        var exported = Path.Combine(folder, "exported.bin");
        await session.ExportAttachmentAsync(duplicate, "renamed.txt", exported);
        Equal(File.ReadAllBytes(exported).SequenceEqual(new byte[] { 0, 1, 42, 255 }) &&
            (await session.AttachmentsAsync(entry)).Single().Bytes == 4, "reopen preserves exact binary bytes and shared references");
        var revisions = await session.RevisionDetailsAsync(entry);
        Equal(revisions.Any(item => item.ChangedFields.Contains("Attachments")), "attachment history retained");

        await session.DeleteGroupAsync(child, false);
        Equal((await session.DetailsAsync(entry)).InRecycleBin, "recycling group preserves its entries");
        await Reject<VaultOperationException>(() => session.DeleteGroupAsync(child, true), "cannot permanently delete populated group");
        await session.RestoreFromRecycleAsync(child, true);
        Equal(!(await session.DetailsAsync(entry)).InRecycleBin, "restore group with entries intact");
        await session.DeleteEntryAsync(duplicate);
        await Reject<VaultOperationException>(() => session.DeleteEntryAsync(duplicate), "permanent delete needs explicit consent");
        await session.RestoreFromRecycleAsync(duplicate, false);
        Equal(!(await session.DetailsAsync(duplicate)).InRecycleBin, "restore entry");
        await session.DeleteEntryAsync(duplicate);
        await session.DeleteEntryAsync(duplicate, allowPermanent: true);
        await session.SaveAsync();
        Equal((await session.SearchAsync()).All(item => item.Id != duplicate), "permanent entry deletion");

        var copies = await session.RecoveryAsync();
        var original = copies.First(item => item.Hash == seed.Hash);
        var inspection = await session.InspectSnapshotAsync(original);
        Equal(inspection.Entries == 0 && inspection.Hash == seed.Hash, "read-only authenticated recovery inspection");
        var copied = Path.Combine(folder, "export-recovery.kdbx");
        await session.ExportSnapshotAsync(original, copied);
        Equal(Vault.ReadFile(copied).Hash == seed.Hash, "encrypted recovery export");
        await Reject<VaultOperationException>(() => session.RestoreSnapshotAsync(original, "not confirmed"), "restore needs explicit proof");
        var prior = Vault.ReadFile(path);
        await session.RestoreSnapshotAsync(original, original.Hash);
        Equal(Vault.ReadFile(path).Hash == seed.Hash && (await session.RecoveryAsync()).Any(item => item.Hash == prior.Hash),
            "restore preserves the prior active encrypted vault");
        using var restored = Vault.Open(path, KdbxKey.Create(Password), default);
        using var divergent = new HttpClient(new Endpoint(prior.Bytes));
        var stopped = await VaultSync.Run(restored, divergent, Resource, new SyncOptions(SyncMode.Intelligent, true) { StateDirectory = stateRoot }, default);
        Equal(stopped.Review?.Reason == SyncReviewReason.RestoredVault && Vault.ReadFile(path).Hash == seed.Hash,
            "restored historical copy cannot be published automatically");

        var store = new ProfileStore(Path.Combine(folder, "settings.json"));
        var profile = new VaultProfile(Guid.NewGuid(), "Disposable", path, Resource.AbsoluteUri, "disposable-user");
        const string fixtureSecret = "disposable-webdav-secret";
        store.Save(profile, fixtureSecret);
        Equal(store.ReadWebDavPassword(profile.Id) == fixtureSecret &&
            !File.ReadAllText(Path.Combine(folder, "settings.json")).Contains(fixtureSecret, StringComparison.Ordinal), "DPAPI profile credential");
        var alternatePath = Path.Combine(folder, ".", Path.GetFileName(path).ToUpperInvariant());
        var foundProfile = store.FindByVaultPath(alternatePath);
        Equal(foundProfile?.Id == profile.Id && foundProfile?.VaultPath == path &&
            store.FindByVaultPath(Path.Combine(folder, "other", Path.GetFileName(path))) is null &&
            store.FindByVaultPath(Path.Combine(folder, "other-vault.kdbx")) is null,
            "profile resolution uses normalized Windows path and returns the saved path and scope");
        Equal(store.ReadWebDavPassword(profile) == fixtureSecret &&
            store.ReadWebDavPassword(profile with { Endpoint = "https://wrong.invalid/remote.kdbx" }) is null &&
            store.ReadWebDavPassword(profile with { WebDavUser = "other-user" }) is null &&
            store.ReadWebDavPassword(profile with { VaultPath = Path.Combine(folder, "different.kdbx") }) is null,
            "existing encrypted credentials must match the expected profile scope");
        var rememberedKey = Path.Combine(folder, "onboard-composite.key");
        store.Save(profile with { KeyFilePath = rememberedKey });
        Equal(store.List().Single().KeyFilePath == rememberedKey && store.ReadWebDavPassword(profile.Id) == fixtureSecret,
            "retaining a key path does not change DPAPI scope");
        store.Save(profile with { Endpoint = "https://other.invalid/remote.kdbx", KeyFilePath = null });
        Equal(store.ReadWebDavPassword(profile.Id) is null && store.List().Single().KeyFilePath is null && File.Exists(rememberedKey),
            "changed credential scope and key-path removal leave the original key file intact");
        store.SavePreferences(new(10, 2, 35, 30));
        Equal(store.Preferences().ClipboardSeconds == 35 && store.Preferences().WorkingFolder is null, "existing settings remain readable");
        var newPreferences = store.Preferences() with { WorkingFolder = folder, RememberLastVaultFolder = true,
            LastVaultFolder = folder, KeyFileFolder = folder };
        store.SavePreferences(newPreferences);
        Equal(new ProfileStore(Path.Combine(folder, "settings.json")).Preferences() == newPreferences,
            "working and key-file browsing folders survive a new store instance");
        store.Remove(profile.Id);
        Equal(store.List().Count == 0 && File.Exists(path), "profile removal preserves encrypted file");

        var duplicateXml = "<KeyFile><Meta><Version>1.0</Version><Version>1.0</Version></Meta><Key><Data>" +
            Convert.ToBase64String(new byte[32]) + "</Data></Key></KeyFile>";
        await Reject<InvalidDataException>(() => Task.Run(() => KdbxKey.Create("", false, Encoding.UTF8.GetBytes(duplicateXml))),
            "duplicate XML key-file field");
        const string malformed = "<?xml version=\"1.0\" encoding=\"utf-16\"?><KeyFile><Meta>";
        var utf16 = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(malformed)).ToArray();
        await Reject<InvalidDataException>(() => Task.Run(() => KdbxKey.Create("", false, utf16)), "malformed UTF-16 key file");
        var same = new Endpoint(seed.Bytes);
        using var matching = new HttpClient(same);
        var failedCommit = new SyncOptions(SyncMode.LocalOnly)
        {
            StateDirectory = stateRoot,
            FailurePoint = step => { if (step == "baseline_manifest_replacement") throw new IOException("Synthetic durability fault."); }
        };
        Equal((await VaultSync.Run(restored, matching, Resource, failedCommit, default)).Result == SyncResult.VerifiedStatePending &&
            new VaultRecovery(path, null).RestoreReviewPending, "restore barrier persists if matching baseline commit fails");
        Equal((await VaultSync.Run(restored, matching, Resource, failedCommit with { FailurePoint = null }, default)).Result == SyncResult.AlreadyCurrent &&
            !new VaultRecovery(path, null).RestoreReviewPending, "verified matching baseline clears restore barrier");
        Console.WriteLine($"PASS workflows: nested groups, templates, entry recycle, attachment CRUD and exact binary, recovery and DPAPI ({watch.ElapsedMilliseconds} ms).");
    }

    private static async Task CreationSettings(string folder)
    {
        await using var session = new VaultSession();
        var defaults = KdbxSettings.Default;
        Equal(defaults is { Cipher: KdbxCipher.Aes256, Derivation: KdbxDerivation.Argon2id, Rounds: 4,
            MemoryBytes: 64 * 1024 * 1024, Parallelism: 2, ArgonVersion: 0x13 }, "new vault defaults retained");
        var path = Path.Combine(folder, "new-encryption.kdbx");
        await Reject<VaultOperationException>(() => session.CreateAsync(path, "Legacy creation", Password, settings: Quick),
            "new application vault rejects AES-KDF");
        var custom = defaults with { Cipher = KdbxCipher.ChaCha20, Derivation = KdbxDerivation.Argon2d,
            MemoryBytes = 32 * 1024, Rounds = 2, Parallelism = 2 };
        await Reject<VaultOperationException>(() => session.CreateAsync(path, "Invalid creation", Password,
            settings: custom with { Parallelism = 16 }), "new application vault rejects out-of-policy parameters");
        Equal(!File.Exists(path), "invalid creation leaves destination absent");
        var created = await session.CreateAsync(path, "Synthetic creation", Password, settings: custom);
        await session.LockAsync();
        Equal((await session.OpenAsync(path, Password)).RootGroup == created.RootGroup &&
            (await session.PropertiesAsync()).Settings == custom, "custom cipher and KDF reopen exactly");
        Equal(await custom.BenchmarkAsync() >= TimeSpan.Zero, "one bounded synthetic benchmark");
        await Reject<OperationCanceledException>(() => custom.BenchmarkAsync(new CancellationToken(true)), "benchmark respects cancellation");
        Console.WriteLine("PASS 0.9 creation: defaults, Argon2d/ChaCha20, invalid input, authenticated legacy properties and benchmark cancellation.");
    }

    private static async Task EntryTemplatesAndMovement(string folder)
    {
        await using var session = new VaultSession();
        var file = Path.Combine(folder, "entry-move.kdbx");
        using var model = KdbxDocument.Create("Synthetic move", Quick);
        using var key = KdbxKey.Create(Password);
        var id = Guid.NewGuid();
        var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(id)), KdbxDocument.Times(DateTimeOffset.UtcNow));
        model.RootGroup.Add(entry);
        KdbxDocument.SetField(entry, "Title", "External protected title", true);
        KdbxDocument.SetField(entry, "Unrelated field", "Synthetic external value", true);
        await File.WriteAllBytesAsync(file, KdbxFile.Save(model, key));
        var opened = await session.OpenAsync(file, Password);
        var target = await session.CreateGroupAsync(opened.RootGroup, "Target");
        await session.MoveEntryAsync(id, target);
        await session.SaveAsync();
        using (var reopened = KdbxFile.Open(await File.ReadAllBytesAsync(file), key))
        {
            var moved = reopened.FindEntry(id)!;
            Equal(KdbxDocument.Id(moved.Parent!) == target && moved.Element("History") is null &&
                KdbxDocument.IsProtected(EntryTemplates.ValueElement(moved, "Title")!) &&
                KdbxDocument.Field(moved, "Unrelated field") == "Synthetic external value",
                "move-only operation preserves UUID, history and field protection");
        }

        var values = new Dictionary<string, string> { ["Card Number"] = "synthetic card data", ["Cardholder"] = "Sample holder" };
        await session.UpdateEntryAsync(new(id, target, "External protected title", "", "", "", null,
            Template: EntryTemplate.CreditCard, TemplateValues: values));
        await session.UpdateEntryAsync(new(id, target, "External protected title", "", "", "New note", null,
            Template: EntryTemplate.SecureNote, TemplateValues: new Dictionary<string, string>()));
        await session.SaveAsync();
        await session.LockAsync();
        await session.OpenAsync(file, Password);
        var fields = await session.TemplateValuesAsync(id);
        Equal((await session.DetailsAsync(id)).Template == EntryTemplate.SecureNote &&
            fields.Single(field => field.Name == "Cardholder").Text == "Sample holder" &&
            fields.Single(field => field.Name == "Card Number") is { Protected: true, Text: null } &&
            await session.RevealCustomFieldAsync(id, "Card Number") == "synthetic card data" &&
            await session.RevealCustomFieldAsync(id, "Unrelated field") == "Synthetic external value",
            "template switching retains known and external fields and masks protected values");
        Console.WriteLine("PASS 0.9 entries: encrypted move-only metadata, template values, switching and protected fields.");
    }

    private static async Task CompositeOnboarding(string folder, string stateRoot)
    {
        var keyBytes = Enumerable.Range(1, 32).Select(index => (byte)index).ToArray();
        var keyFile = Path.Combine(folder, "onboard-composite.key");
        var differentKeyFile = Path.Combine(folder, "onboard-wrong.key");
        var local = Path.Combine(folder, "onboard-composite.kdbx");
        File.WriteAllBytes(keyFile, keyBytes);
        File.WriteAllBytes(differentKeyFile, new byte[32]);
        using var credentials = KdbxKey.Create(Password, keyFile: keyBytes);
        using var source = KdbxDocument.Create("Disposable composite fixture", Quick);
        var encrypted = new Snapshot(KdbxFile.Save(source, credentials));

        await using var session = new VaultSession();
        using (var endpoint = new Endpoint(encrypted.Bytes))
        using (var response = new HttpClient(endpoint, disposeHandler: false))
        {
            var ticket = await session.DownloadRemoteAsync(Resource.AbsoluteUri, response, default);
            await Reject<VaultOperationException>(() => session.CompleteRemoteAsync(ticket, local, Password,
                differentKeyFile, true, stateRoot, default), "wrong key file");
            Equal(!File.Exists(local), "a rejected key file must not create the local vault");
            var opened = await session.CompleteRemoteAsync(ticket, local, Password, keyFile, true, stateRoot, default);
            var identity = Convert.ToHexString(opened.RootGroup.ToByteArray());
            Equal(Vault.ReadFile(local).Hash == encrypted.Hash &&
                new VerifiedBaseline(local, Resource, identity, stateRoot, null).Read()?.Encrypted.Hash == encrypted.Hash &&
                endpoint.Gets == 1 && endpoint.Writes == 0, "composite onboarding verifies exact bytes and never writes remotely");
        }
        await session.LockAsync();
        var offline = await session.OpenAsync(local, Password, keyFile);
        Equal(offline.RootGroup == source.Identity && offline.CanEdit && Vault.ReadFile(local).Hash == encrypted.Hash,
            "offline reopening with password and key file preserves downloaded ciphertext");
    }

    private static void Equal(bool value, string message)
    {
        if (!value) throw new InvalidOperationException("0.7.0 workflow: " + message);
    }

    private static async Task Reject<T>(Func<Task> action, string message) where T : Exception
    {
        try { await action(); }
        catch (T) { return; }
        throw new InvalidOperationException("Expected refusal: " + message);
    }

    internal sealed class Endpoint(byte[] bytes) : HttpMessageHandler
    {
        internal int Gets { get; private set; }
        internal int Writes { get; private set; }
        internal int Age { get; init; }
        internal HttpStatusCode Status { get; init; } = HttpStatusCode.OK;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (request.Method != HttpMethod.Get)
            {
                Writes++;
                throw new InvalidOperationException("Read-only fixture received a write.");
            }
            Gets++;
            var response = new HttpResponseMessage(Status) { Content = new ByteArrayContent(bytes) };
            if (Age > 0) response.Headers.Age = TimeSpan.FromSeconds(Age);
            response.Headers.ETag = new EntityTagHeaderValue("\"" + Snapshot.ComputeHash(bytes) + "\"");
            return Task.FromResult(response);
        }
    }
}
