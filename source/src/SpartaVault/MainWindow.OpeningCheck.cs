using System.Net;
using System.Net.Http;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: packaged check of opening and refreshing vaults (build verification only).
public sealed partial class MainWindow
{
    // Opening is local-first: the vault is usable at once and its "open" sync runs in the background.
    // Packaged walkthroughs wait for that sync before checking what it did.
    // No background sync is running or queued. The periodic loop itself stays alive between checks.
    private bool BackgroundSyncIdle => activeAutomaticRequest is null && requestedSyncs.Count == 0;

    private async Task WaitForOpenSync(Func<bool> verified, Func<string> phase)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { while (!(BackgroundSyncIdle && verified())) await Task.Delay(50, deadline.Token); }
        catch (OperationCanceledException) { throw new InvalidOperationException("Packaged check did not reach " + phase() + "."); }
    }

    /// <summary>Packaged check only: an in-memory WebDAV server.</summary>
    private sealed class OpeningFixture(byte[] initial) : HttpMessageHandler
    {
        public byte[] Bytes = initial;
        public int Requests;
        public HttpStatusCode Status = HttpStatusCode.OK;
        public bool Offline;
        public bool SimulateTimeout;
        public bool AllowPublication;
        public int VaultPuts;
        public Action<int>? OnGet;
        public Action? OnPut;
        public int Gets;
        public bool RejectCertificate;
        public TaskCompletionSource? Waiting;
        public TaskCompletionSource? DeliverLate;
        // D-095-08: the location is empty until the first PUT. D-095-09: a folder listing for PROPFIND.
        public bool Missing;
        public string? Listing;
        public int Listings;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests++;
            var listing = request.Method.Method == "PROPFIND" && Listing is not null;
            if (request.Headers.Authorization?.Scheme != "Basic" || request.RequestUri?.Host != "example.test" ||
                !AllowPublication && request.Method != HttpMethod.Get && !listing)
                throw new InvalidOperationException("Opening exceeded its authenticated read-only scope.");
            if (listing)
            {
                Listings++;
                return new HttpResponseMessage((HttpStatusCode)207) { Content = new StringContent(Listing!, System.Text.Encoding.UTF8, "application/xml") };
            }
            if (RejectCertificate) throw new HttpRequestException(HttpRequestError.SecureConnectionError, "Synthetic TLS failure");
            if (SimulateTimeout) throw new TaskCanceledException("Synthetic timeout");
            if (Offline) throw new HttpRequestException(HttpRequestError.NameResolutionError, "Synthetic offline");
            if (Waiting is { } waiting)
            {
                waiting.TrySetResult();
                if (DeliverLate is { } late) await late.Task;
                else await Task.Delay(Timeout.Infinite, token);
            }
            if (request.Method == HttpMethod.Get)
            {
                Gets++;
                OnGet?.Invoke(Gets);
                if (Missing) return new HttpResponseMessage(HttpStatusCode.NotFound);
                return new HttpResponseMessage(Status) { Content = new ByteArrayContent(Bytes) };
            }
            if (request.Method == HttpMethod.Put && request.RequestUri.AbsolutePath.EndsWith(".kdbx", StringComparison.Ordinal))
            {
                OnPut?.Invoke();
                VaultPuts++;
                Missing = false;
                Bytes = await request.Content!.ReadAsByteArrayAsync(token);
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }
            return new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
        }
    }

    private async Task<int> CheckRestartedProfile(string folder)
    {
        var vault = Path.Combine(folder, "keyed.kdbx");
        // The release walkthrough replaced demo.key through Change key file (D-095-12); the profile follows the new file.
        var key = Path.Combine(folder, "Renamed demo key.key");
        profileStore = new ProfileStore(Path.Combine(folder, "packaged-ux-settings.json"));
        if (profileStore.FindByVaultPath(vault) is not { } saved || saved.KeyFilePath != key ||
            saved.Endpoint != "https://example.test/restart.kdbx") return 1;
        var bytes = await File.ReadAllBytesAsync(vault);
        using var server = new OpeningFixture(bytes);
        openingTransport = server;
        try
        {
            await OpenSavedProfile(saved, "Synthetic UI fixture!", saved.KeyFilePath, true);
            await WaitForOpenSync(() => server.Requests >= 1 && profileStore.FindByVaultPath(vault) is { LastVerified: not null },
                () => $"the background open verification (requests {server.Requests})");
            var migrated = profileStore.FindByVaultPath(vault);
            if (migrated is not { ManagedVaultDirectory: not null, LastVerified: not null, LastSync: null } ||
                migrated.OriginalVaultPath != vault || model.Active?.Path != migrated.VaultPath || server.Requests != 1) return 1;
            var expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
            var actual = await model.Session.LocalEncryptedHashAsync();
            return expected == actual ? 0 : 1;
        }
        finally { await model.Session.DisposeAsync(); }
    }

    // Opening is local-first (CORRECTION-095): the authenticated local copy is usable at once, and the "open" sync runs
    // in the background. Each case checks what that background sync did, never that it blocked the opening.
    private async Task ExerciseOpeningRefresh(string folder, VaultProfile saved, string password,
        OpeningFixture server, Func<string, Task> capture)
    {
        var original = saved.OriginalVaultPath ?? saved.VaultPath;
        var initialPuts = server.VaultPuts;
        async Task<int> Open()
        {
            var before = server.Requests;
            await OpenSavedProfile(profileStore.FindByVaultPath(original)!, password, null, true);
            if (!model.IsUnlocked || !model.CanEditVault || !NewEntryCommand.IsEnabled)
                throw new InvalidOperationException("Opening did not make the authenticated local copy editable at once.");
            await WaitForOpenSync(() => server.Requests > before,
                () => $"the background open sync (requests {server.Requests - before}, status {model.SyncStatus})");
            return server.Requests - before;
        }
        async Task VerifyLocal(string expected)
        {
            if (await model.Session.LocalEncryptedHashAsync() != expected)
                throw new InvalidOperationException("Unexpected local database replacement.");
        }
        void RequireStatus(string text, string failure)
        {
            if (!model.SyncStatus.Contains(text, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"{failure} (status {model.SyncStatus}).");
        }

        static string Hash(byte[] bytes) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));

        // A peer change on the server is adopted in the background, without publication.
        var peerPath = Path.Combine(folder, "peer.kdbx");
        await File.WriteAllBytesAsync(peerPath, server.Bytes);
        await using var peer = new VaultSession();
        var remote = await peer.OpenAsync(peerPath, password);
        await peer.CreateGroupAsync(remote.RootGroup, "Peer group");
        await peer.SaveAsync();
        server.Bytes = await File.ReadAllBytesAsync(peerPath);
        await Open();
        await VerifyLocal(Hash(server.Bytes));
        if (server.VaultPuts != initialPuts || !model.CanEditVault ||
            !(await model.Session.GroupsAsync()).Any(g => g.Name == "Peer group"))
            throw new InvalidOperationException("Remote-only opening should adopt exact bytes without publication.");
        var pending = await model.Session.LocalEncryptedHashAsync();

        // Offline: the local copy stays readable and editable, and the status says so.
        server.Offline = true;
        await Open();
        RequireStatus("Offline", "Offline opening did not report the offline state");
        if (!model.CanEditVault || !NewEntryCommand.IsEnabled)
            throw new InvalidOperationException("Offline opening disabled local editing.");
        await VerifyLocal(pending);
        await capture("20-offline-open");
        server.Offline = false;

        // Failures that are not offline are reported as such; the local copy is untouched and stays editable.
        server.Status = HttpStatusCode.Unauthorized;
        await Open();
        RequireStatus("authentication failed", "Sign-in status missing");
        server.Status = HttpStatusCode.OK;
        server.RejectCertificate = true;
        await Open();
        RequireStatus("identity could not be verified", "TLS status missing");
        server.RejectCertificate = false;
        var otherPath = Path.Combine(folder, "unrelated.kdbx");
        await using (var different = new VaultSession())
            await different.CreateAsync(otherPath, "Unrelated synthetic vault", password);
        server.Bytes = await File.ReadAllBytesAsync(otherPath);
        await Open();
        await VerifyLocal(pending);
        RequireStatus("identity", "Identity failure was hidden");
        server.Bytes = [1, 2, 3];
        await Open();
        await VerifyLocal(pending);
        if (model.SyncStatus.Contains("Offline")) throw new InvalidOperationException("Invalid KDBX reported as offline.");
        server.SimulateTimeout = true;
        await Open();
        await VerifyLocal(pending);
        RequireStatus("Offline", "Remote timeout did not fall back to the local copy");
        if (!model.CanEditVault) throw new InvalidOperationException("Remote timeout disabled local editing.");
        server.SimulateTimeout = false;

        // A slow server never holds up opening: the vault is usable while the check waits, and a late answer
        // that arrives after Lock is discarded.
        server.Bytes = await File.ReadAllBytesAsync(peerPath);
        server.Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        server.DeliverLate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await OpenSavedProfile(profileStore.FindByVaultPath(original)!, password, null, true);
        await server.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(10));
        if (!model.IsUnlocked || !model.CanEditVault)
            throw new InvalidOperationException("A slow server held up opening.");
        await VerifyLocal(pending);
        await capture("21-open-while-checking-remote");
        await RequestLock();
        server.DeliverLate.SetResult();
        for (var attempt = 0; model.IsUnlocked && attempt < 100; attempt++) await Task.Delay(30);
        if (model.IsUnlocked) throw new InvalidOperationException("Late opening result survived lock.");
        server.Waiting = null;
        server.DeliverLate = null;

        var count = server.Requests;
        await OpenSavedProfile(profileStore.FindByVaultPath(original)!, password, null, true, localOnly: true);
        await VerifyLocal(pending);
        if (server.Requests != count) throw new InvalidOperationException("Local-only opening used the network.");
    }
}
