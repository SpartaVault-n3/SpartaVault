using System.Net.Http;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>A WebDAV vault downloaded for adding to this computer, held encrypted until it is authenticated and saved.</summary>
public sealed class RemoteVaultDownload
{
    internal RemoteVaultDownload(VaultSession owner, Uri resource, Snapshot encrypted, PilotOperation? log = null)
    {
        Owner = owner;
        Resource = resource;
        Encrypted = encrypted;
        Log = log;
    }
    internal VaultSession Owner { get; }
    internal Uri Resource { get; }
    internal Snapshot Encrypted { get; }
    internal PilotOperation? Log { get; }
    internal bool Completed { get; set; }
    public string FileName => Uri.UnescapeDataString(Resource.Segments[^1]);
    public long EncryptedBytes => Encrypted.Bytes.Length;
    public string Endpoint => Resource.AbsoluteUri;
}

// VaultSession, part: creating vaults, importing, and adding existing local or WebDAV vaults.
public sealed partial class VaultSession
{
    public static string DefaultVaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080", "LocalVaults");

    public async Task<RemoteVaultDownload> DownloadRemoteAsync(string endpoint, string webDavUser, string webDavPassword,
        CancellationToken cancellationToken = default, HttpMessageHandler? transport = null, SessionRestrictions? restrictions = null)
    {
        RequireDownloadAllowed(restrictions ?? SessionRestrictions.None);
        try
        {
            using var client = VaultSync.Connect(webDavUser, webDavPassword, transport);
            return await DownloadRemoteAsync(endpoint, client, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not (VaultOperationException or OperationCanceledException))
        {
            var failure = PilotOperation.Describe(error, cancellationToken);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
    }

    /// <summary>D-095-09: the vault address for a file name inside a WebDAV folder. Throws an IOException with a
    /// user-facing message when either part is unsafe.</summary>
    public static Uri WebDavVaultAddress(string folder, string fileName) => VaultSync.VaultInFolder(folder, fileName);

    /// <summary>D-095-09: the KDBX files in a WebDAV folder, so the user can pick one instead of typing its address.</summary>
    public async Task<IReadOnlyList<RemoteVaultFile>> ListRemoteVaultsAsync(string folder, string webDavUser, string webDavPassword,
        CancellationToken cancellationToken = default, HttpMessageHandler? transport = null)
    {
        try
        {
            using var client = VaultSync.Connect(webDavUser, webDavPassword, transport);
            return await ListRemoteVaultsAsync(folder, client, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not (VaultOperationException or OperationCanceledException))
        {
            var failure = PilotOperation.Describe(error, cancellationToken);
            throw new VaultOperationException(failure.Code, failure.Message);
        }
    }

    internal static async Task<IReadOnlyList<RemoteVaultFile>> ListRemoteVaultsAsync(string folder, HttpClient client, CancellationToken token)
    {
        var location = VaultSync.ParseFolder(folder);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(40));
        return await new Dav(client, location, null, token).ListFolder("folder_listing", deadline.Token).ConfigureAwait(false);
    }

    internal async Task<RemoteVaultDownload> DownloadRemoteAsync(string endpoint, HttpClient client, CancellationToken token)
    {
        var resource = VaultSync.ParseResource(endpoint);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(40));
        var log = new PilotLog(PilotLog.DefaultFolder).Begin();
        var snapshot = await new Dav(client, resource, log, token).Get("onboarding_download", deadline.Token).ConfigureAwait(false);
        if (snapshot is null)
            throw new PilotFailure("remote_missing", "No vault was found at this WebDAV URL.");
        Snapshot.RequireVault(snapshot.Bytes);
        KdbxFile.RequireSupportedFormat(snapshot.Bytes);
        return new(this, resource, snapshot, log);
    }

    public Task<VaultSummary> CompleteManagedRemoteAsync(RemoteVaultDownload download, Guid directory, Guid profile, string password,
        string? keyFile = null, bool usePassword = true, CancellationToken cancellationToken = default, string? webDavUser = null)
    {
        // 1.1 B1: a new protected copy goes to the folder chosen in Settings (verified now), recorded in the profile.
        var copyRoot = ManagedVaults.Default.NewCopyRoot();
        var destination = ManagedVaults.Default.Destination(directory, copyRoot);
        return CompleteRemoteAsync(download, destination, password, keyFile, usePassword, null,
            cancellationToken, () => ManagedVaults.Default.Provision(directory, profile, copyRoot),
            new(profile, download.FileName, destination, download.Endpoint, webDavUser,
                ManagedVaultDirectory: directory, ManagedRoot: copyRoot));
    }

    internal Task<VaultSummary> CompleteRemoteAsync(RemoteVaultDownload download, string destination, string password,
        string? keyFile, bool usePassword, string? stateRoot, CancellationToken cancellationToken,
        Func<LocalVaultEnvelope>? buildEnvelope = null, VaultProfile? managedProfile = null) =>
        RunOpen(cancellationToken =>
        {
            if (!ReferenceEquals(download.Owner, this) || download.Completed)
                throw new PilotFailure("invalid_download", "Download the remote vault again before opening it.");
            if (!Path.IsPathFullyQualified(destination) || !destination.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
                throw new PilotFailure("invalid_destination", "Choose an absolute local destination ending in .kdbx.");
            destination = Path.GetFullPath(destination);
            if (File.Exists(destination))
                throw new PilotFailure("destination_exists", "A local file already exists. Choose a new name or open the existing local copy.");

            var key = ReadCredentials(password, keyFile, usePassword, cancellationToken);
            Vault? pending = null;
            var handedOff = false;
            try
            {
                using (var authenticated = Vault.Authenticate(download.Encrypted, key, cancellationToken, download.Log, "remote"))
                    authenticated.RequireWritable();
                // 1.2.0 WP1: the vault that is open stays open until the new copy is installed and adopted. A cancel or failure before
                // that leaves it exactly as it was; AdoptOpened closes it.
                SaveBeforeSwitch(cancellationToken);
                var folder = Path.GetDirectoryName(destination)!;
                if (string.Equals(folder, DefaultVaultDirectory, StringComparison.OrdinalIgnoreCase))
                    PrivateDirectory.Ensure(folder);
                cancellationToken.ThrowIfCancellationRequested();
                pending = Vault.InstallNewCopy(destination, key, download.Encrypted, cancellationToken, buildEnvelope?.Invoke());
                if (managedProfile is not null) TwoInputSync.Seed(pending, download.Resource, managedProfile.WebDavUser, download.Encrypted.Hash);
                else if (!pending.Baseline(download.Resource, stateRoot, null)
                    .Commit(download.Encrypted, download.Encrypted, WriteProtection.None, "onboarding_authenticated_get"))
                    throw new PilotFailure("onboarding_baseline_failed",
                        "The encrypted local copy was retained. The baseline could not be saved, so no profile or active vault was created.");
                download.Completed = true;
                // Installed and seeded: past this point the copy is kept and adopted, also when cancelled. A lock closes it next.
                var summary = AdoptOpened(pending, CancellationToken.None, SessionRestrictions.None, managedProfile, download.Log?.Id);
                handedOff = true;
                return summary;
            }
            finally
            {
                if (!handedOff)
                {
                    if (pending is null) key.Dispose();
                    else pending.Dispose();
                }
            }
        }, cancellationToken);
}
