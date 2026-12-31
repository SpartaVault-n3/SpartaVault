using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Sparta.Core;

/// <summary>
/// Per-vault, per-server sync state: the last server copy Sparta verified, used to tell local edits from remote ones
/// and to detect rollback.
/// </summary>
internal sealed class VerifiedBaseline
{
    private readonly string directory;
    private readonly string url;
    private readonly string identity;
    private readonly PilotOperation? log;

    private readonly LocalVaultEnvelope? envelope;

    public VerifiedBaseline(string vaultPath, Uri remote, string identity, string? root, PilotOperation? log,
        LocalVaultEnvelope? envelope = null)
    {
        this.envelope = envelope;
        root = envelope?.SyncRoot ?? root;
        root ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080", "sync-state");
        url = remote.AbsoluteUri;
        this.identity = identity;
        this.log = log;
        var scope = Snapshot.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(vaultPath) + "\n" + url));
        directory = VaultRecovery.ExtendedPath(Path.Combine(root, scope));
    }

    internal string Manifest => Path.Combine(directory, "verified.json");
    internal string DirectoryPath => directory;
    internal string Url => url;

    /// <summary>
    /// Exactly 64 upper-case hexadecimal digits. Hashes from records become file names, so nothing else may pass
    /// (a pattern ending in "$" would also accept a trailing line break).
    /// </summary>
    internal static bool ValidHash(string? hash) =>
        hash is { Length: 64 } && hash.AsSpan().IndexOfAnyExcept("0123456789ABCDEF") < 0;

    internal static T? ReadRecord<T>(string manifest) where T : class
    {
        using var file = File.OpenRead(manifest);
        if (file.Length > 16384)
            throw new InvalidDataException();
        using var reader = new StreamReader(file);
        return JsonSerializer.Deserialize<T>(reader.ReadToEnd());
    }

    internal static void WriteRecord<T>(string manifest, T record)
    {
        PrivateDirectory.Ensure(Path.GetDirectoryName(manifest)!);
        WriteAtomic(manifest, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(record)));
    }

    internal static bool IsStorageError(Exception error) => error is IOException or UnauthorizedAccessException or InvalidDataException or
        ArgumentException or InvalidOperationException or JsonException or System.Security.SecurityException;

    public (BaselineRecord Record, Snapshot Encrypted)? Read()
    {
        try
        {
            if (!File.Exists(Manifest))
            {
                log?.Write("baseline_unavailable", ("reason", "missing"));
                return null;
            }
            var record = ReadRecord<BaselineRecord>(Manifest);
            if (record is null || record.Schema != 1 || record.Url != url || record.Identity != identity ||
                !ValidHash(record.RemoteHash) || !ValidHash(record.LocalHash))
                throw new InvalidDataException();
            var snapshot = ReadBlob(record.RemoteHash!);
            Snapshot.RequireVault(snapshot.Bytes);
            if (snapshot.Hash != record.RemoteHash)
                throw new InvalidDataException();
            log?.Write("baseline_loaded", ("remote_sha256", snapshot.Hash));
            return (record, snapshot);
        }
        catch (Exception error) when (IsStorageError(error))
        {
            log?.Write("baseline_unavailable", ("reason", "invalid_or_inaccessible"));
            return null;
        }
    }

    public bool Commit(Snapshot local, Snapshot remote, WriteProtection protection, string verification, Action<string>? failurePoint = null)
    {
        try
        {
            PrivateDirectory.Ensure(directory);
            var blob = Blob(remote.Hash);
            if (!File.Exists(blob)) StoreBlob(remote);
            else if (ReadBlob(remote.Hash).Hash != remote.Hash)
            {
                if (envelope is not null) throw new InvalidDataException("Verified baseline snapshot does not match its recorded hash.");
                WriteAtomic(blob, remote.Bytes);
            }
            var info = new BaselineRecord
            {
                Schema = 1, Url = url, Identity = identity, LocalHash = local.Hash, RemoteHash = remote.Hash,
                RemoteETag = remote.Tag?.ToString() is { Length: <= 256 } tag ? tag : null,
                VerifiedUtc = DateTime.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                Operation = log?.Id ?? Guid.NewGuid().ToString("N"),
                Protection = protection.ToString(), Verification = verification
            };
            failurePoint?.Invoke("baseline_manifest_replacement");
            WriteRecord(Manifest, info);
            log?.Write("baseline_committed", ("verification", verification), ("local_sha256", local.Hash), ("remote_sha256", remote.Hash));
            return true;
        }
        catch (Exception error) when (IsStorageError(error))
        {
            log?.Write("baseline_persist_failed", ("reason", "state_storage_unavailable"));
            return false;
        }
    }

    private string Blob(string hash) => Path.Combine(directory, hash + ".kdbx");

    internal Snapshot ReadBlob(string hash) => Vault.ReadFile(Blob(hash), envelope, EnvelopePurpose.Baseline, Binding(hash));

    internal void StoreBlob(Snapshot snapshot)
    {
        PrivateDirectory.Ensure(directory);
        var blob = Blob(snapshot.Hash);
        if (envelope is null && !File.Exists(blob)) WriteAtomic(blob, snapshot.Bytes);
        else if (!File.Exists(blob)) Vault.WriteNewFile(blob, snapshot, envelope, EnvelopePurpose.Baseline, Binding(snapshot.Hash));
        if (ReadBlob(snapshot.Hash).Hash != snapshot.Hash) throw new InvalidDataException("Verified baseline snapshot was modified.");
    }

    private string Binding(string hash) => Path.GetFileName(directory) + ":" + hash;

    internal static void WriteAtomic(string path, byte[] bytes)
    {
        var staged = Path.Combine(Path.GetDirectoryName(path)!, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes, 0, bytes.Length);
                file.Flush(flushToDisk: true);
            }
            if (File.Exists(path))
                File.Replace(staged, path, null);
            else
                File.Move(staged, path);
        }
        finally { if (File.Exists(staged)) File.Delete(staged); }
    }
}

/// <summary>Stored form of a verified baseline.</summary>
internal sealed class BaselineRecord
{
    public BaselineRecord() { }
    public int Schema { get; set; }
    public string? Identity { get; set; }
    public string? Url { get; set; }
    public string? LocalHash { get; set; }
    public string? RemoteHash { get; set; }
    public string? RemoteETag { get; set; }
    public string? VerifiedUtc { get; set; }
    public string? Operation { get; set; }
    public string? Protection { get; set; }
    public string? Verification { get; set; }
}

/// <summary>Creates state folders readable only by the current user.</summary>
internal static class PrivateDirectory
{
    public static void Ensure(string folder)
    {
        if (Directory.Exists(folder))
            return;
        using var user = WindowsIdentity.GetCurrent();
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.AddAccessRule(new FileSystemAccessRule(user.User!, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        acl.CreateDirectory(folder);
    }
}
