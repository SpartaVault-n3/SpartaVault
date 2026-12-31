using System.Text;
using System.Text.RegularExpressions;

namespace Sparta.Core;

/// <summary>A managed-storage folder or Windows credential that Sparta is about to create.</summary>
public enum ManagedResourceKind { Folder, Credential }

/// <summary>Names one managed resource: a full folder path, or a Credential Manager target name.</summary>
public readonly record struct ManagedResource(ManagedResourceKind Kind, string Name);

/// <summary>
/// Reports, before they are created, the managed-storage folders and Windows credentials Sparta creates. Only the
/// packaged synthetic workflow check observes it, to record what its own process creates (issue #11 cleanup ownership).
/// The observer can be set once per process and runs before creation: if it throws, the resource is not created.
/// </summary>
public static class ManagedResourceCreation
{
    private static Action<ManagedResource>? observer;

    public static void Observe(Action<ManagedResource> value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (Interlocked.CompareExchange(ref observer, value, null) is not null)
            throw new InvalidOperationException("Managed resource creation is already observed.");
    }

    internal static bool Observed => Volatile.Read(ref observer) is not null;

    internal static void BeforeCreate(ManagedResourceKind kind, string name) =>
        Volatile.Read(ref observer)?.Invoke(new(kind, name));
}

/// <summary>Counts from one cleanup pass over a synthetic run's ledger.</summary>
public sealed record SyntheticCleanupResult(int Credentials, int Folders, int Absent, int Refused, int Failed, int Entries)
{
    public override string ToString() =>
        $"check_residue_removed credentials={Credentials} folders={Folders} absent={Absent} refused={Refused} failed={Failed} ledger_entries={Entries}";
}

/// <summary>
/// The write-ahead ownership ledger of one synthetic verification run. Each folder or credential is recorded and flushed
/// to disk before Sparta creates it, so the ledger names everything the run created, including a resource whose creation
/// was interrupted, and nothing created by another process. Cleanup deletes only ledger entries, only inside Sparta's
/// managed areas, never one a real profile refers to, and treats a missing resource as already removed, so it can be
/// repeated after an interruption. A malformed ledger removes nothing.
/// </summary>
public sealed class SyntheticResourceLedger
{
    private const string Magic = "sparta-synthetic-ledger v1 run=";
    private static readonly Regex CredentialTarget = new(
        "^SpartaVault080:(ManagedKey|LocalVaultEnvelope):v1:([0-9a-f]{32}):[0-9a-f]{32}\\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex OpaqueName = new("^[0-9a-f]{32}\\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private readonly object gate = new();
    private readonly string path;

    private SyntheticResourceLedger(string path, Guid run) { this.path = path; Run = run; }

    public Guid Run { get; }

    /// <summary>Starts a new ledger. An existing file is never reused or overwritten.</summary>
    public static SyntheticResourceLedger Create(string path, Guid run)
    {
        if (run == Guid.Empty) throw new ArgumentException("A run identifier is required.");
        using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
        {
            stream.Write(Encoding.UTF8.GetBytes(Magic + run.ToString("N") + "\n"));
            stream.Flush(flushToDisk: true);
        }
        return new(path, run);
    }

    /// <summary>Records one resource before it is created. A failure propagates and so prevents the creation.</summary>
    public void Record(ManagedResource resource)
    {
        if (resource.Name.Length is 0 or > 1024 || resource.Name.AsSpan().IndexOfAny('\r', '\n') >= 0)
            throw new ArgumentException("Invalid managed resource name.");
        var line = (resource.Kind == ManagedResourceKind.Folder ? "folder " : "credential ") + resource.Name + "\n";
        lock (gate)
        {
            using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
            stream.Write(Encoding.UTF8.GetBytes(line));
            stream.Flush(flushToDisk: true);
        }
    }

    /// <summary>
    /// Reads a ledger for the given run. A final line without its line feed is a record whose write was interrupted, so
    /// its resource was never created and it is ignored. Any other irregularity rejects the whole ledger.
    /// </summary>
    public static IReadOnlyList<ManagedResource> Read(string path, Guid run)
    {
        var text = Encoding.UTF8.GetString(File.ReadAllBytes(path));
        var complete = text.LastIndexOf('\n') is var end and >= 0 ? text[..(end + 1)] : "";
        var lines = complete.Split('\n')[..^1];
        if (lines.Length == 0 || lines[0] != Magic + run.ToString("N"))
            throw new InvalidDataException("The synthetic ownership ledger does not belong to this run.");
        var resources = new List<ManagedResource>();
        foreach (var line in lines.Skip(1))
        {
            if (line.StartsWith("folder ", StringComparison.Ordinal) && line.Length > 7)
                resources.Add(new(ManagedResourceKind.Folder, line[7..]));
            else if (line.StartsWith("credential ", StringComparison.Ordinal) && line.Length > 11)
                resources.Add(new(ManagedResourceKind.Credential, line[11..]));
            else
                throw new InvalidDataException("The synthetic ownership ledger is malformed.");
        }
        return resources;
    }

    /// <summary>
    /// Removes the ledger's resources. <paramref name="managedRoot"/> is Sparta's %LOCALAPPDATA%\SpartaVault080; only
    /// direct children of its Vaults and ManagedKeys areas with opaque names qualify, never a reparse point, and never a
    /// folder or credential of a profile in <paramref name="protectedIds"/> (the user's real profiles).
    /// </summary>
    public static SyntheticCleanupResult Discard(IReadOnlyList<ManagedResource> owned, string managedRoot,
        IReadOnlySet<string> protectedIds, Func<string, bool?> deleteCredential)
    {
        int credentials = 0, folders = 0, absent = 0, refused = 0, failed = 0;
        var areas = new[] { Path.Combine(managedRoot, "Vaults"), Path.Combine(managedRoot, "ManagedKeys") };
        bool Qualifies(string path)
        {
            if (!Path.IsPathFullyQualified(path)) return false;
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var parent = Path.GetDirectoryName(full);
            var name = Path.GetFileName(full);
            return parent is not null && areas.Any(area => ManagedStorage.PathEquals(area, parent)) &&
                OpaqueName.IsMatch(name) && !protectedIds.Contains(name);
        }
        var ownedRoots = owned.Where(item => item.Kind == ManagedResourceKind.Folder && Qualifies(item.Name))
            .Select(item => Path.TrimEndingDirectorySeparator(Path.GetFullPath(item.Name)) + Path.DirectorySeparatorChar).ToArray();
        // Credentials first, then folders, outer folders before the folders nested in them.
        foreach (var resource in owned.Distinct().OrderBy(item => item.Kind == ManagedResourceKind.Folder ? item.Name.Length : -1))
        {
            if (resource.Kind == ManagedResourceKind.Credential)
            {
                var match = CredentialTarget.Match(resource.Name);
                if (!match.Success || protectedIds.Contains(match.Groups[2].Value)) { refused++; continue; }
                // true: deleted; null: not present (never created, or removed by an earlier pass); false: failed.
                switch (deleteCredential(resource.Name))
                {
                    case true: credentials++; break;
                    case null: absent++; break;
                    default: failed++; break;
                }
                continue;
            }

            if (!Qualifies(resource.Name))
            {
                // A nested folder (for example an envelope generation) goes with its owned parent; one whose parent is
                // not owned, such as a folder inside a real vault's folder, is never removed on its own.
                var nested = Path.IsPathFullyQualified(resource.Name) ? Path.GetFullPath(resource.Name) : null;
                if (nested is not null && ownedRoots.Any(root => nested.StartsWith(root, StringComparison.OrdinalIgnoreCase)))
                {
                    if (Directory.Exists(nested)) failed++; else absent++;
                }
                else refused++;
                continue;
            }
            var full = Path.GetFullPath(resource.Name);
            FileAttributes attributes;
            try { attributes = File.GetAttributes(full); }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { absent++; continue; }
            if ((attributes & FileAttributes.Directory) == 0 || (attributes & FileAttributes.ReparsePoint) != 0) { refused++; continue; }
            try { Directory.Delete(full, recursive: true); folders++; }
            catch (DirectoryNotFoundException) { absent++; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { failed++; }
        }
        return new(credentials, folders, absent, refused, failed, owned.Count);
    }
}
