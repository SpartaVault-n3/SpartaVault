using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using System.Net.Http;
using System.Text.Json;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>How much the diagnostic log records.</summary>
public enum DiagnosticLevel { Normal, Detailed, Verbose }

/// <summary>Size and retention of the saved diagnostic logs.</summary>
public sealed record DiagnosticStorage(long Bytes, DateTimeOffset? Oldest, bool LimitedByStorage);

/// <summary>
/// Public entry point to the sanitized diagnostic log: session identity, export, clearing, and the few events the app
/// records directly.
/// </summary>
public static class VaultDiagnostics
{
    public static void Configure(DiagnosticLevel level, int retentionDays) => PilotLog.Configure(level, retentionDays);
    public static DiagnosticLevel EffectiveLevel => PilotLog.EffectiveLevel;
    public static void RecordConfigurationChange() => new PilotLog(PilotLog.DefaultFolder).Begin()
        .Write("logging_configuration_changed", ("reason", EffectiveLevel.ToString()));
    public static void RecordDraftRetained() => new PilotLog(PilotLog.DefaultFolder).Begin().Write("entry_draft_retained");
    public static void RecordVaultSettingsSaved() => new PilotLog(PilotLog.DefaultFolder).Begin().Write("vault_settings_saved");
    public static string Export() => new PilotLog(PilotLog.DefaultFolder).Export();
    public static string ExportCurrentSession() => new PilotLog(PilotLog.DefaultFolder).Export(currentSessionOnly: true);
    public static bool HasWriteFailure => PilotLog.HasWriteFailure;
    public static void IdentifySession(string build, bool synthetic, string? sourceCommit = null) => PilotLog.IdentifySession(build, synthetic, sourceCommit);
    public static void Clear() => new PilotLog(PilotLog.DefaultFolder).Clear();
    public static DiagnosticStorage Storage() => new PilotLog(PilotLog.DefaultFolder).Storage();
    public static void ExportTo(string path, bool currentSessionOnly) =>
        new PilotLog(PilotLog.DefaultFolder).ExportTo(path, currentSessionOnly);
    public static void RecordEditorSaveStage(string stage) => new PilotLog(PilotLog.DefaultFolder).Begin()
        .Write("editor_save_stage", ("stage", stage));
    public static void RecordAutomaticSync(string stage, string reason, int attempt = 0, long delayMs = 0,
        LocalSaveReceipt? save = null) =>
        new PilotLog(PilotLog.DefaultFolder).Begin().Write("sync_scheduling", ("stage", stage), ("reason", reason),
            ("attempt", attempt), ("delay_ms", delayMs), ("save_operation", save?.OperationId),
            ("sync_operation", save?.SynchronizationId), ("generation_after_sha256", save?.Generation));

    // Website icon decisions, by counts only: no site, address or entry title is ever written.
    public static void RecordWebsiteIcons(string stage, string reason, int entries = 0)
    {
        if (stage.Length > 32 || reason.Length > 48 || !(stage + reason).All(c => char.IsAsciiLetterLower(c) || c == '_')) return;
        new PilotLog(PilotLog.DefaultFolder).Begin().Write("website_icons", ("stage", stage), ("reason", reason), ("entry_count", entries));
    }

    /// <summary>1.1.9: whether Windows tells Sparta about session locks, and each lock it asked for. Fixed names and
    /// numbers only. Recorded at every logging level.</summary>
    public static void RecordSessionLock(string stage, string reason, int attempts = 0, int error = 0)
    {
        if (stage.Length > 32 || reason.Length > 48 || !(stage + reason).All(c => char.IsAsciiLetterLower(c) || c == '_')) return;
        new PilotLog(PilotLog.DefaultFolder).Begin().Write(PilotLog.SessionLockEvent, ("stage", stage), ("reason", reason), ("count", attempts), ("hresult", error));
    }

    public static void RecordWorkspaceFailure(string operation, string reason)
    {
        if (operation.Length > 64 || reason.Length > 64 ||
            !operation.All(char.IsAsciiLetterOrDigit) || !reason.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')) return;
        new PilotLog(PilotLog.DefaultFolder).Begin().Write("workspace_failed", ("stage", operation), ("reason", reason));
    }
}

/// <summary>An internal failure with a stable code; VaultSession turns it into a VaultOperationException for the app.</summary>
internal sealed class PilotFailure(string code, string message, string? stage = null, bool conclusiveCapabilityFailure = false, Exception? inner = null) : IOException(message, inner)
{
    public string Code { get; } = code;
    public string? Stage { get; } = stage;
    public bool ConclusiveCapabilityFailure { get; } = conclusiveCapabilityFailure;
    internal IReadOnlyList<Guid>? ConflictEntries { get; init; }
}

/// <summary>
/// The sanitized JSON-lines log: an allow-list of fields and value checks keep secrets, addresses and names out of
/// every record.
/// </summary>
internal sealed class PilotLog
{
    private static readonly object Gate = new();
    private readonly Func<DateTimeOffset> clock;
    private static readonly string Session = Guid.NewGuid().ToString("N");
    private static string sessionBuild = "Core";
    private static string? sessionCommit;
    private static bool syntheticSession = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0])
        .Equals("Sparta.Verification", StringComparison.OrdinalIgnoreCase);
    private static volatile bool writeFailed;
    internal static bool HasWriteFailure => writeFailed;

    internal static void IdentifySession(string build, bool synthetic, string? sourceCommit = null)
    {
        if (build.Length > 120 || !build.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+'))
            throw new ArgumentException("Invalid diagnostics build identifier.", nameof(build));
        lock (Gate)
        {
            sessionBuild = build;
            sessionCommit = sourceCommit is { Length: 40 } && sourceCommit.All(char.IsAsciiHexDigit) ? sourceCommit : null;
            syntheticSession = synthetic;
        }
    }
    internal const string SessionLockEvent = "session_lock_protection";
    private const string Prefix = "SpartaVault-sanitized-";
    private const string DayFormat = "yyyy-MM-dd";
    internal const int MaxFileBytes = 5_000_000;
    internal const int MaxStorageBytes = 250_000_000;
    private const int ClipboardLimit = 8_000_000;
    private const string CeilingMarker = ".sparta-diagnostics-ceiling";
    private static readonly Regex LogName = new(
        @"^SpartaVault-sanitized-(?:[0-9]{4}-[0-9]{2}-[0-9]{2}(?:-[0-9a-f]{32})?|[0-9a-f]{32})\.jsonl(?:\.gz)?\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking);
    private static readonly Dictionary<string, DateTimeOffset> LastMaintenance = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Timer MaintenanceTimer = new(_ => new PilotLog(DefaultFolder).EnforceRetention(), null,
        Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    private static DiagnosticSettings settings = new(DiagnosticLevel.Normal, 7);
    public static string DefaultFolder
    {
        get
        {
            var args = Environment.GetCommandLineArgs();
            if (args.Contains("--ui-check", StringComparer.Ordinal))
            {
                var location = Array.IndexOf(args, "--correction-ux") + 1;
                if (location == 0) location = Array.IndexOf(args, "--release-ux") + 1;
                if (location > 0 && location < args.Length && Path.IsPathFullyQualified(args[location]))
                    return Path.Combine(args[location], "diagnostics");
                return Path.Combine(Path.GetTempPath(), $"Sparta-R3-QA-{Environment.ProcessId}");
            }
            if (Path.GetFileNameWithoutExtension(args[0]).Equals("Sparta.Verification", StringComparison.OrdinalIgnoreCase))
                return Path.Combine(Path.GetTempPath(), $"Sparta-Core-QA-{Environment.ProcessId}");
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080", "logs");
        }
    }

    public PilotLog(string folder, Func<DateTimeOffset>? clock = null)
    {
        Folder = folder;
        this.clock = clock ?? (() => DateTimeOffset.Now);
    }

    public string Folder { get; }
    public PilotOperation Begin(Guid? operationId = null) => new(string.Equals(Folder, DefaultFolder, StringComparison.OrdinalIgnoreCase)
        ? record =>
        {
            Stamp(record, clock());
            Sink.Enqueue(this, record);
        } : Write, operationId);

    /// <summary>
    /// Writes log records on one background thread. The queue is bounded, and a full one drops records (and counts
    /// them) instead of delaying the vault.
    /// </summary>
    private static class Sink
    {
        private sealed record Work(PilotLog? Log, Dictionary<string, object?>? Data, TaskCompletionSource? Barrier);
        private static readonly Channel<Work> Queue = Channel.CreateBounded<Work>(new BoundedChannelOptions(1024)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        private static long dropped;

        static Sink()
        {
            _ = Task.Run(Drain);
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Flush();
        }

        internal static void Enqueue(PilotLog log, Dictionary<string, object?> data)
        {
            if (!Queue.Writer.TryWrite(new(log, data, null))) Interlocked.Increment(ref dropped);
        }

        internal static void Flush()
        {
            var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            if (Queue.Writer.TryWrite(new(null, null, barrier))) barrier.Task.Wait(TimeSpan.FromSeconds(2));
        }

        private static async Task Drain()
        {
            await foreach (var item in Queue.Reader.ReadAllAsync())
            {
                if (item.Barrier is { } barrier) { barrier.TrySetResult(); continue; }
                var lost = Interlocked.Exchange(ref dropped, 0);
                if (lost != 0)
                    new PilotOperation(item.Log!.Write).Write("diagnostic_events_dropped", ("count", lost));
                item.Log!.Write(item.Data!);
            }
        }
    }

    private void FlushPending()
    {
        if (string.Equals(Folder, DefaultFolder, StringComparison.OrdinalIgnoreCase)) Sink.Flush();
    }

    internal static void Configure(DiagnosticLevel level, int days)
    {
        if (!Enum.IsDefined(level) || days is < 1 or > 90) throw new ArgumentOutOfRangeException(nameof(days));
        Sink.Flush();
        lock (Gate) settings = new(level, days);
        new PilotLog(DefaultFolder).EnforceRetention();
        MaintenanceTimer.Change(TimeSpan.FromHours(1), TimeSpan.FromHours(1));
    }

    internal static DiagnosticLevel EffectiveLevel { get { lock (Gate) return settings.Level; } }

    private sealed record DiagnosticSettings(DiagnosticLevel Level, int Days);

    private string ActivePath(DateTimeOffset now) =>
        Path.Combine(Folder, Prefix + now.UtcDateTime.ToString(DayFormat, CultureInfo.InvariantCulture) + ".jsonl");

    private IEnumerable<FileInfo> Files() => Directory.EnumerateFiles(Folder, Prefix + "*")
        .Select(path => new FileInfo(path))
        .Where(file => LogName.IsMatch(file.Name) && (file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0)
        .OrderByDescending(file => file.LastWriteTimeUtc);

    private static bool Reparse(string path) => File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;

    private FileStream AcquireStorage()
    {
        Directory.CreateDirectory(Folder);
        if ((File.GetAttributes(Folder) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The diagnostic directory is redirected.");
        var path = Path.Combine(Folder, ".sparta-diagnostics.lock");
        if (Reparse(path)) throw new IOException("The diagnostic lock is redirected.");
        for (var attempt = 0; ; attempt++)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException error) when (attempt < 5 && (error.HResult & 0xFFFF) is 32 or 33)
            { Thread.Sleep(20); }
        }
    }

    internal void EnforceRetention()
    {
        lock (Gate)
        {
            try
            {
                if (!Directory.Exists(Folder)) return;
                using var held = AcquireStorage();
                var now = clock();
                var active = ActivePath(now);
                Maintain(now, held, File.Exists(active) && !Reparse(active) ? new FileInfo(active).Length : 0);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException) { writeFailed = true; }
        }
    }

    private void Maintain(DateTimeOffset now, FileStream held, long activeBytes)
    {
        InvalidateAccounting(held);
        var active = ActivePath(now);
        var oldest = now.UtcDateTime.AddDays(-settings.Days);
        foreach (var file in Files().ToArray())
        {
            if (file.FullName.Equals(active, StringComparison.OrdinalIgnoreCase)) continue;
            if (file.LastWriteTimeUtc < oldest) file.Delete();
            else if (file.Extension.Equals(".jsonl", StringComparison.OrdinalIgnoreCase))
                Compress(file);
        }

        var closed = Files().Where(file => !file.FullName.Equals(active, StringComparison.OrdinalIgnoreCase)).ToArray();
        var storage = closed.Sum(file => file.Length);
        var removed = 0;
        foreach (var file in closed.Reverse())
        {
            if (storage + activeBytes <= MaxStorageBytes) break;
            storage -= file.Length;
            file.Delete();
            removed++;
            var marker = Path.Combine(Folder, CeilingMarker);
            if (!Reparse(marker))
                File.SetLastWriteTimeUtc(CreateMarker(marker), now.UtcDateTime);
        }
        Span<byte> accounting = stackalloc byte[16];
        BinaryPrimitives.WriteInt64LittleEndian(accounting[..8], now.UtcDateTime.Date.Ticks);
        BinaryPrimitives.WriteInt64LittleEndian(accounting[8..], storage);
        held.Write(accounting);
        held.Flush(flushToDisk: true);
        LastMaintenance[Folder] = now;
        if (removed != 0)
            Sink.Enqueue(this, new()
            {
                ["operation"] = Guid.NewGuid().ToString("N"), ["event"] = "diagnostic_storage_pruned",
                ["count"] = removed, ["reason"] = "aggregate_ceiling"
            });
    }

    private static void InvalidateAccounting(FileStream held)
    {
        held.Position = 0;
        if (held.Length == 0) return;
        held.SetLength(0);
        held.Flush(flushToDisk: true);
    }

    private static long? ClosedBytes(FileStream held, DateTimeOffset now)
    {
        if (held.Length != 16) return null;
        Span<byte> accounting = stackalloc byte[16];
        held.Position = 0;
        held.ReadExactly(accounting);
        var bytes = BinaryPrimitives.ReadInt64LittleEndian(accounting[8..]);
        return BinaryPrimitives.ReadInt64LittleEndian(accounting[..8]) == now.UtcDateTime.Date.Ticks &&
            bytes is >= 0 and <= MaxStorageBytes ? bytes : null;
    }

    private static string CreateMarker(string path)
    {
        using var marker = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write);
        return path;
    }

    private static void Compress(FileInfo file)
    {
        var destination = file.FullName + ".gz";
        if (File.Exists(destination))
        {
            // A prior interruption can leave both copies. Keep the raw copy unless the archive agrees.
            if (Reparse(destination)) return;
            using (var raw = file.OpenRead())
            using (var gzip = new GZipStream(File.OpenRead(destination), CompressionMode.Decompress))
            {
                var rawDigest = System.Security.Cryptography.SHA256.HashData(raw);
                using var expanded = TryReadArchive(gzip);
                if (expanded is null) return;
                var archiveDigest = System.Security.Cryptography.SHA256.HashData(expanded);
                if (!rawDigest.AsSpan().SequenceEqual(archiveDigest)) return;
            }
            file.Delete();
            return;
        }
        var stage = Path.Combine(file.DirectoryName!, ".sparta-log-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var input = file.OpenRead())
            using (var output = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
                    input.CopyTo(gzip);
                output.Flush(flushToDisk: true);
            }
            using (var raw = file.OpenRead())
            using (var gzip = new GZipStream(File.OpenRead(stage), CompressionMode.Decompress))
            using (var expanded = ReadArchive(gzip))
            {
                if (!System.Security.Cryptography.SHA256.HashData(raw).AsSpan().SequenceEqual(
                    System.Security.Cryptography.SHA256.HashData(expanded)))
                    throw new IOException("The compressed diagnostic bytes did not verify.");
            }
            File.SetLastWriteTimeUtc(stage, file.LastWriteTimeUtc);
            File.Move(stage, destination);
            file.Delete();
        }
        finally { File.Delete(stage); }
    }

    public void Clear()
    {
        FlushPending();
        lock (Gate)
        {
            if (!Directory.Exists(Folder)) return;
            using var held = AcquireStorage();
            InvalidateAccounting(held);
            foreach (var file in Files()) file.Delete();
            var marker = Path.Combine(Folder, CeilingMarker);
            if (!Reparse(marker)) File.Delete(marker);
        }
    }

    public DiagnosticStorage Storage()
    {
        lock (Gate)
        {
            if (!Directory.Exists(Folder)) return new(0, null, false);
            try
            {
                using var held = AcquireStorage();
                var files = Files().ToArray();
                var oldest = files.LastOrDefault()?.LastWriteTimeUtc;
                var marker = Path.Combine(Folder, CeilingMarker);
                var wasLimited = File.Exists(marker) && !Reparse(marker) &&
                    File.GetLastWriteTimeUtc(marker) >= clock().UtcDateTime.AddDays(-settings.Days);
                return new(files.Sum(file => file.Length), oldest is { } date ? new DateTimeOffset(date) : null, wasLimited);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                writeFailed = true;
                return new(0, null, false);
            }
        }
    }

    public string Export(bool currentSessionOnly = false)
    {
        FlushPending();
        lock (Gate)
        {
            if (!Directory.Exists(Folder)) return "";
            using var held = AcquireStorage();
            var lines = new Queue<string>();
            var length = 0;
            var truncated = false;
            foreach (var line in ReadLines().Where(line => !currentSessionOnly || InCurrentSession(line)))
            {
                lines.Enqueue(line);
                length += line.Length + Environment.NewLine.Length;
                while (length > ClipboardLimit)
                {
                    length -= lines.Dequeue().Length + Environment.NewLine.Length;
                    truncated = true;
                }
            }
            return (truncated ? "Clipboard limit reached. Export retained diagnostics to save the full log." + Environment.NewLine : "") +
                string.Join(Environment.NewLine, lines);
        }
    }

    public void ExportTo(string path, bool currentSessionOnly = false)
    {
        FlushPending();
        lock (Gate)
        {
            using var target = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None));
            if (!Directory.Exists(Folder)) return;
            using var held = AcquireStorage();
            foreach (var line in ReadLines().Where(line => !currentSessionOnly || InCurrentSession(line)))
                target.WriteLine(line);
        }
    }

    private IEnumerable<string> ReadLines()
    {
        var threshold = clock().UtcDateTime.AddDays(-settings.Days);
        var files = Files().Where(file => file.LastWriteTimeUtc >= threshold).Reverse().ToArray();
        var raw = files.Where(file => file.Extension == ".jsonl").Select(file => file.FullName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            var compressed = file.Extension.Equals(".gz", StringComparison.OrdinalIgnoreCase);
            if (compressed && raw.Contains(file.FullName[..^3])) continue;
            using var input = file.OpenRead();
            using var archive = compressed ? new GZipStream(input, CompressionMode.Decompress) : null;
            using var expanded = archive is null ? null : TryReadArchive(archive);
            if (compressed && expanded is null || !compressed && file.Length > MaxFileBytes + 8192) continue;
            using var reader = new StreamReader(expanded ?? (Stream)input);
            // Bound expanded reads to the original rotation budget plus one legacy row.
            var remaining = MaxFileBytes + 8192;
            while (remaining > 0 && reader.ReadLine() is { } line)
            {
                remaining -= Encoding.UTF8.GetByteCount(line) + 1;
                if (remaining >= 0 && line.Length <= 8192) yield return line;
            }
        }
    }

    private static MemoryStream? TryReadArchive(GZipStream archive)
    {
        try { return ReadArchive(archive); }
        catch (InvalidDataException) { return null; }
    }

    private static MemoryStream ReadArchive(GZipStream archive)
    {
        var output = new MemoryStream();
        try
        {
            var buffer = new byte[8192];
            for (var count = archive.Read(buffer); count != 0; count = archive.Read(buffer))
            {
                if (output.Length + count > MaxFileBytes + 8192)
                    throw new InvalidDataException("The diagnostic archive exceeds the rotation limit.");
                output.Write(buffer, 0, count);
            }
            output.Position = 0;
            return output;
        }
        catch { output.Dispose(); throw; }
    }

    private static bool InCurrentSession(string line)
    {
        try
        {
            using var record = JsonDocument.Parse(line);
            return record.RootElement.ValueKind == JsonValueKind.Object &&
                record.RootElement.TryGetProperty("session", out var value) &&
                value.ValueKind == JsonValueKind.String && value.GetString() == Session;
        }
        catch (JsonException) { return false; }
    }

    private static void Stamp(Dictionary<string, object?> data, DateTimeOffset time)
    {
        data["utc"] = time.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        data["utc_offset_minutes"] = time.Offset.TotalMinutes;
    }

    private void Write(Dictionary<string, object?> data)
    {
        try
        {
            lock (Gate)
            {
                var action = (string)data["event"]!;
                var important = action.EndsWith("_failed", StringComparison.Ordinal) ||
                    action is "managed_key_invalidated" or "publish_refused" or "publish_unconfirmed" or "unresolved_conflict" or
                        "local_commit_finished" or "restore_verification_completed" or "diagnostic_storage_pruned" or "diagnostic_events_dropped" or
                        "logging_configuration_changed" or "two_input_sync_completed" or "two_input_sync_finished" or
                        "conflict_batch_committed" or "conflict_resolution_completed" or SessionLockEvent;
                if (!important && settings.Level == DiagnosticLevel.Normal) return;
                if (settings.Level != DiagnosticLevel.Verbose)
                {
                    if (action.StartsWith("http_", StringComparison.Ordinal) && !important) return;
                    foreach (var field in data.Keys.Where(key => !(action == SessionLockEvent && key == "hresult") && key is not ("operation" or "event" or "reason" or "stage" or "severity" or
                        "iteration" or "protection" or "duration_ms" or "remote_complete" or "result" or "matches_local" or
                        "matches_remote" or "count" or "entry_count" or "representation_count" or "conflict_count" or
                        "decisions_applied" or "local_changed" or "publication" or "recovery_retained" or
                        "local_format" or "remote_format" or "local_stream" or "remote_stream" or "features_supported" or
                        "utc" or "utc_offset_minutes")).ToArray())
                        data.Remove(field);
                }
                var now = clock();
                if (!data.ContainsKey("utc")) Stamp(data, now);
                data["session"] = Session;
                data["session_kind"] = syntheticSession ? "synthetic" : "interactive";
                data["build"] = sessionBuild;
                data["source_commit"] = sessionCommit;
                var line = JsonSerializer.Serialize(data) + Environment.NewLine;
                var bytes = Encoding.UTF8.GetByteCount(line);
                if (bytes > 8192) return;
                using var held = AcquireStorage();
                var filename = ActivePath(now);
                if (Reparse(filename)) return;
                var length = File.Exists(filename) ? new FileInfo(filename).Length : 0;
                if (length + bytes > MaxFileBytes)
                {
                    var closed = filename[..^6] + "-" + Guid.NewGuid().ToString("N") + ".jsonl";
                    InvalidateAccounting(held);
                    File.Move(filename, closed);
                    length = 0;
                }
                var retained = ClosedBytes(held, now);
                if (retained is null || retained + length + bytes > MaxStorageBytes ||
                    !LastMaintenance.TryGetValue(Folder, out var previous) || now - previous >= TimeSpan.FromHours(1))
                    Maintain(now, held, length + bytes);
                File.AppendAllText(filename, line);
                writeFailed = false;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
        { writeFailed = true; }
        // A locked or unavailable log must not change the result of a save or publish.
    }
}

/// <summary>One logged operation: groups the records of a save, sync or open under one operation id.</summary>
internal sealed class PilotOperation(Action<Dictionary<string, object?>> output, Guid? operationId = null)
{
    public string Id { get; } = (operationId ?? Guid.NewGuid()).ToString("N");
    internal int Iteration { get; set; }
    internal int RetryAttempt { get; set; }
    internal int Gets { get; set; }
    internal int Puts { get; set; }
    internal int IterationLimit { get; set; }
    internal int Added { get; set; }
    internal int Modified { get; set; }
    internal int Deleted { get; set; }
    internal int Conflicts { get; set; }
    internal int Pruned { get; set; }
    internal string? VerifiedRemoteHash { get; set; }
    internal string? Stage { get; set; }
    public void Write(string action, params (string Key, object? Value)[] fields)
    {
        var record = new Dictionary<string, object?> { ["operation"] = Id, ["event"] = action };
        if (IterationLimit > 0)
        {
            record["iteration"] = Iteration;
            record["iteration_limit"] = IterationLimit;
            record["attempt"] = RetryAttempt;
        }
        foreach (var (key, value) in fields)
            if (AllowedFields.Contains(key) && SafeValue(key, value)) record[key] = value;
        output(record);
    }

        private static readonly HashSet<string> AllowedFields = ("""
        action actual actual_bytes actual_sha256 age_from_write_ack_ms age_seconds attempt authentication baseline_sha256 body_ms bytes
        cached cache_no_cache cache_no_store candidate_sha256 cancellation_source capability cf_cache_status cf_ray changes
        completed_reconciliations conflict_count count date_utc deadline_remaining_ms decisions_applied declared_bytes delay_ms
        deletion_count destination_kind dns_ms duplicate_history_count duration_ms elapsed_ms entry_count etag_class etag_matched
        exception_type expected expected_bytes expected_sha256 expected_status features_supported fresh_etag_class fresh_sha256
        gate_wait_ms historical_count hresult http_version initial_sha256 intended_sha256 iteration iterations_remaining last_completed_stage
        last_modified_utc local_changed local_entry_count local_format local_history_count local_matches local_save_avoided local_sha256
        local_stream matched matches_expected matches_intended matches_local matches_remote maximum_additional merge_save_avoided method mode
        network_error network_phase origin output_sha256 phase precondition previous_sha256 protection pruned_history_count publication
        reason recovery_retained remote_complete remote_entry_count remote_format remote_history_count remote_matches remote_sha256
        remote_stream remote_upload_avoided representation_count request_bytes request_id requested_phase response_bytes result
        retained_generations retained_history_count retry_after_seconds retry_after_utc role saves_and_uploads_avoided severity sha256
        shared_entry_count socket_error stage status tcp_ms timeout_ms tls_ms tls_protocol tls_cipher trigger upload_avoided verification
        verified_local_sha256 verified_remote_sha256 connection_reused
        profile_id open_operation save_operation sync_operation modification generation_before_sha256 generation_after_sha256
        local_exists local_access pending retry_scheduled legacy_restore next_action operation_timeout_ms
        get_count put_count added_count modified_count deleted_count moved_count identical_count
        local_only_count remote_only_count local_selected_count remote_selected_count entry_id local_modified_utc
        remote_modified_utc etag_sha256 kdf_ms format waited_ms changed_entry_count validation handshake_count approved_remote_sha256
        """).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

    private static bool SafeValue(string key, object? value)
    {
        if (value is not string text) return value is null or bool or int or long or double or uint or ulong;
        if (key.EndsWith("sha256", StringComparison.Ordinal)) return VerifiedBaseline.ValidHash(text);
        return text.Length <= 128 && text.All(character => character is >= ' ' and <= '~' &&
            character is not ('\\' or '@')) && !text.Contains("://", StringComparison.Ordinal);
    }

    public static PilotFailure Describe(Exception error, CancellationToken ct = default) => error switch
    {
        PilotFailure failure => failure,
        KdbxCompatibilityException compatibility => new("kdbx_compatibility", compatibility.Message),
        KdbxAuthenticationException => new("incorrect_database_credentials", "Vault unlock failed. Check the master password and key file."),
        UnauthorizedAccessException => new("local_access_denied", "Windows denied access to a local file. Check its permissions."),
        _ when ct.IsCancellationRequested || error is OperationCanceledException =>
            new("network_timeout", "WebDAV timed out. Check the connection and retry."),
        HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } =>
            new("tls_verification_failed", "The secure connection could not be verified. Check the server certificate."),
        HttpRequestException or System.Net.WebException =>
            new("network_error", "WebDAV could not be reached or the connection was interrupted."),
        InvalidDataException => new("invalid_data", "The database or WebDAV response was invalid."),
        FileNotFoundException or DirectoryNotFoundException =>
            new("local_file_missing", "A local file or folder is missing. Check the selected path."),
        IOException io when (io.HResult & 0xFFFF) is 32 or 33 =>
            new("local_sharing_violation", "Another process is using the local file."),
        IOException io when (io.HResult & 0xFFFF) is 39 or 112 =>
            new("local_disk_full", "Windows could not complete the save because the disk is full."),
        IOException => new("local_io_error", "A file operation failed. Check the file, its permissions and available space."),
        _ => new("operation_failed", "The operation failed. See the Sparta Vault log for the operation ID.")
    };

    public void Failure(string action, PilotFailure failure) =>
        Write(action, ("reason", failure.Code), ("stage", failure.Stage));
}
