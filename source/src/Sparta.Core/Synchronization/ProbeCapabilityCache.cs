using System.Globalization;
using System.Text;

namespace Sparta.Core;

/// <summary>
/// Remembers for 24 hours whether a WebDAV server supports verified conditional writes, so sync does not probe on every
/// run.
/// </summary>
internal sealed class ProbeCapabilityCache(VerifiedBaseline state, SyncOptions options, PilotOperation? log)
{
    // Bump the policy when probe semantics or the production HTTP configuration change.
    private const string Policy = "webdav-if-match-competitive-2;https-basic;no-redirect;identity";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    public bool HasNegative(WriteProtection protection)
    {
        if (Scope(protection) is not { } scope)
            return false;

        var path = RecordPath(protection);
        if (!File.Exists(path))
            return Log("capability_cache_miss", protection);
        try
        {
            var record = VerifiedBaseline.ReadRecord<ProbeNegative>(path);
            if (record?.Scope != scope || !DateTimeOffset.TryParseExact(record.VerifiedUtc, "O",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var verified))
                return Log("capability_cache_invalidated", protection);
            var age = options.Clock() - verified;
            if (age < TimeSpan.Zero)
                return Log("capability_cache_invalidated", protection);
            if (age >= Lifetime)
                return Log("capability_cache_expired", protection);
            return Log("capability_cache_hit", protection, true);
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            return Log("capability_cache_invalidated", protection);
        }
    }

    public void RememberNegative(WriteProtection protection)
    {
        if (Scope(protection) is not { } scope)
            return;

        try
        {
            VerifiedBaseline.WriteRecord(RecordPath(protection), new ProbeNegative
            {
                Scope = scope,
                VerifiedUtc = options.Clock().ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
            });
            Log("capability_cache_stored", protection);
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            Log("capability_cache_write_failed", protection);
        }
    }

    private string? Scope(WriteProtection protection) => options.AuthenticationIdentity is { } identity
        ? Snapshot.ComputeHash(Encoding.UTF8.GetBytes(Policy + "\n" + protection + "\n" + state.Url + "\n" + identity))
        : null;

    private string RecordPath(WriteProtection protection) =>
        Path.Combine(state.DirectoryPath, protection == WriteProtection.Strong ? "negative-strong.json" : "negative-weak.json");

    private bool Log(string code, WriteProtection protection, bool result = false)
    {
        log?.Write(code, ("protection", protection.ToString()));
        return result;
    }
}

/// <summary>Stored result of a negative capability probe.</summary>
internal sealed class ProbeNegative
{
    public string? Scope { get; set; }
    public string? VerifiedUtc { get; set; }
}
