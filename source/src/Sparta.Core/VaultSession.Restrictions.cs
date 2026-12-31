namespace Sparta.Core;

/// <summary>
/// 1.1.8: restrictions the user chose for one vault session on the Open Vault screen. They are Sparta's own session
/// rules: nothing is written to the vault, the profile or the WebDAV server, and reopening the vault normally ends them.
/// </summary>
/// <param name="ReadOnly">No vault change is accepted or saved, and nothing is synchronized (no upload, no download that
/// would change the local copy). Viewing, searching, copying and one-time passwords work as usual.</param>
/// <param name="LocalOnly">The encrypted local copy is used without any WebDAV request. Changes are saved locally and
/// stay pending for the next normal session.</param>
public sealed record SessionRestrictions(bool ReadOnly, bool LocalOnly)
{
    public static readonly SessionRestrictions None = new(false, false);
    public bool Any => ReadOnly || LocalOnly;
}

// VaultSession, part: 1.1.8 session-level read-only and local-only restrictions, enforced here rather than by the UI.
public sealed partial class VaultSession
{
    private SessionRestrictions restrictions = SessionRestrictions.None;

    /// <summary>The restrictions of the vault that is open now (None when no vault is open).</summary>
    public SessionRestrictions Restrictions => Volatile.Read(ref restrictions);

    private void ApplyRestrictions(Vault opened, SessionRestrictions chosen)
    {
        opened.SessionReadOnly = chosen.ReadOnly;
        Volatile.Write(ref restrictions, chosen);
    }

    // Every open and recovery that works on a file runs here, off the caller's thread.
    private Task<T> RunOpen<T>(Func<CancellationToken, T> function, CancellationToken token) =>
        Opening(stop => Run(() => function(stop), stop), token);

    /// <summary>
    /// 1.2.0 WP1: one opening at a time, from its first step (for Windows Hello, before the prompt) to its end. A lock cancels it.
    /// The work receives this opening's own token; <see cref="AdoptOpened"/> refuses a cancelled one, so a result that arrives late is
    /// discarded and its key cleared, and the vault that was open stays as it was. Read-only and local-only choices are arguments of
    /// each request, never state of the session, so no other request can change them.
    /// </summary>
    private async Task<T> Opening<T>(Func<CancellationToken, Task<T>> work, CancellationToken token)
    {
        using var mine = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (Interlocked.CompareExchange(ref opening, mine, null) is not null)
            throw new VaultOperationException("opening_in_progress", "A vault is already being opened. Wait for it, or cancel it first.");
        try { return await work(mine.Token).ConfigureAwait(false); }
        catch (VaultOperationException error) when (error.Code == "invalid_data")
        {
            throw new VaultOperationException(error.Code, "This vault file is damaged or incomplete, so it was not opened. Nothing was changed. " +
                "Use a copy from Recovery Center or one of your backups.");
        }
        finally { lock (openingGate) opening = null; }
    }

    private readonly object openingGate = new();
    private CancellationTokenSource? opening;

    /// <summary>Cancels an opening in progress. Its key derivation cannot be interrupted; its result is discarded.</summary>
    public void CancelOpening() { lock (openingGate) opening?.Cancel(); }

    private static void RequireRecoveryAllowed(SessionRestrictions chosen, bool fromServer)
    {
        if (chosen.ReadOnly)
            throw new PilotFailure(ReadOnlyCode, "Recovery replaces the local copy, which a read-only open never does. Open the vault normally to recover it.");
        if (chosen.LocalOnly && fromServer)
            throw new PilotFailure(LocalOnlyCode, "Opening the local copy only never downloads from the server. Open the vault normally to recover it.");
    }

    // A download for an open that was restricted is refused before anything connects.
    private static void RequireDownloadAllowed(SessionRestrictions chosen)
    {
        if (!chosen.Any) return;
        throw new VaultOperationException(chosen.LocalOnly ? LocalOnlyCode : ReadOnlyCode,
            "Nothing is downloaded while a vault is opened " + (chosen.LocalOnly ? "as a local copy only" : "read-only") + ". Open the vault normally instead.");
    }

    private void ClearRestrictions() => Volatile.Write(ref restrictions, SessionRestrictions.None);

    internal const string ReadOnlyCode = "session_read_only", LocalOnlyCode = "session_local_only";

    private void RequireWritableSession()
    {
        if (Restrictions.ReadOnly)
            throw new PilotFailure(ReadOnlyCode, "This vault is open read-only for this session. Lock it and open it normally to make changes.");
    }

    /// <summary>Every WebDAV request of an open vault passes here first: none is made in a read-only or local-only session.</summary>
    private void RequireNetworkSession()
    {
        if (Restrictions.LocalOnly)
            throw new PilotFailure(LocalOnlyCode, "This vault is open as a local copy only. Lock it and open it normally to synchronize.");
        if (Restrictions.ReadOnly)
            throw new PilotFailure(ReadOnlyCode, "Synchronization is off while the vault is open read-only. Lock it and open it normally to synchronize.");
    }
}
