namespace Sparta.Core;

/// <summary>Records the stages of applying the user's conflict decisions in the diagnostic log.</summary>
internal sealed class ConflictResolutionTrace(PilotOperation? log = null)
{
    internal PilotOperation Log { get; } = log ?? new PilotLog(PilotLog.DefaultFolder).Begin();
    internal string Stage { get; private set; } = "prepare";
    internal int Count { get; set; }
    internal bool DecisionsApplied { get; set; }
    internal bool LocalChanged { get; set; }
    internal bool EvidenceRetained { get; set; }
    internal string Publication { get; set; } = "none";

    internal void Step(string stage)
    {
        Stage = stage;
        Log.Write("conflict_" + stage, ("stage", Stage), ("count", Count));
    }

    internal void Fail(Exception error, CancellationToken token)
    {
        var failure = PilotOperation.Describe(error, token);
        Fail(failure.Stage ?? Stage, token.IsCancellationRequested ? "cancelled" : failure.Code);
    }

    internal void Fail(string stage, string reason) =>
        Log.Write("conflict_resolution_failed", ("stage", stage), ("reason", reason), ("count", Count),
            ("decisions_applied", DecisionsApplied), ("local_changed", LocalChanged),
            ("publication", Publication), ("recovery_retained", EvidenceRetained));
}
