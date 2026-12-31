using Sparta.Core;

namespace SpartaVault;

/// <summary>
/// 1.1.8: the review of imported duplicates in progress, kept while the user looks at an entry from it. It belongs to the
/// open vault (WorkspaceViewModel drops it when the vault is locked, closed or switched) and holds identifiers only.
/// </summary>
internal sealed class DuplicateReview(IReadOnlyList<ImportedDuplicate> duplicates)
{
    internal List<ImportedDuplicate> Pending { get; } = [.. duplicates];
    /// <summary>Pairs already decided (kept, removed, or resolved in the entry view).</summary>
    internal int Decided { get; set; }
    /// <summary>The pair and side opened last, focused again on return.</summary>
    internal (ImportedDuplicate Pair, bool ExistingSide)? Selected { get; set; }
    internal double ScrollOffset { get; set; }
    /// <summary>An entry was opened from the review: the entry view offers the way back.</summary>
    internal bool Viewing { get; set; }

    internal void Resolve(ImportedDuplicate duplicate)
    {
        if (Pending.Remove(duplicate)) Decided++;
    }
}
