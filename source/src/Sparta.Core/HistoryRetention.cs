using System.Globalization;
using System.Text;
using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>Limits apply to historical copies of a single entry. The live entry is never counted.</summary>
internal sealed record HistoryRetention(int Count, long Bytes)
{
    internal const int MaximumRevisions = 10;

    internal static HistoryRetention From(XElement metadata) => new(
        (int)Math.Min(MaximumRevisions, Limit(metadata.Element("HistoryMaxItems"))),
        Limit(metadata.Element("HistoryMaxSize")));

    internal static long Limit(XElement? value) =>
        long.TryParse(value?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n >= 0
            ? n : long.MaxValue;

    internal T[] Retain<T>(IEnumerable<T> versions, Func<T, XElement> node, Func<T, KdbxDocument> source)
    {
        var ordered = versions.OrderBy(item => KdbxDocument.ReadTime(node(item)
            .Element("Times")?.Element("LastModificationTime"))).TakeLast(Count).ToArray();
        if (Bytes == long.MaxValue) return ordered;
        var start = ordered.Length;
        var remaining = Bytes;
        while (start > 0)
        {
            var item = ordered[start - 1];
            var size = Measure(node(item), source(item));
            if (size > remaining) break;
            remaining -= size;
            start--;
        }
        return ordered[start..];
    }

    internal static int CountIn(KdbxDocument model) => model.RootGroup.Descendants("Entry")
        .Count(entry => entry.Parent?.Name == "History");

    internal int Prune(KdbxDocument model)
    {
        var removed = 0;
        foreach (var entry in model.RootGroup.Descendants("Entry").Where(entry => entry.Parent?.Name == "Group"))
        {
            if (entry.Element("History") is not { } history) continue;
            var original = history.Elements("Entry").ToArray();
            var kept = Retain(original, item => item, _ => model);
            var retained = kept.ToHashSet();
            foreach (var drop in original.Where(item => !retained.Contains(item)))
                drop.Remove();
            removed += original.Length - kept.Length;
            if (kept.Length == 0) history.Remove();
            else if (!kept.SequenceEqual(history.Elements("Entry")))
            {
                foreach (var item in kept) item.Remove();
                history.Add(kept);
            }
        }
        return removed;
    }

    internal bool Fits(KdbxDocument model) =>
        model.RootGroup.Descendants("Entry").Where(entry => entry.Parent?.Name == "Group").All(entry =>
        {
            var original = entry.Element("History")?.Elements("Entry").ToArray() ?? [];
            return original.Length == Retain(original, item => item, _ => model).Length;
        });

    // Charge UTF-8 field data, an entry overhead and each attachment's decoded byte length.
    private static long Measure(XElement version, KdbxDocument document)
    {
        long size = 128;
        foreach (var item in version.Descendants().Where(item => !item.HasElements))
        {
            if (item.Parent?.Name == "Binary" && item.Name == "Value")
            {
                if (!int.TryParse(item.Attribute("Ref")?.Value, out var index) ||
                    index < 0 || index >= document.Binaries.Count)
                    throw new PilotFailure("semantic_integrity", "History maintenance could not validate an attachment. The original vault was preserved.",
                        "history_attachment_reference_invalid");
                size += document.Binaries[index].Length - 1;
            }
            else if (item.Name == "Value" && item.Parent?.Name == "String" && KdbxDocument.IsProtected(item))
            {
                var data = MemorySecret.Open(item.Value);
                try { size += data.Length; }
                finally { KdbxKey.Clear(data); }
            }
            else size += Encoding.UTF8.GetByteCount(item.Value);
        }
        return size;
    }
}
