using System.Text.Json;

namespace SpartaVault;

/// <summary>
/// Remembers when and how often each entry was used (per vault, on this computer, no secrets) for the Recently viewed
/// collection and the frequently used sort.
/// </summary>
internal static class EntryUsage
{
    private sealed record Viewed(Guid Id, long Last, int Count);

    public static Dictionary<Guid, (long Last, int Count)> Load(Guid vault)
    {
        try
        {
            var file = PathFor(vault);
            if (!File.Exists(file) || new FileInfo(file).Length > 128 * 1024) return [];
            using var input = File.OpenRead(file);
            return (JsonSerializer.Deserialize<Viewed[]>(input) ?? [])
                .DistinctBy(item => item.Id).ToDictionary(item => item.Id, item => (item.Last, item.Count));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { return []; }
    }

    public static void Save(Guid vault, Dictionary<Guid, (long Last, int Count)> usage)
    {
        var file = PathFor(vault);
        var staged = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var top = usage.OrderByDescending(item => item.Value.Last).Take(1000)
                .Select(item => new Viewed(item.Key, item.Value.Last, item.Value.Count)).ToArray();
            File.WriteAllBytes(staged, JsonSerializer.SerializeToUtf8Bytes(top));
            File.Move(staged, file, overwrite: true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        finally
        {
            try { File.Delete(staged); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }

    private static string PathFor(Guid vault) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SpartaVault080", "entry-usage", vault.ToString("N") + ".json");
}
