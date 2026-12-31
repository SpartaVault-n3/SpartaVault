using System.Buffers.Binary;
using System.Globalization;
using System.Xml.Linq;

namespace Sparta.Kdbx;

/// <summary>A lightweight summary of one entry, read from the model without exposing secrets.</summary>
public sealed record KdbxEntryInfo(Guid Id, Guid GroupId, string Title, string UserName, string Website, string Tags,
    DateTimeOffset? Created = null, DateTimeOffset? Modified = null, int StandardIcon = 0, string? CustomIcon = null);

/// <summary>In-memory KDBX model. The owner must dispose it and serialize access to it.</summary>
public sealed class KdbxDocument : IDisposable
{
    internal XDocument Xml { get; }
    internal List<byte[]> Binaries { get; }
    internal byte[]? PublicCustomData { get; }
    internal uint ProtectedAlgorithm { get; }
    public uint FormatVersion { get; }
    public KdbxSettings Settings { get; }
    public bool CanWrite { get; internal set; }
    public Guid Identity => Id(RootGroup);
    public string Name => Metadata.Element("DatabaseName")?.Value ?? "";

    internal XElement Metadata => Xml.Root!.Element("Meta")!;
    internal XElement DatabaseRoot => Xml.Root!.Element("Root")!;
    internal XElement RootGroup => DatabaseRoot.Element("Group")!;

    internal KdbxDocument(uint version, KdbxSettings settings, uint protectedAlgorithm, byte[]? publicCustomData,
        XDocument xml, List<byte[]> binaries)
    {
        FormatVersion = version;
        Settings = settings;
        ProtectedAlgorithm = protectedAlgorithm;
        PublicCustomData = publicCustomData;
        Xml = xml;
        Binaries = binaries;
    }

    public static KdbxDocument Create(string name, KdbxSettings? settings = null)
    {
        var id = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        return new(0x40001, settings ?? KdbxSettings.Default, 3, null, new XDocument(
            new XElement("KeePassFile",
                new XElement("Meta", new XElement("Generator", "Sparta Vault"), new XElement("DatabaseName", name),
                    new XElement("DatabaseNameChanged", Time(now)), new XElement("HistoryMaxItems", 10),
                    new XElement("HistoryMaxSize", 6 * 1024 * 1024),
                    new XElement("MemoryProtection", new XElement("ProtectPassword", "True"))),
                new XElement("Root", new XElement("Group", new XElement("UUID", Pack(id)), new XElement("Name", name),
                    new XElement("IconID", 48), Times(now)), new XElement("DeletedObjects")))), []) { CanWrite = true };
    }

    internal KdbxDocument Clone(uint? formatVersion = null) => new(formatVersion ?? FormatVersion, Settings, ProtectedAlgorithm, PublicCustomData,
        new XDocument(Xml), Binaries.Select(item => item.ToArray()).ToList()) { CanWrite = CanWrite };

    public IReadOnlyList<KdbxEntryInfo> Entries() => RootGroup.Descendants("Entry")
        .Where(entry => entry.Parent?.Name == "Group").Select(entry =>
            new KdbxEntryInfo(Id(entry), Id(entry.Parent!), Field(entry, "Title"),
                Field(entry, "UserName"), Field(entry, "URL"), (string?)entry.Element("Tags") ?? "",
                ReadTime(entry.Element("Times")?.Element("CreationTime")),
                ReadTime(entry.Element("Times")?.Element("LastModificationTime")), int.TryParse((string?)entry.Element("IconID"), out var icon) ? icon : 0,
                (string?)entry.Element("CustomIconUUID"))).ToArray();

    internal XElement? FindEntry(Guid id) => RootGroup.Descendants("Entry")
        .FirstOrDefault(entry => entry.Parent?.Name == "Group" && Id(entry) == id);

    internal XElement? FindGroup(Guid id) => RootGroup.DescendantsAndSelf("Group").FirstOrDefault(group => Id(group) == id);
    internal static Guid Id(XElement item) => ParseId(item.Element("UUID")?.Value);
    internal static Guid ParseId(string? text)
    {
        try
        {
            if (text is not null && Convert.FromBase64String(text) is { Length: 16 } bytes)
                return new Guid(bytes);
        }
        catch (FormatException) { }
        throw new InvalidDataException("Invalid KDBX object identifier.");
    }
    internal static string Pack(Guid value) => Convert.ToBase64String(value.ToByteArray());

    internal static string Field(XElement entry, string key)
    {
        var value = entry.Elements("String").FirstOrDefault(item => (string?)item.Element("Key") == key)?.Element("Value");
        if (value is null)
            return "";
        if (!IsProtected(value))
            return value.Value;
        var decoded = MemorySecret.Open(value.Value);
        try { return KdbxParameters.Utf8.GetString(decoded); }
        finally { KdbxKey.Clear(decoded); }
    }

    internal static void SetField(XElement entry, string key, string value, bool protect)
    {
        var pair = entry.Elements("String").FirstOrDefault(item => (string?)item.Element("Key") == key);
        if (pair is null)
        {
            pair = new XElement("String", new XElement("Key", key), new XElement("Value"));
            if (entry.Element("History") is { } history)
                history.AddBeforeSelf(pair);
            else
                entry.Add(pair);
        }
        var element = pair.Element("Value")!;
        if (!protect && !IsProtected(element))
        {
            element.Value = value;
            return;
        }
        var bytes = KdbxParameters.Utf8.GetBytes(value);
        try { element.Value = MemorySecret.Seal(bytes); }
        finally { KdbxKey.Clear(bytes); }
        element.SetAttributeValue("Protected", "True");
    }

    internal static bool IsProtected(XElement value) =>
        string.Equals((string?)value.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase);

    internal static string Time(DateTimeOffset date) =>
        Convert.ToBase64String(KdbxParameters.UInt64((ulong)(date.UtcTicks / TimeSpan.TicksPerSecond)));

    internal static DateTimeOffset? ReadTime(XElement? value)
    {
        if (value is null)
            return null;
        try
        {
            if (Convert.FromBase64String(value.Value) is { Length: 8 } bits)
            {
                var seconds = BinaryPrimitives.ReadUInt64LittleEndian(bits);
                if (seconds <= (ulong)(DateTimeOffset.MaxValue.Ticks / TimeSpan.TicksPerSecond))
                    return new DateTimeOffset((long)seconds * TimeSpan.TicksPerSecond, TimeSpan.Zero);
            }
        }
        catch (FormatException) { }
        if (DateTimeOffset.TryParse(value.Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            return date.ToUniversalTime();
        throw new InvalidDataException("Invalid KDBX timestamp.");
    }

    internal static XElement Times(DateTimeOffset now) => new("Times",
        new XElement("CreationTime", Time(now)),
        new XElement("LastModificationTime", Time(now)),
        new XElement("LastAccessTime", Time(now)),
        new XElement("ExpiryTime", Time(now)),
        new XElement("Expires", "False"),
        new XElement("UsageCount", "0"),
        new XElement("LocationChanged", Time(now)));

    internal void RequireWritable()
    {
        if (!CanWrite)
            throw new KdbxCompatibilityException("The vault contains metadata that has not been validated for editing or publication.");
    }

    /// <summary>Tests only: whether the decrypted contents were removed.</summary>
    internal bool Wiped => Binaries.Count == 0 && !Xml.Nodes().Any();

    public void Dispose()
    {
        foreach (var item in Binaries)
            KdbxKey.Clear(item);
        Binaries.Clear();
        Xml.RemoveNodes();
    }
}
