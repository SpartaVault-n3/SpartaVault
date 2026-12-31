using System.Buffers.Binary;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using System.Security.Cryptography;

namespace Sparta.Kdbx;

/// <summary>Parses and writes the inner KDBX XML against a strict element allow-list, unsealing and sealing protected values.</summary>
internal static class KdbxXml
{
    private static readonly Dictionary<string, HashSet<string>> Children = new(StringComparer.Ordinal)
    {
        ["KeePassFile"] = Names("Meta Root"),
        ["Meta"] = Names("Generator HeaderHash SettingsChanged DatabaseName DatabaseNameChanged DatabaseDescription DatabaseDescriptionChanged DefaultUserName DefaultUserNameChanged MaintenanceHistoryDays Color MasterKeyChanged MasterKeyChangeRec MasterKeyChangeForce MasterKeyChangeForceOnce MemoryProtection CustomIcons RecycleBinEnabled RecycleBinUUID RecycleBinChanged EntryTemplatesGroup EntryTemplatesGroupChanged HistoryMaxItems HistoryMaxSize LastSelectedGroup LastTopVisibleGroup CustomData"),
        ["Root"] = Names("Group DeletedObjects"),
        ["Group"] = Names("UUID Name Notes IconID CustomIconUUID Times IsExpanded DefaultAutoTypeSequence EnableAutoType EnableSearching LastTopVisibleEntry Group Entry PreviousParentGroup Tags CustomData"),
        ["Entry"] = Names("UUID IconID CustomIconUUID ForegroundColor BackgroundColor OverrideURL QualityCheck Tags Times String Binary AutoType History PreviousParentGroup CustomData"),
        ["Times"] = Names("LastModificationTime CreationTime LastAccessTime ExpiryTime Expires UsageCount LocationChanged"),
        ["MemoryProtection"] = Names("ProtectTitle ProtectUserName ProtectPassword ProtectURL ProtectNotes"),
        ["CustomIcons"] = Names("Icon"),
        ["Icon"] = Names("UUID Data Name LastModificationTime"),
        ["CustomData"] = Names("Item"),
        ["Item"] = Names("Key Value LastModificationTime"),
        ["String"] = Names("Key Value"),
        ["Binary"] = Names("Key Value"),
        ["AutoType"] = Names("Enabled DataTransferObfuscation DefaultSequence Association"),
        ["Association"] = Names("Window KeystrokeSequence"),
        ["History"] = Names("Entry"),
        ["DeletedObjects"] = Names("DeletedObject"),
        ["DeletedObject"] = Names("UUID DeletionTime")
    };

    internal static XmlReaderSettings ReaderSettings(int maximum) => new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = maximum,
        MaxCharactersFromEntities = 0,
        CloseInput = false
    };

    /// <summary>
    /// Reads the decrypted payload. A first pass counts depth and elements without building anything; only then is the
    /// document loaded, checked and its protected values sealed in memory.
    /// </summary>
    internal static KdbxDocument Read(MemoryStream payload, uint version, KdbxSettings settings, byte[]? publicData, CancellationToken ct)
    {
        using var reader = new BinaryReader(payload);
        uint? algorithm = null;
        byte[]? seed = null;
        var binaries = new List<byte[]>();
        var complete = false;
        try
        {
            for (;;)
            {
                ct.ThrowIfCancellationRequested();
                var field = reader.ReadByte();
                var data = KdbxParameters.ReadSized(reader, KdbxLimits.PayloadBytes);
                if (field == 0 && data.Length == 0)
                    break;
                switch (field)
                {
                    case 1 when algorithm is null && data.Length == 4:
                        algorithm = BinaryPrimitives.ReadUInt32LittleEndian(data);
                        break;
                    case 2 when seed is null && data.Length is >= 32 and <= 1024:
                        seed = data;
                        break;
                    case 3 when data.Length > 0 && data[0] <= 1 && binaries.Count < KdbxLimits.MaxObjects:
                        binaries.Add(data);
                        break;
                    default:
                        KdbxKey.Clear(data);
                        throw new KdbxCompatibilityException("Unknown, malformed or duplicate KDBX inner header field.");
                }
            }

            if (algorithm is not (2 or 3) || seed is null)
                throw new KdbxCompatibilityException($"Unsupported protected-field stream configuration (algorithm {algorithm}, key length {seed?.Length}).");

            var position = payload.Position;
            var settingsXml = ReaderSettings(KdbxLimits.PayloadBytes);
            using (var bounded = XmlReader.Create(payload, settingsXml))
            {
                var elements = 0;
                while (bounded.Read())
                {
                    if (bounded.Depth > KdbxLimits.MaxDepth)
                        throw new InvalidDataException("The KDBX XML is nested too deeply.");
                    if (bounded.NodeType == XmlNodeType.Element && ++elements > KdbxLimits.MaxXmlElements)
                        throw new InvalidDataException("The KDBX XML contains too many elements.");
                    ct.ThrowIfCancellationRequested();
                }
            }
            payload.Position = position;
            using var xmlReader = XmlReader.Create(payload, settingsXml);
            var xml = XDocument.Load(xmlReader, LoadOptions.PreserveWhitespace);
            var document = new KdbxDocument(version, settings, algorithm.Value, publicData, xml, binaries);
            document.CanWrite = Validate(document);
            TransformProtected(xml, algorithm.Value, seed, ct, reading: true);
            complete = true;
            return document;
        }
        catch (XmlException) { throw new InvalidDataException("The authenticated KDBX XML is malformed."); }
        catch (FormatException) { throw new InvalidDataException("A KDBX protected value has invalid encoding."); }
        finally
        {
            KdbxKey.Clear(seed);
            if (!complete)
                foreach (var item in binaries)
                    KdbxKey.Clear(item);
        }
    }

    internal static void Write(MemoryStream output, KdbxDocument document, CancellationToken ct)
    {
        document.RequireWritable();
        if (!Validate(document))
            throw new KdbxCompatibilityException("The KDBX model cannot be serialized without risking metadata.");
        var seed = RandomNumberGenerator.GetBytes(document.ProtectedAlgorithm == 2 ? 32 : 64);
        try
        {
            using var writer = new BinaryWriter(output, KdbxParameters.Utf8, leaveOpen: true);
            KdbxFile.WriteField(writer, 1, KdbxParameters.UInt32(document.ProtectedAlgorithm));
            KdbxFile.WriteField(writer, 2, seed);
            foreach (var binary in document.Binaries)
                KdbxFile.WriteField(writer, 3, binary);
            KdbxFile.WriteField(writer, 0, []);
            var xml = new XDocument(document.Xml);
            TransformProtected(xml, document.ProtectedAlgorithm, seed, ct, reading: false);
            using (var xmlWriter = XmlWriter.Create(output, new XmlWriterSettings
                { Encoding = KdbxParameters.Utf8, CloseOutput = false, NewLineHandling = NewLineHandling.Entitize }))
                xml.Save(xmlWriter);
            if (output.Length > KdbxLimits.PayloadBytes)
                throw new InvalidDataException("The serialized KDBX exceeds the payload limit.");
        }
        finally { KdbxKey.Clear(seed); }
    }

    /// <summary>
    /// Checks structure, identities, references and history. Broken data throws; an unknown element or attribute only
    /// makes the result false, so the vault opens read-only and data from another app is never lost by saving it.
    /// </summary>
    internal static bool Validate(KdbxDocument document)
    {
        var root = document.Xml.Root;
        if (root?.Name != "KeePassFile" || root.Elements("Meta").Count() != 1 || root.Elements("Root").Count() != 1 ||
            root.Element("Root")!.Elements("Group").Count() != 1)
            throw new InvalidDataException("Invalid KDBX document structure.");

        var known = true;
        var ids = new HashSet<Guid>();
        var deleted = new HashSet<Guid>();
        var nodes = 0;
        foreach (var node in root.DescendantsAndSelf())
        {
            if (++nodes > KdbxLimits.MaxXmlElements)
                throw new InvalidDataException("The KDBX XML contains too many nodes.");
            if (node.Parent is not null && (node.Name.Namespace != XNamespace.None ||
                !Children.TryGetValue(node.Parent.Name.LocalName, out var allowed) || !allowed.Contains(node.Name.LocalName)))
                known = false;

            foreach (var attribute in node.Attributes())
            {
                if (attribute.Name == "Protected" && node.Name == "Value" && node.Parent?.Name == "String")
                {
                    if (!(attribute.Value.Equals("True", StringComparison.OrdinalIgnoreCase) ||
                        attribute.Value.Equals("False", StringComparison.OrdinalIgnoreCase)))
                        throw new InvalidDataException("Invalid KDBX protected-field flag.");
                }
                else if (attribute.Name == "Ref" && node.Name == "Value" && node.Parent?.Name == "Binary")
                {
                    if (!int.TryParse(attribute.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var index) ||
                        index >= document.Binaries.Count || node.HasElements || node.Value.Length > 0)
                        throw new InvalidDataException("Invalid KDBX attachment reference.");
                }
                else if (attribute.Name != XNamespace.Xml + "space")
                    known = false;
            }

            if (node.HasElements)
            {
                if (node.Nodes().OfType<XText>().Any(value => !string.IsNullOrWhiteSpace(value.Value)))
                    known = false;
                var repeated = node.Elements().GroupBy(child => child.Name).Any(group => group.Skip(1).Any() &&
                    !AllowsRepeated(node.Name.LocalName, group.Key.LocalName));
                if (repeated)
                    throw new InvalidDataException("Duplicate KDBX metadata field.");
            }
            if (node.Name == "Group" && (node.Parent?.Name == "Root" || node.Parent?.Name == "Group") ||
                node.Name == "Entry" && node.Parent?.Name == "Group" || node.Name == "Icon" && node.Parent?.Name == "CustomIcons")
            {
                var id = KdbxDocument.Id(node);
                if (ids.Count >= KdbxLimits.MaxObjects || id == Guid.Empty || !ids.Add(id))
                    throw new InvalidDataException("Duplicate, zero or excessive KDBX object identities.");
            }
            if (node.Name == "Entry")
            {
                var history = node.Parent?.Name == "History";
                if (history && (node.Element("History") is not null || KdbxDocument.Id(node) != KdbxDocument.Id(node.Parent!.Parent!)))
                    throw new InvalidDataException("Invalid KDBX entry history identity.");
                CheckKeys(node, "String");
                CheckKeys(node, "Binary");
            }
            if (node.Name == "CustomData")
                CheckKeys(node, "Item");
            if (node.Name == "Binary" && node.Parent?.Name == "Entry" && node.Element("Value")?.Attribute("Ref") is null)
                throw new InvalidDataException("KDBX attachment is missing a binary reference.");
            if (node.Name == "DeletedObject")
            {
                if (!deleted.Add(KdbxDocument.Id(node)) || !KdbxDocument.ReadTime(node.Element("DeletionTime")).HasValue)
                    throw new InvalidDataException("Duplicate or incomplete KDBX deletion record.");
            }
        }
        return known;
    }

    private static void CheckKeys(XElement node, string type)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in node.Elements(type))
        {
            if (item.Element("Key") is not { HasElements: false } key || item.Element("Value") is not { HasElements: false } ||
                !keys.Add(key.Value))
                throw new InvalidDataException("Incomplete or duplicate KDBX keyed value.");
        }
    }

    private static bool AllowsRepeated(string parent, string name) =>
        (parent, name) is ("Group", "Group" or "Entry") or ("Entry", "String" or "Binary") or ("History", "Entry") or
            ("CustomData", "Item") or ("DeletedObjects", "DeletedObject") or ("CustomIcons", "Icon") or ("AutoType", "Association");

    private static void TransformProtected(XDocument xml, uint algorithm, byte[] seed, CancellationToken ct, bool reading)
    {
        var cipher = KdbxCryptography.ProtectedStream(algorithm, seed);
        foreach (var value in xml.Descendants().Where(KdbxDocument.IsProtected))
        {
            ct.ThrowIfCancellationRequested();
            if (value.HasElements)
                throw new InvalidDataException("A protected KDBX value contains nested elements.");
            var raw = reading ? Convert.FromBase64String(value.Value) : MemorySecret.Open(value.Value);
            byte[]? next = null;
            try
            {
                next = KdbxCryptography.Apply(cipher, raw);
                value.Value = reading ? MemorySecret.Seal(next) : Convert.ToBase64String(next);
            }
            finally { KdbxKey.Clear(raw); KdbxKey.Clear(next); }
        }
    }

    private static HashSet<string> Names(string list) => new(list.Split(' '), StringComparer.Ordinal);
}
