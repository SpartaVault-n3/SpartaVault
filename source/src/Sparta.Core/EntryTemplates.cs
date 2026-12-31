using System.Xml.Linq;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>
/// Entry templates (Credit Card, Identity, Server Credentials, Software License): the fields each template shows and
/// the marker that records an entry's template in KDBX custom data. Used by the entry editor and by import mapping.
/// </summary>
public static class EntryTemplates
{
    private const string TemplateKey = "SpartaVault.Template";
    private static readonly IReadOnlyDictionary<EntryTemplate, IReadOnlyList<(string Name, bool Protected)>> Definitions =
        new Dictionary<EntryTemplate, IReadOnlyList<(string Name, bool Protected)>>
        {
            [EntryTemplate.CreditCard] = [("Cardholder", false), ("Card Number", true), ("Expiry Date", false), ("Security Code", true)],
            [EntryTemplate.Identity] = [("Full Name", false), ("Email", false), ("Telephone", false), ("Address", true)],
            [EntryTemplate.SoftwareLicense] = [("Product", false), ("License Key", true), ("Version", false)],
            [EntryTemplate.ServerCredentials] = [("Hostname", false), ("Port", false), ("Protocol", false)]
        };

    public static IReadOnlyList<(string Name, bool Protected)> For(EntryTemplate template) =>
        Definitions.TryGetValue(template, out var fields) ? fields : [];
    internal static IEnumerable<(string Name, bool Protected)> Fields => Definitions.Values.SelectMany(fields => fields);
    internal static bool IsField(string name) => Fields.Any(field => field.Name == name);
    internal static bool IsSensitive(string name) => Fields.Any(field => field.Name == name && field.Protected);

    internal static XElement? ValueElement(XElement entry, string name) =>
        entry.Elements("String").FirstOrDefault(item => (string?)item.Element("Key") == name)?.Element("Value");

    internal static void Initialize(XElement entry, EntryTemplate template)
    {
        foreach (var field in For(template)) KdbxDocument.SetField(entry, field.Name, "", field.Protected);
    }

    private static XElement? TemplateItem(XElement entry) =>
        entry.Element("CustomData")?.Elements("Item").FirstOrDefault(item => (string?)item.Element("Key") == TemplateKey);

    internal static EntryTemplate Detect(XElement entry)
    {
        if (Enum.TryParse<EntryTemplate>((string?)TemplateItem(entry)?.Element("Value"), out var type) && Enum.IsDefined(type))
            return type;
        foreach (var definition in Definitions)
            if (definition.Value.All(field => ValueElement(entry, field.Name) is not null)) return definition.Key;
        return EntryTemplate.Login;
    }

    internal static void SetTemplate(XElement entry, EntryTemplate template)
    {
        if (TemplateItem(entry) is { } item)
            item.SetElementValue("Value", template.ToString());
        else
        {
            var data = entry.Element("CustomData");
            if (data is null)
            {
                data = new XElement("CustomData");
                entry.Add(data);
            }
            data.Add(new XElement("Item", new XElement("Key", TemplateKey), new XElement("Value", template.ToString())));
        }
    }
}
