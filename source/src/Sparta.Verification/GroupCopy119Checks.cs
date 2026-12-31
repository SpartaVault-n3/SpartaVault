using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Sparta Vault 1.1.9: a group copied to a new vault and a vault copied into a group (docs/DESIGN-GROUP-VAULT-COPY-120.md).
// Synthetic vaults only, no network.
internal static partial class CoreChecks
{
    private const string CopyPassword = "synthetic copy password", ExportPassword = "synthetic export password";

    internal static async Task GroupCopy119()
    {
        Check119CopyFidelity();
        Console.WriteLine("PASS 1.1.9 copy: fields, protection, attachments, history, dates, tags, icons, passkey fields and group properties are preserved.");
        Check119CopyIdentity();
        Console.WriteLine("PASS 1.1.9 copy: every group and entry gets a new UUID, history follows its entry, and two copies share nothing.");
        Check119CopyReferences();
        Console.WriteLine("PASS 1.1.9 copy: references inside the copy follow it, also in protected values; others are kept and counted.");
        Check119CopyExclusions();
        Console.WriteLine("PASS 1.1.9 copy: archived entries only when chosen; recycle bin and templates left out; previous parents follow copied groups.");
        await Check119ProtectedGroups();
        Console.WriteLine("PASS 1.1.9 copy: no group in the recycle bin, the templates group or an archive, at any depth, can be exported or imported into.");
        await Check119UnrelatedArchive();
        Console.WriteLine("PASS 1.1.9 export: archived entries from elsewhere never enter the copy, also those archived from the exported group.");
        Check119CopyLimits();
        Console.WriteLine("PASS 1.1.9 copy: history limits counted beforehand; depth, 4.1 data for a 4.0 vault and unknown content are refused.");
        await Check119GroupExport();
        Console.WriteLine("PASS 1.1.9 export: new verified vault, fresh authentication, no overwrite, open vault unchanged, read-only session allowed.");
        await Check119GroupExportFailures();
        Console.WriteLine("PASS 1.1.9 export: changed scope, failure, cancellation and lock write nothing.");
        await Check119VaultImport();
        Console.WriteLine("PASS 1.1.9 import: one new group, source file unchanged, duplicates listed, snapshot first, twice gives two copies.");
        await Check119VaultImportFailures();
        Console.WriteLine("PASS 1.1.9 import: changed source or destination, failure, cancellation, lock and invalid destinations change nothing.");
        await RepeatedHistory119();
        Console.WriteLine("PASS 1.1.9 sync: an older version stored twice no longer stops synchronization; every different version is kept.");
        await Check119Synchronization();
        Console.WriteLine("PASS 1.1.9 sync: an imported vault synchronizes with one upload and no review, beside a change from another device.");
    }

    private static string Folder119(string name)
    {
        var folder = Path.Combine(Path.GetTempPath(), $"Sparta119-{name}-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        return folder;
    }

    private static string Hex119(Guid id) => Convert.ToHexString(id.ToByteArray());

    private sealed record Rich(Guid Work, Guid Sub, Guid Login, Guid Peer, Guid Outside, Guid Old);

    /// <summary>A model with every kind of content a copy must keep, in the group Work, and things around it that must stay.</summary>
    private static Rich Seed119(KdbxDocument model)
    {
        var time = new DateTimeOffset(2021, 3, 4, 5, 6, 7, TimeSpan.Zero);
        var serial = 0;
        XElement Times(bool expires = false)
        {
            var times = KdbxDocument.Times(time.AddDays(++serial));
            if (expires) { times.SetElementValue("Expires", "True"); times.SetElementValue("ExpiryTime", KdbxDocument.Time(time.AddYears(9))); }
            return times;
        }
        XElement Group(XElement parent, string name, Guid id, params object[] more)
        {
            var group = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(id)), new XElement("Name", name), new XElement("IconID", 37), Times(), more);
            parent.Add(group);
            return group;
        }
        XElement Entry(XElement? parent, string title, Guid id, params object[] more)
        {
            var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(id)), new XElement("IconID", 3), Times(), more);
            KdbxDocument.SetField(entry, "Title", title, false);
            KdbxDocument.SetField(entry, "UserName", title.ToLowerInvariant() + "@example.test", false);
            KdbxDocument.SetField(entry, "Password", "secret of " + title, true);
            KdbxDocument.SetField(entry, "URL", $"https://{title.ToLowerInvariant()}.example.test/", false);
            KdbxDocument.SetField(entry, "Notes", "Line one\r\nLine two é 漢字", false);
            parent?.Add(entry);
            return entry;
        }
        int Attach(string text) { model.Binaries.Add([1, .. Encoding.UTF8.GetBytes(text)]); return model.Binaries.Count - 1; }
        XElement Binary(string name, int index) => new("Binary", new XElement("Key", name), new XElement("Value", new XAttribute("Ref", index)));
        string Icon(string name, byte seed)
        {
            var list = model.Metadata.Element("CustomIcons");
            if (list is null) model.Metadata.Add(list = new XElement("CustomIcons"));
            var id = KdbxDocument.Pack(Guid.NewGuid());
            list.Add(new XElement("Icon", new XElement("UUID", id), new XElement("Data", Convert.ToBase64String([137, 80, 78, 71, seed])),
                new XElement("Name", name), new XElement("LastModificationTime", KdbxDocument.Time(time))));
            return id;
        }

        var ids = new Rich(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var root = model.RootGroup;
        var (groupIcon, siteIcon, oldIcon) = (Icon("Group icon", 1), Icon("Site icon", 2), Icon("Old icon", 3));
        _ = Icon("Unused icon", 4);
        var (unrelated, shared, single, past) = (Attach("unrelated attachment"), Attach("shared attachment"), Attach("single attachment"), Attach("attachment of an old version"));

        var elsewhere = Group(root, "Elsewhere", ids.Old);
        Entry(elsewhere, "Outside", ids.Outside, Binary("unrelated.txt", unrelated));
        var work = Group(root, "Work", ids.Work, new XElement("Notes", "Notes of the group"), new XElement("CustomIconUUID", groupIcon),
            new XElement("Tags", "group tag"), new XElement("EnableAutoType", "False"), new XElement("EnableSearching", "null"),
            new XElement("PreviousParentGroup", KdbxDocument.Pack(ids.Old)), new XElement("LastTopVisibleEntry", KdbxDocument.Pack(ids.Login)),
            new XElement("DefaultAutoTypeSequence", "{USERNAME}{ENTER}"),
            new XElement("CustomData", new XElement("Item", new XElement("Key", "peer.group"), new XElement("Value", "kept"))));

        var login = Entry(work, "Login", ids.Login, new XElement("CustomIconUUID", siteIcon), new XElement("ForegroundColor", "#112233"),
            new XElement("BackgroundColor", "#445566"), new XElement("OverrideURL", "cmd://synthetic"), new XElement("QualityCheck", "False"),
            new XElement("Tags", "one;two words"), Binary("shared.txt", shared), Binary("single.bin", single),
            new XElement("AutoType", new XElement("Enabled", "True"), new XElement("DataTransferObfuscation", "0"),
                new XElement("DefaultSequence", $"{{REF:U@I:{Hex119(ids.Peer)}}}{{TAB}}"),
                new XElement("Association", new XElement("Window", "Synthetic - *"), new XElement("KeystrokeSequence", "{PASSWORD}"))),
            new XElement("PreviousParentGroup", KdbxDocument.Pack(ids.Sub)),
            new XElement("CustomData", new XElement("Item", new XElement("Key", Vault.WebsiteIconKey), new XElement("Value", "login.example.test " + siteIcon)),
                new XElement("Item", new XElement("Key", "KnownBad"), new XElement("Value", "true"), new XElement("LastModificationTime", KdbxDocument.Time(time)))));
        login.Element("Times")!.ReplaceWith(Times(expires: true));
        KdbxDocument.SetField(login, "otp", "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60", true);
        KdbxDocument.SetField(login, "KPEX_PASSKEY_PRIVATE_KEY_PEM", "synthetic passkey material", true);
        KdbxDocument.SetField(login, "KPEX_PASSKEY_RELYING_PARTY", "login.example.test", false);
        KdbxDocument.SetField(login, "Recovery code", "protected custom", true);
        KdbxDocument.SetField(login, "Plain field", "plain custom", false);
        KdbxDocument.SetField(login, "Peer password", $"{{ref:p@i:{Hex119(ids.Peer).ToLowerInvariant()}}} and text é", true);
        KdbxDocument.SetField(login, "Peer reference", $"{{REF:P@I:{Hex119(ids.Peer)}}} and text", true);
        var history = new XElement("History");
        for (var version = 0; version < 4; version++)
        {
            var old = Entry(null, "Login", ids.Login, new XElement("CustomIconUUID", oldIcon), Binary("old.txt", past), Binary("shared.txt", shared),
                new XElement("PreviousParentGroup", KdbxDocument.Pack(ids.Old)));
            KdbxDocument.SetField(old, "Password", $"old secret {version}", true);
            history.Add(old);
        }
        login.Add(history);
        Entry(work, "Peer", ids.Peer);

        var sub = Group(work, "Sub", ids.Sub, new XElement("PreviousParentGroup", KdbxDocument.Pack(ids.Work)));
        Entry(sub, "Nested", Guid.NewGuid(), new XElement("PreviousParentGroup", KdbxDocument.Pack(ids.Work)), Binary("same.txt", shared));
        Entry(Group(work, "Archive", Guid.NewGuid()), "Archived", Guid.NewGuid());
        return ids;
    }

    private static KdbxDocument RichModel(out Rich ids, KdbxSettings? settings = null)
    {
        var model = KdbxDocument.Create("Rich synthetic", settings ?? Quick);
        ids = Seed119(model);
        Require(KdbxXml.Validate(model), "1.1.9 copy: the fixture is a valid vault");
        return model;
    }

    /// <summary>
    /// The content of a group tree written out independently of <see cref="GroupCopy"/>: identifiers become the title or name
    /// they stand for, attachments and icons their hash, protected values are marked and opened. Equal text means equal content.
    /// </summary>
    private static string Content119(KdbxDocument model, XElement group, bool top = true)
    {
        var names = group.DescendantsAndSelf().Where(node => node.Name.LocalName is "Group" || node.Name.LocalName is "Entry" && node.Parent?.Name != "History")
            .ToDictionary(node => (string)node.Element("UUID")!, node => node == group ? "<top>" : node.Name.LocalName == "Group" ? "G:" + (string?)node.Element("Name")
                : "E:" + KdbxDocument.Field(node, "Title"));
        string Named(string value) => names.GetValueOrDefault(value, "<outside>");
        var images = model.Metadata.Element("CustomIcons")?.Elements("Icon").ToDictionary(node => (string)node.Element("UUID")!,
            node => $"{(string?)node.Element("Data")}/{(string?)node.Element("Name")}/{(string?)node.Element("LastModificationTime")}") ?? [];
        var text = new StringBuilder();
        void Write(XElement node, int depth)
        {
            var name = node.Name.LocalName;
            // KeePassXC writes an empty History for an entry without older versions: the same as none.
            if (name is "LastTopVisibleEntry" || name is "History" && !node.HasElements) return;
            if (top && depth == 1 && name is "UUID" or "Name" && node.Parent == group) return;
            var value = node.HasElements ? "" : node.Value;
            if (name == "PreviousParentGroup")
            {
                if (node.Parent == group || Named(value) == "<outside>") return;
                value = Named(value);
            }
            else if (name == "UUID") value = Named(value);
            else if (name == "CustomIconUUID") value = images[value];
            else if (name == "Value" && node.Attribute("Ref") is { } reference) value = "attachment " + Convert.ToHexString(SHA256.HashData(model.Binaries[int.Parse(reference.Value)]));
            else if (KdbxDocument.IsProtected(node)) value = "protected " + Encoding.UTF8.GetString(MemorySecret.Open(value));
            foreach (var (id, image) in images) value = value.Replace(" " + id, " " + image);
            foreach (var (id, label) in names) value = value.Replace(Hex119(KdbxDocument.ParseId(id)), label, StringComparison.OrdinalIgnoreCase);
            text.Append(' ', depth).Append(name).Append('=').Append(value).Append('\n');
            // The order of an element's own properties has no meaning; the order of groups, entries and versions has.
            var children = node.Elements().ToArray();
            foreach (var child in children.Where(child => child.Name.LocalName is not ("Group" or "Entry" or "History"))
                .OrderBy(child => child.Name.LocalName, StringComparer.Ordinal).ThenBy(child => (string?)child.Element("Key"), StringComparer.Ordinal)) Write(child, depth + 1);
            foreach (var child in children.Where(child => child.Name.LocalName is "Group" or "Entry" or "History")) Write(child, depth + 1);
        }
        Write(group, 0);
        return text.ToString();
    }

    private static GroupCopy Copy119(KdbxDocument source, Guid group, KdbxDocument target, bool archived = true, XElement? into = null, string? name = null) =>
        GroupCopy.Prepare(source, source.FindGroup(group)!, target, into, archived, default, name: name);

    private static void Check119CopyFidelity()
    {
        using var source = RichModel(out var ids);
        var before = source.Xml.ToString();
        using var target = KdbxDocument.Create("New", Quick);
        using (var copy = Copy119(source, ids.Work, target))
        {
            var said = copy.Summary;
            Require(said is { Groups: 2, Entries: 4, Attachments: 3, HistoryVersions: 4, HistoryLeftOut: 0, Archived: 1, ArchivedIncluded: true, EntriesWithPasskeys: 1 },
                "1.1.9 copy: the summary counts what is copied: " + said);
            Require(target.Binaries.Count == 0 && !target.RootGroup.Descendants("Entry").Any(), "1.1.9 copy: preparing changes nothing");
            copy.AddTo(null);
        }
        Require(source.Xml.ToString() == before, "1.1.9 copy: the source model is unchanged");
        Require(KdbxXml.Validate(target), "1.1.9 copy: the result is a valid vault");
        var (expected, actual) = (Content119(source, source.FindGroup(ids.Work)!), Content119(target, target.RootGroup));
        Require(expected == actual, "1.1.9 copy: content differs: " + string.Join(" | ", expected.Split('\n').Except(actual.Split('\n')).Concat(actual.Split('\n').Except(expected.Split('\n'))).Take(6)));
        Require(expected.Contains("E:Peer} and text") && expected.Contains("protected synthetic passkey material") && expected.Contains("old secret 3"), "1.1.9 copy: the comparison sees the content");
        Require(target.Binaries.Count == 3 && target.Metadata.Element("CustomIcons")!.Elements().Count() == 3 && (string?)target.RootGroup.Element("Name") == "New",
            "1.1.9 copy: one copy of each attachment and icon that is used, none of the others, and the new vault keeps its name");
        // The same through encryption, into an existing vault that already has one of the attachments and icons.
        using var key = KdbxKey.Create(CopyPassword);
        using var reopened = KdbxFile.Open(KdbxFile.Save(target, key), key);
        using var other = KdbxDocument.Create("Other", Quick);
        other.Binaries.Add(source.Binaries[1].ToArray());
        other.Metadata.Add(new XElement("CustomIcons", new XElement(source.Metadata.Element("CustomIcons")!.Elements("Icon").First())));
        using var back = GroupCopy.Prepare(reopened, reopened.RootGroup, other, other.RootGroup, true, default, name: "Work");
        back.AddTo(other.RootGroup);
        Require(KdbxXml.Validate(other) && Content119(other, other.RootGroup.Element("Group")!) == expected, "1.1.9 copy: export, encryption and import keep the content");
        Require(other.Binaries.Count == 3 && other.Metadata.Element("CustomIcons")!.Elements().Count() == 3, "1.1.9 copy: an attachment or icon already there is reused");
    }

    private static HashSet<string> Ids119(XElement group) => group.DescendantsAndSelf().Where(node => node.Name.LocalName is "Group" or "Entry")
        .Select(node => (string)node.Element("UUID")!).ToHashSet();

    private static void Check119CopyIdentity()
    {
        using var source = RichModel(out var ids);
        using var target = KdbxDocument.Create("Two copies", Quick);
        foreach (var name in new[] { "First", "Second" })
            using (var copy = Copy119(source, ids.Work, target, into: target.RootGroup, name: name)) copy.AddTo(target.RootGroup);
        Require(KdbxXml.Validate(target), "1.1.9 copy: two copies in one vault are valid");
        var sets = target.RootGroup.Elements("Group").Select(Ids119).ToArray();
        Require(sets is [{ Count: 7 }, { Count: 7 }] && !sets[0].Overlaps(sets[1]) && !sets[0].Union(sets[1]).ToHashSet().Overlaps(Ids119(source.RootGroup)),
            "1.1.9 copy: no identifier is shared");
        foreach (var version in target.RootGroup.Descendants("Entry").Where(node => node.Parent!.Name == "History"))
            Require((string?)version.Element("UUID") == (string?)version.Parent!.Parent!.Element("UUID"), "1.1.9 copy: history carries its entry's identifier");
        Require(target.Binaries.Count == 3, "1.1.9 copy: a second copy reuses the attachments");
    }

    private static void Check119CopyReferences()
    {
        using var source = RichModel(out var ids);
        var peer = source.FindEntry(ids.Peer)!;
        KdbxDocument.SetField(peer, "Outside", $"{{REF:P@I:{Hex119(ids.Outside)}}}", true);
        var nested = source.FindGroup(ids.Sub)!.Element("Entry")!;
        // One of each: by title, an incomplete one, and an identifier that is right but asks for an unknown field.
        KdbxDocument.SetField(nested, "Notes", $"{{REF:U@T:Peer}} {{REF:P@I:1234}} {{REF:X@I:{Hex119(ids.Peer)}}} {{REF:", false);
        KdbxDocument.SetField(nested, "Twice", $"{{REF:P@I:{Hex119(ids.Peer)}}}/{{REF:U@I:{Hex119(ids.Login)}}}", false);
        using var target = KdbxDocument.Create("References", Quick);
        using var copy = Copy119(source, ids.Work, target);
        // Login: automatic typing and two protected fields. Nested: two in one field.
        Require(copy.Summary is { ReferencesUpdated: 5, EntriesWithOtherReferences: 2 }, "1.1.9 copy: references counted: " + copy.Summary);
        copy.AddTo(null);
        XElement Find(string title) => target.RootGroup.Descendants("Entry").Single(entry => entry.Parent!.Name == "Group" && KdbxDocument.Field(entry, "Title") == title);
        var (newPeer, newLogin) = (Hex119(KdbxDocument.Id(Find("Peer"))), Hex119(KdbxDocument.Id(Find("Login"))));
        var field = Find("Login").Elements("String").Single(item => (string?)item.Element("Key") == "Peer password").Element("Value")!;
        Require(KdbxDocument.IsProtected(field) && !field.Value.Contains("ref", StringComparison.Ordinal) &&
                KdbxDocument.Field(Find("Login"), "Peer password") == $"{{ref:p@i:{newPeer}}} and text é", "1.1.9 copy: a protected reference follows and stays protected");
        Require((string?)Find("Login").Element("AutoType")!.Element("DefaultSequence") == $"{{REF:U@I:{newPeer}}}{{TAB}}", "1.1.9 copy: an automatic typing reference follows");
        Require(KdbxDocument.Field(Find("Nested"), "Twice") == $"{{REF:P@I:{newPeer}}}/{{REF:U@I:{newLogin}}}", "1.1.9 copy: several references in one field follow");
        Require(KdbxDocument.Field(Find("Peer"), "Outside") == $"{{REF:P@I:{Hex119(ids.Outside)}}}" &&
                KdbxDocument.Field(Find("Nested"), "Notes") == KdbxDocument.Field(nested, "Notes"), "1.1.9 copy: other references stay as written");
        Require(!target.RootGroup.Descendants("Entry").Any(entry => KdbxDocument.Field(entry, "Title") == "Outside"), "1.1.9 copy: an entry outside the group is never added");
    }

    private static void Check119CopyExclusions()
    {
        using var source = RichModel(out var ids);
        var work = source.FindGroup(ids.Work)!;
        // A recycle bin and a templates group inside the copied group, and an archive inside an archive.
        foreach (var (name, field) in new[] { ("Bin", "RecycleBinUUID"), ("Templates", "EntryTemplatesGroup") })
        {
            var group = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", name), KdbxDocument.Times(DateTimeOffset.UtcNow));
            var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), KdbxDocument.Times(DateTimeOffset.UtcNow));
            KdbxDocument.SetField(entry, "Title", "In " + name, false);
            group.Add(entry);
            work.Add(group);
            source.Metadata.SetElementValue(field, (string)group.Element("UUID")!);
        }
        var archive = work.Elements("Group").Single(Vault.IsArchiveGroup);
        archive.Add(new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", "Below"), KdbxDocument.Times(DateTimeOffset.UtcNow),
            new XElement(archive.Element("Entry")!)));
        archive.Element("Group")!.Element("Entry")!.SetElementValue("UUID", KdbxDocument.Pack(Guid.NewGuid()));
        Require(KdbxXml.Validate(source), "1.1.9 copy: the exclusion fixture is valid");
        foreach (var included in new[] { false, true })
        {
            using var target = KdbxDocument.Create("Exclusions", Quick);
            using var copy = Copy119(source, ids.Work, target, included);
            Require(copy.Summary is { Archived: 2, RecycledLeftOut: 1, TemplatesLeftOut: 1 } && copy.Summary.ArchivedIncluded == included &&
                    copy.Summary.Entries == (included ? 5 : 3) && copy.Summary.Groups == (included ? 3 : 1), "1.1.9 copy: exclusions counted: " + copy.Summary);
            copy.AddTo(null);
            var titles = target.RootGroup.Descendants("Entry").Where(entry => entry.Parent!.Name == "Group").Select(entry => KdbxDocument.Field(entry, "Title")).ToArray();
            Require(titles.Contains("Archived") == included && !titles.Any(title => title.StartsWith("In ", StringComparison.Ordinal)), "1.1.9 copy: exclusions stay behind");
            // Requirement 3: a previous parent that was copied (also the copied group itself) follows; any other is left out.
            var sub = target.RootGroup.Elements("Group").Single(group => (string?)group.Element("Name") == "Sub");
            var login = target.RootGroup.Elements("Entry").Single(entry => KdbxDocument.Field(entry, "Title") == "Login");
            Require((string?)sub.Element("PreviousParentGroup") == KdbxDocument.Pack(target.Identity) &&
                    (string?)login.Element("PreviousParentGroup") == (string?)sub.Element("UUID") &&
                    login.Element("History")!.Elements("Entry").All(version => version.Element("PreviousParentGroup") is null) &&
                    target.RootGroup.Element("PreviousParentGroup") is null, "1.1.9 copy: previous parents follow the copied groups only");
        }
    }

    private static XElement Plain119(XElement parent, string name, string? title = null)
    {
        var group = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", name), KdbxDocument.Times(DateTimeOffset.UtcNow));
        if (title is not null)
        {
            var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), KdbxDocument.Times(DateTimeOffset.UtcNow));
            KdbxDocument.SetField(entry, "Title", title, false);
            KdbxDocument.SetField(entry, "Password", "secret of " + title, true);
            group.Add(entry);
        }
        parent.Add(group);
        return group;
    }

    /// <summary>Lead-DEV, December 22, 2026: the groups below a protected group are protected too, in the menu and in Core.</summary>
    private static async Task Check119ProtectedGroups()
    {
        var folder = Folder119("protected");
        try
        {
            var (path, other) = (Path.Combine(folder, "open.kdbx"), Path.Combine(folder, "other.kdbx"));
            WriteRich119(other);
            var refused = new List<Guid>();
            Guid allowed = default, parent = default;
            using (var key = KdbxKey.Create(CopyPassword))
            using (Vault.Create(path, "Protected synthetic", key, default, Quick, model =>
            {
                var root = model.RootGroup;
                parent = KdbxDocument.Id(Plain119(root, "Ordinary", "Ordinary entry"));
                // Each protected group sits in an ordinary one, with two levels below it.
                foreach (var (name, field) in new[] { ("Bin", "RecycleBinUUID"), ("Templates", "EntryTemplatesGroup"), ("Archive", "") })
                {
                    var top = Plain119(model.FindGroup(parent)!, name, name + " 0");
                    var child = Plain119(top, name + " child", name + " 1");
                    var below = Plain119(child, name + " grandchild", name + " 2");
                    refused.AddRange(new[] { top, child, below }.Select(KdbxDocument.Id));
                    if (field.Length > 0) model.Metadata.SetElementValue(field, (string)top.Element("UUID")!);
                }
                // The same names as ordinary groups are not protected.
                allowed = KdbxDocument.Id(Plain119(Plain119(root, "Templates"), "Templates child", "Allowed entry"));
            })) { }
            var hash = Hash(path);
            await using var session = new VaultSession();
            await session.OpenAsync(path, CopyPassword);
            await session.OpenVaultToImportAsync(other, CopyPassword, null, true, allowed, true);
            foreach (var id in refused)
            {
                var details = await session.GroupDetailsAsync(id);
                Require(!details.CanExport && !details.CanImportVault, "1.1.9 copy: not offered for a protected group: " + details.Name);
                await RefuseAsync(() => session.GroupExportSummaryAsync(id, true), "invalid_group_source", "1.1.9 copy: summary refused: " + details.Name);
                await RefuseAsync(() => session.VaultImportSummaryAsync(id, true), "invalid_group_target", "1.1.9 copy: destination refused: " + details.Name);
                // Core refuses on its own too, with the right credentials and whatever summary the caller claims.
                Require(await session.VerifyCredentialsAsync(CopyPassword, null, true), "1.1.9 copy: authenticated");
                var destination = Path.Combine(folder, "refused.kdbx");
                await RefuseAsync(() => session.ExportGroupAsync(id, true, "claimed", destination, "Refused", ExportPassword, null), "invalid_group_source", "1.1.9 copy: export refused: " + details.Name);
                await RefuseAsync(() => session.ImportVaultAsync(id, true, "claimed"), "invalid_group_target", "1.1.9 copy: import refused: " + details.Name);
                Require(!File.Exists(destination), "1.1.9 copy: nothing written for " + details.Name);
            }
            Require(await session.GroupDetailsAsync(allowed) is { CanExport: true, CanImportVault: true }, "1.1.9 copy: an ordinary group of the same name is allowed");
            // From the ordinary group above them: bin and templates never, the archive only when chosen.
            foreach (var archived in new[] { false, true })
                Require(await session.GroupExportSummaryAsync(parent, archived) is { RecycledLeftOut: 3, TemplatesLeftOut: 3, Archived: 3 } summary && summary.Entries == (archived ? 4 : 1),
                    "1.1.9 copy: protected groups below the copied one stay behind at every depth");
            Require(Hash(path) == hash, "1.1.9 copy: the open vault's file is unchanged");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    /// <summary>Lead-DEV, December 22, 2026: a personal group's export holds nothing archived elsewhere in the family vault.</summary>
    private static async Task Check119UnrelatedArchive()
    {
        var folder = Folder119("archive");
        try
        {
            var path = Path.Combine(folder, "family.kdbx");
            Guid personal = default;
            using (var key = KdbxKey.Create(CopyPassword))
            using (Vault.Create(path, "Family synthetic", key, default, Quick, model =>
            {
                var root = model.RootGroup;
                var mine = Plain119(root, "Personal", "Mine");
                personal = KdbxDocument.Id(mine);
                Plain119(mine, "Archive", "Mine archived inside");
                Plain119(Plain119(root, "Other person", "Theirs"), "Archive", "Theirs archived inside");
                var shared = Plain119(root, "Archive", "Shared archived");
                Plain119(shared, "Personal", "Same group name in the archive");
                // Archived from the personal group, so it names it as its previous place; and an attachment nobody else uses.
                var moved = Plain119(shared, "Moved", "Archived from Personal").Element("Entry")!;
                moved.Add(new XElement("PreviousParentGroup", KdbxDocument.Pack(personal)));
                model.Binaries.Add([1, .. Encoding.UTF8.GetBytes("unrelated archived attachment")]);
                moved.Add(new XElement("Binary", new XElement("Key", "a.txt"), new XElement("Value", new XAttribute("Ref", model.Binaries.Count - 1))));
            })) { }
            await using var session = new VaultSession();
            await session.OpenAsync(path, CopyPassword);
            foreach (var archived in new[] { false, true })
            {
                var summary = await session.GroupExportSummaryAsync(personal, archived);
                Require(summary is { Archived: 1, Attachments: 0 } && summary.Entries == (archived ? 2 : 1), "1.1.9 export: only the group's own archive is counted: " + summary);
                await session.VerifyCredentialsAsync(CopyPassword, null, true);
                var destination = Path.Combine(folder, $"personal {archived}.kdbx");
                await session.ExportGroupAsync(personal, archived, summary.Fingerprint, destination, "Personal", ExportPassword, null);
                using var written = Read119(destination, ExportPassword);
                var titles = written.RootGroup.Descendants("Entry").Select(entry => KdbxDocument.Field(entry, "Title")).Order().ToArray();
                Require(titles.SequenceEqual(archived ? new[] { "Mine", "Mine archived inside" } : new[] { "Mine" }) && written.Binaries.Count == 0,
                    "1.1.9 export: nothing archived elsewhere is in the new vault: " + string.Join(", ", titles));
            }
            Require((await session.GroupDetailsAsync(personal)).CanExport && (await session.SearchAsync()).Any(entry => entry.Title == "Mine"), "1.1.9 export: the source entries stay");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static void Check119CopyLimits()
    {
        using var source = RichModel(out var ids);
        // Fewer versions than the source: counted before anything is copied, and the newest ones are kept.
        using (var small = KdbxDocument.Create("Small history", Quick))
        {
            small.Metadata.SetElementValue("HistoryMaxItems", 2);
            using var copy = Copy119(source, ids.Work, small);
            Require(copy.Summary is { HistoryVersions: 2, HistoryLeftOut: 2, HistoryLimit: 2 }, "1.1.9 copy: history left out is counted");
            copy.AddTo(null);
            var kept = small.RootGroup.Elements("Entry").First().Element("History")!.Elements("Entry").Select(version => KdbxDocument.Field(version, "Password")).ToArray();
            Require(kept is ["old secret 2", "old secret 3"] && HistoryRetention.From(small.Metadata).Prune(small) == 0, "1.1.9 copy: the newest versions are kept and a save removes no more");
        }
        void Refuse(Action action, string code, string label)
        {
            try { action(); }
            catch (PilotFailure failure) when (failure.Code == code) { return; }
            Require(false, label);
        }
        using (var old = new KdbxDocument(0x40000, Quick, 3, null, new XDocument(KdbxDocument.Create("Older format", Quick).Xml), []) { CanWrite = true })
        {
            var xml = old.Xml.ToString();
            Refuse(() => Copy119(source, ids.Work, old, into: old.RootGroup).Dispose(), "copy_requires_kdbx41", "1.1.9 copy: 4.1 data for a 4.0 vault is refused");
            Require(old.Xml.ToString() == xml && old.FormatVersion == 0x40000, "1.1.9 copy: the 4.0 vault is unchanged");
            // Without data 4.0 has no place for, the same vault is a valid destination.
            using var plain = KdbxDocument.Create("Plain", Quick);
            var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), KdbxDocument.Times(DateTimeOffset.UtcNow));
            KdbxDocument.SetField(entry, "Title", "Plain", false);
            plain.RootGroup.Add(entry);
            using var copy = GroupCopy.Prepare(plain, plain.RootGroup, old, old.RootGroup, true, default, name: "Plain");
            copy.AddTo(old.RootGroup);
            using var key = KdbxKey.Create(CopyPassword);
            using var reopened = KdbxFile.Open(KdbxFile.Save(old, key), key);
            Require(reopened.FormatVersion == 0x40000 && reopened.Entries().Count == 1, "1.1.9 copy: a 4.0 vault receives data it can hold");
        }
        using (var deep = KdbxDocument.Create("Deep", Quick))
        {
            var at = deep.RootGroup;
            for (var level = 0; level < 86; level++)
            {
                var next = new XElement("Group", new XElement("UUID", KdbxDocument.Pack(Guid.NewGuid())), new XElement("Name", "Level"));
                at.Add(next);
                at = next;
            }
            Refuse(() => Copy119(source, ids.Work, deep, into: at).Dispose(), "group_depth", "1.1.9 copy: too deep is refused");
        }
        source.CanWrite = false;
        using var target = KdbxDocument.Create("Unknown", Quick);
        Refuse(() => Copy119(source, ids.Work, target).Dispose(), "copy_unsupported_content", "1.1.9 copy: content Sparta does not know is refused");
    }
}
