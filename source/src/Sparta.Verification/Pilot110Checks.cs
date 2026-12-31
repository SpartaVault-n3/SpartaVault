using Sparta.Core;

// 1.1 Phase A: pilot fixes. Disposable synthetic vaults under a fresh temporary folder, synthetic passwords only.
internal static partial class CoreChecks
{
    internal static async Task Pilot110()
    {
        await Check110Archive();
        await Check110OneTimePasswords();
        await Check110WebsiteIcons();
    }

    // A3: an icon that belongs to another website. Synthetic PNG fixtures (distinct bytes per "site") are stored through
    // SetWebsiteIconsAsync as the app does. An entry duplicated and pointed at another site keeps the first site's image;
    // SharedWebsiteIconsAsync finds exactly the entries whose image is also used for another host (recycled entries and
    // icons used for one host only are not listed). Replacing with the image fetched for each entry's own host changes
    // only the entry whose image differs: entries that already show their image get no new revision.
    private static async Task Check110WebsiteIcons()
    {
        static byte[] Png(byte marker) =>
            [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0, 0, 0, 0, marker];
        static string? Host(string website) => Uri.TryCreate(website, UriKind.Absolute, out var url) ? url.Host : null;
        var alphaIcon = Png(1);
        var betaIcon = Png(2);
        var gammaIcon = Png(3);
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-icons-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "icons.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Icon synthetic", "synthetic password")).RootGroup;
            async Task<Guid> Add(string title, string website) =>
                await session.UpdateEntryAsync(new EntryEdit(null, root, title, "demo@example.test", website, "", "synthetic"));
            var alpha = await Add("Alpha", "https://alpha.example.com/");
            var alphaLogin = await Add("Alpha login", "https://alpha.example.com/login");
            var gamma = await Add("Gamma", "https://gamma.example.net/");
            var binned = await Add("Binned", "https://delta.example.org/");
            Require(await session.SetWebsiteIconsAsync([(alpha, alphaIcon), (alphaLogin, alphaIcon), (gamma, gammaIcon), (binned, alphaIcon)]) == 4,
                "A3: website icons stored");
            await session.DeleteEntryAsync(binned);
            // The reported pattern: an entry duplicated (icon and all) and pointed at another website.
            var beta = await session.DuplicateEntryAsync(alpha);
            await session.UpdateEntryAsync(new EntryEdit(beta, root, "Beta", "demo@example.test", "https://beta.example.org/", "", null));
            await session.CommitChangesAsync();
            Require((await session.DetailsAsync(beta)).Summary.CustomIcon == (await session.DetailsAsync(alpha)).Summary.CustomIcon,
                "A3: reproduced: a duplicated entry pointed at another website keeps the first website's icon");

            var shared = await session.SharedWebsiteIconsAsync(Host);
            Require(shared.Select(entry => entry.Id).Order().SequenceEqual(new[] { alpha, alphaLogin, beta }.Order()),
                $"A3: entries sharing an image across websites are found ({shared.Count}); single-site icons and recycled entries are not");

            var historyBefore = (await session.DetailsAsync(alpha)).HistoryCount;
            var icons = new Dictionary<string, byte[]> { ["alpha.example.com"] = alphaIcon, ["beta.example.org"] = betaIcon };
            var changed = await session.SetWebsiteIconsAsync(shared.Select(entry => (entry.Id, icons[Host(entry.Website)!])).ToArray(), replace: true);
            Require(changed == 1 && (await session.DetailsAsync(alpha)).HistoryCount == historyBefore,
                $"A3: refreshing changes only the entry whose icon differs ({changed} changed); others get no new revision");
            await session.CommitChangesAsync();
            Require((await session.SharedWebsiteIconsAsync(Host)).Count == 0, "A3: after the refresh no icon is shared across websites");
            var betaIconId = (await session.DetailsAsync(beta)).Summary.CustomIcon!;
            Require((await session.ReadCustomIconAsync(betaIconId))!.SequenceEqual(betaIcon) &&
                    (await session.ReadCustomIconAsync((await session.DetailsAsync(alpha)).Summary.CustomIcon!))!.SequenceEqual(alphaIcon),
                "A3: each entry shows its own website's image");
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require((await session.ReadCustomIconAsync((await session.DetailsAsync(beta)).Summary.CustomIcon!))!.SequenceEqual(betaIcon),
                "A3: the refreshed icon survives encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    // A2: one-time passwords from every supported form, checked against the RFC 6238 test vectors (secret
    // "12345678901234567890" for SHA-1, the 32-byte one for SHA-256, at T = 59 s). Codes never carry the secret, forms
    // that hold the same secret are one source, unsupported forms are listed as unsupported and refuse to generate, TOTP
    // secrets stay out of the entry view's field list but remain editable, and a 1Password item with two TOTP fields
    // keeps the second as a protected otpauth field.
    private static async Task Check110OneTimePasswords()
    {
        const string Sha1Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";                                  // "12345678901234567890"
        const string Sha256Hex = "3132333435363738393031323334353637383930313233343536373839303132"; // 32 ASCII digits
        var at = DateTimeOffset.FromUnixTimeSeconds(59);
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-otp-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(Path.Combine(folder, "otp.kdbx"), "OTP synthetic", "synthetic password")).RootGroup;
            async Task<Guid> Add(string title, params (string Name, bool Protected, string Value)[] fields) =>
                await session.UpdateEntryAsync(new EntryEdit(null, root, title, "demo@example.test", "https://example.test", "", "synthetic",
                    CustomFieldChanges: fields.Select(field => new EntryTemplateValue(field.Name, field.Protected, field.Value)).ToArray()));
            var standard = await Add("Standard",
                ("otp", true, $"otpauth://totp/Example:demo%40example.test?secret={Sha1Secret}&issuer=Example&digits=8"),
                // KeePass's native form of the same secret and parameters: one source, not two.
                ("TimeOtp-Secret-Base32", true, "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"), ("TimeOtp-Length", false, "8"),
                ("Recovery code", true, "synthetic-recovery"));
            var native = await Add("Native", ("TimeOtp-Secret-Hex", true, Sha256Hex), ("TimeOtp-Length", false, "8"),
                ("TimeOtp-Algorithm", false, "HMAC-SHA-256"));
            var legacy = await Add("Legacy", ("TOTP Seed", true, Sha1Secret), ("TOTP Settings", false, "30;8"));
            var steam = await Add("Steam", ("TOTP Seed", true, Sha1Secret), ("TOTP Settings", false, "30;S"));
            var imported = await Add("Imported 1.0", ("otp", true, $"otpauth://totp/Two?secret={Sha1Secret}&digits=8"),
                ("one-time password", false, $"otpauth://totp/Second?secret={Sha1Secret}&digits=8&period=60"),
                ("Broken", true, "otpauth://hotp/Counter?secret=GEZDGNBV&counter=1"));

            var details = await session.DetailsAsync(standard);
            Require(details.OneTimePasswords is [{ Field: "otp", Label: "One-time password", Account: "Example:demo@example.test", Supported: true }],
                "A2: an otp URI and KeePass native fields with the same secret are one one-time password, with a readable label");
            var code = await session.OneTimePasswordAsync(standard, "otp", at);
            Require(code is { Code: "94287082", Period: 30 } && code.ValidUntil == DateTimeOffset.FromUnixTimeSeconds(60),
                "A2: otp URI code (RFC 6238 SHA-1 vector) and validity");
            Require(details.ViewFieldNames.SequenceEqual(["Recovery code"]) &&
                    details.Fields.Select(field => field.Name).Order().SequenceEqual(new[] { "Recovery code", "TimeOtp-Length", "TimeOtp-Secret-Base32" }.Order()),
                "A2: TOTP secrets and parameters are left out of the entry view's fields but stay editable");

            var nativeDetails = await session.DetailsAsync(native);
            Require(nativeDetails.OneTimePasswords is [{ Field: "TimeOtp-Secret-Hex", Supported: true }] &&
                    (await session.OneTimePasswordAsync(native, "TimeOtp-Secret-Hex", at)).Code == "46119246",
                "A2: KeePass native TimeOtp fields (hex secret, HMAC-SHA-256, 8 digits; RFC 6238 vector)");
            Require((await session.DetailsAsync(legacy)).OneTimePasswords is [{ Field: "TOTP Seed", Supported: true }] &&
                    (await session.OneTimePasswordAsync(legacy, "TOTP Seed", at)).Code == "94287082",
                "A2: legacy TOTP Seed and TOTP Settings");
            Require((await session.DetailsAsync(steam)).OneTimePasswords is [{ Supported: false }] &&
                    await Refused(() => session.OneTimePasswordAsync(steam, "TOTP Seed", at)),
                "A2: Steam codes are listed as unsupported and generate nothing");

            var importedDetails = await session.DetailsAsync(imported);
            Require(importedDetails.OneTimePasswords.Select(source => (source.Field, source.Supported)).SequenceEqual(
                    [("otp", true), ("one-time password", true), ("Broken", false)]) && importedDetails.ViewFieldNames.Count == 0,
                "A2: otpauth URIs in custom fields (1.0 imports) are one-time passwords; a malformed one is unsupported");
            var second = await session.OneTimePasswordAsync(imported, "one-time password", at);
            // Period 60 at T = 59 s is counter 0: RFC 4226 HOTP value 1284755224, 8 digits 84755224.
            Require(second is { Code: "84755224", Period: 60 } && second.ValidUntil == DateTimeOffset.FromUnixTimeSeconds(60),
                "A2: a second TOTP with its own period");
            Require(await Refused(() => session.OneTimePasswordAsync(imported, "Broken", at)) &&
                    await Refused(() => session.OneTimePasswordAsync(imported, "Missing", at)) &&
                    await Refused(() => session.OneTimePasswordAsync(standard, "Recovery code", at)),
                "A2: unsupported, missing and ordinary fields refuse to generate a code");
            var listed = string.Join("|", new[] { details, nativeDetails, importedDetails }
                .SelectMany(item => item.OneTimePasswords).Select(source => source.Label + source.Account + source.Field));
            Require(!listed.Contains(Sha1Secret, StringComparison.OrdinalIgnoreCase) && !listed.Contains("GEZD", StringComparison.OrdinalIgnoreCase) &&
                    !listed.Contains(Sha256Hex, StringComparison.OrdinalIgnoreCase),
                "A2: one-time password listings carry no secret");

            // Lead-Eng findings: secrets never reach UI models as text, even stored unprotected; parameters still do.
            Require(importedDetails.Fields.Single(field => field.Name == "one-time password") is { Protected: false, Text: null },
                "A2: an unprotected otpauth custom field is sealed in entry details");
            Require(details.Fields.Single(field => field.Name == "TimeOtp-Length").Text == "8",
                "A2: TOTP parameters stay readable in entry details");
            Require(
                    (await session.DetailsAsync(legacy)).Fields.Where(field => field.Name == "TOTP Seed").All(field => field.Text is null),
                "A2: fields holding TOTP secrets are sealed in entry details even when stored unprotected");
            Require(importedDetails.OneTimePasswords.Single(source => source.Field == "one-time password").Unprotected &&
                    !importedDetails.OneTimePasswords.Single(source => source.Field == "otp").Unprotected,
                "A2: a one-time password stored without protection is reported");
            var historyBefore = importedDetails.HistoryCount;
            var secretBefore = await session.RevealCustomFieldAsync(imported, "one-time password");
            Require(await session.ProtectOneTimePasswordAsync(imported, "one-time password") &&
                    !await session.ProtectOneTimePasswordAsync(imported, "one-time password"),
                "A2: protecting a one-time password changes the entry once");
            await session.CommitChangesAsync();
            var protectedDetails = await session.DetailsAsync(imported);
            Require(protectedDetails.HistoryCount == historyBefore + 1 &&
                    protectedDetails.Fields.Single(field => field.Name == "one-time password").Protected &&
                    !protectedDetails.OneTimePasswords.Any(source => source.Unprotected) &&
                    await session.RevealCustomFieldAsync(imported, "one-time password") == secretBefore &&
                    (await session.OneTimePasswordAsync(imported, "one-time password", at)).Code == "84755224" &&
                    (await session.DetailsAsync(standard)).HistoryCount == details.HistoryCount,
                "A2: protection keeps the value and code, adds one revision, and changes no other entry");
            var malformed = await Add("Malformed", ("TimeOtp-Secret-Base32", true, Sha1Secret), ("TimeOtp-Length", false, "eight"));
            Require((await session.DetailsAsync(malformed)).OneTimePasswords is [{ Supported: false }] &&
                    await Refused(() => session.OneTimePasswordAsync(malformed, "TimeOtp-Secret-Base32", at)),
                "A2: malformed parameters after a decoded seed are unsupported (the seed is cleared on that path)");

            // 1PUX: an item with two TOTP fields keeps the second as a protected otpauth field (1.0 kept it as plain text).
            var data = """
            {"accounts":[{"attrs":{"accountName":"Synthetic","uuid":"A"},"vaults":[{"attrs":{"uuid":"v1","name":"Personal","desc":"","type":"P"},"items":[
              {"uuid":"i1","favIndex":0,"createdAt":1735787045,"updatedAt":1735787045,"state":"active","categoryUuid":"001",
               "overview":{"title":"Two codes"},"details":{"loginFields":[],"sections":[{"title":"Security","fields":[
                 {"title":"one-time password","value":{"totp":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}},
                 {"title":"backup code","value":{"totp":"otpauth://totp/Backup?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}]}]}}]}]}]}
            """;
            using var buffer = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                void Put(string name, string text) { using var stream = zip.CreateEntry(name).Open(); stream.Write(System.Text.Encoding.UTF8.GetBytes(text)); }
                Put("export.attributes", """{"version":3,"description":"1Password Unencrypted Export","createdAt":1}""");
                Put("export.data", data);
            }
            buffer.Position = 0;
            var item = Sparta.Import.OnePux.Read(buffer).Single().Items.Single();
            Require(item.Otp is { } first && first.StartsWith("otpauth://totp/", StringComparison.Ordinal) &&
                    item.Fields.Single() is { Name: "Security - backup code", Protected: true } kept && kept.Value.StartsWith("otpauth://totp/Backup", StringComparison.Ordinal),
                "A2: 1PUX keeps a second TOTP field as a protected otpauth field");
        }
        finally { Directory.Delete(folder, recursive: true); }

        static async Task<bool> Refused(Func<Task> operation)
        {
            try { await operation(); return false; }
            catch (VaultOperationException) { return true; }
        }
    }

    // A1: All entries (search without a group) leaves out entries inside a group named "Archive", at any depth, as it
    // leaves out recycled ones; the Archive group lists them; summaries and details say they are archived. A group
    // named Archive inside the recycle bin is recycled, not archived. Listing never changes the stored vault.
    private static async Task Check110Archive()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-archive-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "archive.kdbx");
            await using var session = new VaultSession();
            var summary = await session.CreateAsync(path, "Archive synthetic", "synthetic password");
            var root = summary.RootGroup;
            var personal = await session.CreateGroupAsync(root, "Personal");
            var archive = await session.CreateGroupAsync(personal, "Archive");
            var nested = await session.CreateGroupAsync(archive, "Old cards");
            var topArchive = await session.CreateGroupAsync(root, " archive ");
            var lookalike = await session.CreateGroupAsync(root, "Archives 2020");
            async Task<Guid> Add(Guid group, string title) =>
                await session.UpdateEntryAsync(new EntryEdit(null, group, title, "demo@example.test", "https://example.test", "", "synthetic"));
            var active = await Add(personal, "Active login");
            var archived = await Add(archive, "Archived login");
            var deep = await Add(nested, "Archived card");
            var top = await Add(topArchive, "Top archived");
            var similar = await Add(lookalike, "Not archived");
            var binned = await Add(personal, "Recycled login");
            var binnedArchive = await session.CreateGroupAsync(personal, "Archive");
            var inBinnedArchive = await Add(binnedArchive, "In a recycled archive");
            await session.DeleteEntryAsync(binned);
            await session.DeleteGroupAsync(binnedArchive, permanent: false);
            await session.CommitChangesAsync();
            var stored = File.ReadAllBytes(path);

            var all = await session.SearchAsync();
            Require(all.Select(item => item.Id).Order().SequenceEqual(new[] { active, similar }.Order()) && all.All(item => !item.Archived),
                $"A1: All entries leaves out archived and recycled entries ({all.Count} listed)");
            Require((await session.SearchAsync("Archived login")).Count == 0 && (await session.SearchAsync("Archived card")).Count == 0,
                "A1: searching All entries leaves out archived entries");

            var groups = await session.GroupsAsync();
            Require(groups.Where(group => group.IsArchive).Select(group => group.Id).Order().SequenceEqual(new[] { archive, topArchive }.Order()),
                "A1: groups named Archive (any case, trimmed, any depth, outside the recycle bin) are archive groups");
            var inArchive = await session.SearchAsync("", archive);
            var inNested = await session.SearchAsync("", nested);
            var inTop = await session.SearchAsync("", topArchive);
            Require(inArchive.Single().Id == archived && inNested.Single().Id == deep && inTop.Single().Id == top &&
                    inArchive.Concat(inNested).Concat(inTop).All(item => item.Archived),
                "A1: the Archive group and groups inside it list their entries, marked as archived");
            Require((await session.SearchAsync("", lookalike)).Single() is { Archived: false },
                "A1: a group whose name only starts with Archive is not an archive");
            var recycled = await session.SearchAsync("", binnedArchive);
            Require(recycled.Single().Id == inBinnedArchive && !recycled.Single().Archived,
                "A1: an Archive group in the recycle bin is recycled, not archived");
            Require((await session.DetailsAsync(deep)).Summary.Archived && !(await session.DetailsAsync(active)).Summary.Archived,
                "A1: an opened entry says whether it is archived");
            await session.CommitChangesAsync();
            Require(File.ReadAllBytes(path).AsSpan().SequenceEqual(stored), "A1: listing archived entries does not change the stored vault");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
