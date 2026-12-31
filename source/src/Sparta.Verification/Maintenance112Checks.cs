using Sparta.Core;

// 1.1.2 maintenance release. Disposable synthetic vaults under a fresh temporary folder, synthetic secrets only (the RFC
// 6238 test secrets); no secret is written to the output.
internal static partial class CoreChecks
{
    internal static async Task Maintenance112()
    {
        await Check112OneTimePasswords();
        await Check112WebsiteIconBinding();
        await Check113StaleWebsiteIcons();
    }

    private static string Base32(byte[] bytes)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var output = new System.Text.StringBuilder();
        int buffer = 0, bits = 0;
        foreach (var value in bytes)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5) { bits -= 5; output.Append(alphabet[(buffer >> bits) & 31]); }
        }
        if (bits > 0) output.Append(alphabet[(buffer << (5 - bits)) & 31]);
        return output.ToString();
    }

    // 1.1.3 (pilot report, screenshot): a sign-in entry showed a shop's icon. Its website offers no icon (HTTP 403), and
    // an icon from its former website (or from the entry it was duplicated from) was kept whenever the new website offered
    // none, by the save after the change and by Refresh website icons. 1.1.3 removes it (the entry shows its initials): after
    // a website change, when Refresh proves it is another website's image, or on request. Removal is bound to the website
    // like saving, keeps history, and leaves the icon record for other entries.
    private static async Task Check113StaleWebsiteIcons()
    {
        static byte[] Png(byte marker) =>
            [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0, 0, 0, 0, marker];
        static string? Host(string website) => Uri.TryCreate(website, UriKind.Absolute, out var url) ? url.Host : null;
        var folder = Path.Combine(Path.GetTempPath(), "Sparta113-icons-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "icons.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Icon 1.1.3 synthetic", "synthetic password")).RootGroup;
            var shop = await session.UpdateEntryAsync(new EntryEdit(null, root, "Shop", "demo@example.test", "https://shop.example.com/", "", "synthetic"));
            Require(await session.SetWebsiteIconsAsync([(shop, Png(1), "shop.example.com")], Host) == 1, "1.1.3: shop icon saved");
            // The reported pattern: a duplicate of the shop entry pointed at a sign-in site that offers no icon.
            var account = await session.DuplicateEntryAsync(shop);
            await session.UpdateEntryAsync(new EntryEdit(account, root, "Account ID", "demo@example.test", "https://id.example.org/", "", null));
            var history = (await session.DetailsAsync(account)).HistoryCount;
            var shopIcon = (await session.DetailsAsync(shop)).Summary.CustomIcon!;
            Require((await session.DetailsAsync(account)).Summary.CustomIcon == (await session.DetailsAsync(shop)).Summary.CustomIcon,
                "1.1.3: reproduced: the entry for the sign-in site shows the shop's icon");
            // The icon's website is recorded with the entry: no download is needed to see that the icon is not its own.
            Require(await session.WebsiteIconSourceAsync(shop, Host) == ("shop.example.com", false),
                "1.1.3: a saved icon records its website; no other website shares it");
            Require(await session.WebsiteIconSourceAsync(account, Host) == ("shop.example.com", true),
                "1.1.3: the retargeted duplicate's icon is recorded for another website (offline proof)");
            Require(await session.RemoveWebsiteIconsAsync([(account, "shop.example.com", shopIcon)], Host) == 0 &&
                    await session.RemoveWebsiteIconsAsync([(account, "id.example.org", "AAAAAAAAAAAAAAAAAAAAAQ==")], Host) == 0 &&
                    (await session.DetailsAsync(account)).Summary.CustomIcon is not null,
                "1.1.3: a removal bound to another website, or to an icon the entry no longer shows, changes nothing");
            Require(await session.RemoveWebsiteIconsAsync([(account, "id.example.org", shopIcon)], Host) == 1 &&
                    (await session.DetailsAsync(account)).Summary.CustomIcon is null &&
                    (await session.DetailsAsync(account)).HistoryCount == history + 1 &&
                    (await session.DetailsAsync(shop)).Summary.CustomIcon is { } kept &&
                    (await session.ReadCustomIconAsync(kept))!.SequenceEqual(Png(1)),
                "1.1.3: the stale icon is removed with a history revision; the shop entry keeps its icon");
            Require(await session.RemoveWebsiteIconsAsync([(account, null, shopIcon)], Host) == 0,
                "1.1.3: removing an icon from an entry that shows its initials changes nothing");
            Require(await session.RemoveWebsiteIconsAsync([(shop, null, shopIcon)], Host) == 1 && (await session.DetailsAsync(shop)).Summary.CustomIcon is null,
                "1.1.3: Remove website icon (on request) removes an entry's icon whatever its website");
            Require(await session.WebsiteIconSourceAsync(account, Host) == (null, false), "1.1.3: removing an icon removes its record");
            // An icon from before 1.1.3 (or saved without a website) has no record until its website's image proves equal.
            var legacy = await session.UpdateEntryAsync(new EntryEdit(null, root, "Legacy", "demo@example.test", "https://legacy.example.net/", "", "synthetic"));
            Require(await session.SetWebsiteIconsAsync([(legacy, Png(3))]) == 1 && await session.WebsiteIconSourceAsync(legacy, Host) == (null, false),
                "1.1.3: an icon saved without a website has no record");
            Require(await session.RecordWebsiteIconSourcesAsync([(legacy, Png(3), "other.example.net")], Host) == 0 &&
                    await session.RecordWebsiteIconSourcesAsync([(legacy, Png(3), "legacy.example.net")], Host) == 1 &&
                    await session.RecordWebsiteIconSourcesAsync([(legacy, Png(3), "legacy.example.net")], Host) == 0 &&
                    await session.WebsiteIconSourceAsync(legacy, Host) == ("legacy.example.net", false),
                "1.1.3: recording is bound to the entry's website and to the image it shows, and happens once");
            // Another app (or Sparta without a website) changing the icon leaves no record pointing at the old website.
            Require(await session.SetWebsiteIconsAsync([(legacy, Png(4))], replace: true) == 1 && await session.WebsiteIconSourceAsync(legacy, Host) == (null, false),
                "1.1.3: a changed icon is no longer attributed to the recorded website");
            Require(await session.RecordWebsiteIconSourcesAsync([(legacy, Png(3), "legacy.example.net")], Host) == 0 &&
                    await session.WebsiteIconSourceAsync(legacy, Host) == (null, false),
                "1.1.3: a delayed download of the former image never certifies the newer icon");
            var legacyIcon = (await session.DetailsAsync(legacy)).Summary.CustomIcon!;
            Require(await session.RecordWebsiteIconSourcesAsync([(legacy, Png(4), "legacy.example.net")], Host) == 1, "1.1.3: recorded again for the image it shows");
            Require(await session.RemoveWebsiteIconsAsync([(legacy, "legacy.example.net", shopIcon)], Host) == 0 &&
                    (await session.DetailsAsync(legacy)).Summary.CustomIcon == legacyIcon,
                "1.1.3: a delayed removal decided on an older icon never removes the newer one");
            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require((await session.DetailsAsync(account)).Summary.CustomIcon is null && (await session.DetailsAsync(shop)).Summary.CustomIcon is null,
                "1.1.3: removed icons stay removed after encrypted reopening");
            Require(await session.WebsiteIconSourceAsync(legacy, Host) == ("legacy.example.net", false),
                "1.1.3: the icon's website record survives encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
    // P2 (pilot report): a website icon occasionally showed on an entry for another website, in several vaults. Icons are
    // downloaded in the background and were saved to the entry that asked, whatever its website had become meanwhile
    // (an entry edited twice: the older site's download finishing last; the background sweep finishing after an edit).
    // 1.1.2 binds each download to the host it was fetched for: Core saves it only while the entry's website is still
    // that host. Synthetic PNG fixtures, no network.
    private static async Task Check112WebsiteIconBinding()
    {
        static byte[] Png(byte marker) =>
            [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0, 0, 0, 0, marker];
        static string? Host(string website) => Uri.TryCreate(website, UriKind.Absolute, out var url) ? url.Host : null;
        var folder = Path.Combine(Path.GetTempPath(), "Sparta112-icons-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "icons.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "Icon 1.1.2 synthetic", "synthetic password")).RootGroup;
            var entry = await session.UpdateEntryAsync(new EntryEdit(null, root, "Moved", "demo@example.test", "https://alpha.example.com/", "", "synthetic"));
            var other = await session.UpdateEntryAsync(new EntryEdit(null, root, "Other", "demo@example.test", "https://gamma.example.net/", "", "synthetic"));
            // A download for alpha starts; the user changes the website to beta before it finishes.
            await session.UpdateEntryAsync(new EntryEdit(entry, root, "Moved", "demo@example.test", "https://beta.example.org/", "", null));
            Require(await session.SetWebsiteIconsAsync([(entry, Png(1), "alpha.example.com")], Host) == 0 &&
                    (await session.DetailsAsync(entry)).Summary.CustomIcon is null,
                "1.1.2 P2: a late download for the entry's former website is not saved");
            Require(await session.SetWebsiteIconsAsync([(entry, Png(2), "beta.example.org"), (other, Png(3), "gamma.example.net")], Host) == 2,
                "1.1.2 P2: downloads for the entries' current websites are saved");
            // An edit back to alpha while beta's icon is saved: a replacing download for beta (the older request) is refused.
            await session.UpdateEntryAsync(new EntryEdit(entry, root, "Moved", "demo@example.test", "https://Alpha.Example.com/login", "", null));
            Require(await session.SetWebsiteIconsAsync([(entry, Png(4), "beta.example.org")], Host, replace: true) == 0 &&
                    await session.SetWebsiteIconsAsync([(entry, Png(1), "alpha.example.com")], Host, replace: true) == 1,
                "1.1.2 P2: a replacing download applies only for the current website (host compared case-insensitively)");
            Require(await session.SetWebsiteIconsAsync([(Guid.NewGuid(), Png(5), "alpha.example.com")], Host) == 0,
                "1.1.2 P2: a download for an entry that no longer exists changes nothing");
            await session.CommitChangesAsync();
            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            Require((await session.ReadCustomIconAsync((await session.DetailsAsync(entry)).Summary.CustomIcon!))!.SequenceEqual(Png(1)) &&
                    (await session.ReadCustomIconAsync((await session.DetailsAsync(other)).Summary.CustomIcon!))!.SequenceEqual(Png(3)),
                "1.1.2 P2: each entry keeps its own website's icon after encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    // P1 (pilot report, December 2026): a TOTP field created in Sparta that Strongbox reads showed no code in Sparta.
    // Root cause: only otpauth URIs were read; an otp field holding a bare Base32 secret or KeeOTP parameters was hidden
    // from the field list and gave no code row and no Edit TOTP action. The entry is created, saved, edited, locked and
    // reopened through the session as the app does; codes are the RFC 6238 vectors at T = 59 s.
    private static async Task Check112OneTimePasswords()
    {
        var sha1 = Base32("12345678901234567890"u8.ToArray());                      // RFC 6238 SHA-1 secret
        var sha256 = Base32("12345678901234567890123456789012"u8.ToArray());        // RFC 6238 SHA-256 secret
        var at = DateTimeOffset.FromUnixTimeSeconds(59);
        var folder = Path.Combine(Path.GetTempPath(), "Sparta112-otp-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "otp.kdbx");
            await using var session = new VaultSession();
            var root = (await session.CreateAsync(path, "OTP 1.1.2 synthetic", "synthetic password")).RootGroup;
            async Task<Guid> Add(string title, string password, string notes, params (string Name, bool Protected, string Value)[] fields) =>
                await session.UpdateEntryAsync(new EntryEdit(null, root, title, "demo@example.test", "https://example.test", notes, password,
                    CustomFieldChanges: fields.Select(field => new EntryTemplateValue(field.Name, field.Protected, field.Value)).ToArray()));

            // Values a user types in the editor: grouped lower-case secret, KeeOTP form, otpauth URI.
            var grouped = string.Join(' ', Enumerable.Range(0, sha1.Length / 4).Select(index => sha1.Substring(index * 4, 4))).ToLowerInvariant();
            Require(VaultSession.IsSupportedOneTimePassword(grouped) &&
                    VaultSession.IsSupportedOneTimePassword($"key={sha1}&step=30&size=8") &&
                    VaultSession.IsSupportedOneTimePassword($"otpauth://totp/Example?secret={sha1}") &&
                    !VaultSession.IsSupportedOneTimePassword("not a secret!") &&
                    !VaultSession.IsSupportedOneTimePassword("") &&
                    !VaultSession.IsSupportedOneTimePassword($"key={sha1}&type=Hotp") &&
                    !VaultSession.IsSupportedOneTimePassword($"otpauth://hotp/Counter?secret={sha1}&counter=1"),
                "1.1.2 P1: the editor accepts a Base32 secret, KeeOTP parameters and otpauth URIs, and refuses values that give no code");

            // Created with a bare secret (the reported case) plus a second TOTP in a custom field.
            var bare = await Add("Bare secret", "synthetic", "", ("otp", true, grouped),
                ("Backup TOTP", true, $"otpauth://totp/Backup?secret={sha1}&digits=8&period=60"));
            var keeOtp = await Add("KeeOTP", "synthetic", "", ("otp", true, $"key={sha256}&size=8&otpHashMode=Sha256"));
            var inPassword = await Add("In password", $"otpauth://totp/Password?secret={sha1}&digits=8", "");
            var inNotes = await Add("In notes", "synthetic", $"Recovery steps\notpauth://totp/Notes?secret={sha1}&digits=7\nEnd");
            var broken = await Add("Broken", "synthetic", "", ("otp", true, "not a secret!"));
            await session.CommitChangesAsync();

            async Task Verify(string stage, bool brokenFixed = false)
            {
                var details = await session.DetailsAsync(bare);
                Require(details.HasTotp && details.OneTimePasswords.Select(source => (source.Field, source.Supported)).SequenceEqual(
                        [("otp", true), ("Backup TOTP", true)]) && details.ViewFieldNames.Count == 0 &&
                        details.Fields.Single(field => field.Name == "Backup TOTP").Text is null,
                    $"1.1.2 P1 ({stage}): an otp field with a bare Base32 secret and a second TOTP field are both listed, secrets stay sealed");
                var code = await session.OneTimePasswordAsync(bare, "otp", at);
                Require(code is { Code: "287082", Period: 30 } && code.ValidUntil == DateTimeOffset.FromUnixTimeSeconds(60),
                    $"1.1.2 P1 ({stage}): bare secret code (RFC 6238 SHA-1, 6 digits) and validity");
                Require((await session.OneTimePasswordAsync(bare, "Backup TOTP", at)) is { Code: "84755224", Period: 60 },
                    $"1.1.2 P1 ({stage}): the second TOTP field has its own code and period");
                Require((await session.DetailsAsync(keeOtp)).OneTimePasswords is [{ Field: "otp", Supported: true }] &&
                        (await session.OneTimePasswordAsync(keeOtp, "otp", at)).Code == "46119246",
                    $"1.1.2 P1 ({stage}): KeeOTP parameters (SHA-256, 8 digits; RFC 6238 vector)");
                var password = await session.DetailsAsync(inPassword);
                Require(password.OneTimePasswords is [{ Field: "Password", Supported: true, Unprotected: false }] &&
                        (await session.OneTimePasswordAsync(inPassword, "Password", at)).Code == "94287082",
                    $"1.1.2 P1 ({stage}): an otpauth URI kept as the password gives a code (as in Strongbox)");
                var notes = await session.DetailsAsync(inNotes);
                Require(notes.OneTimePasswords is [{ Field: "Notes", Supported: true, Unprotected: false }] &&
                        notes.Notes.StartsWith("Recovery steps", StringComparison.Ordinal) &&
                        (await session.OneTimePasswordAsync(inNotes, "Notes", at)).Code == "4287082",
                    $"1.1.2 P1 ({stage}): an otpauth URI in the notes gives a code; the notes stay as written");
                if (brokenFixed) return;
                var brokenDetails = await session.DetailsAsync(broken);
                Require(brokenDetails.HasTotp && brokenDetails.OneTimePasswords is [{ Field: "otp", Supported: false }] &&
                        await Refused(() => session.OneTimePasswordAsync(broken, "otp", at)),
                    $"1.1.2 P1 ({stage}): an otp field Sparta cannot read is listed as unsupported (never hidden) and keeps Edit TOTP field");
            }
            await Verify("after save");

            // Expiry: the next period gives the next code (RFC 6238 SHA-1 at T = 1111111109 s: 07081804).
            var later = await session.OneTimePasswordAsync(bare, "otp", DateTimeOffset.FromUnixTimeSeconds(1111111109));
            Require(later is { Code: "081804" } && later.ValidUntil == DateTimeOffset.FromUnixTimeSeconds(1111111110),
                "1.1.2 P1: codes follow the clock and expire at the period boundary");

            // Leftover bits after the last byte are ignored (other authenticators accept such secrets).
            var sixteen = Base32("1234567890123456"u8.ToArray());
            var loose = sixteen[..^1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"["ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(sixteen[^1]) | 3];
            var strictEntry = await Add("Strict", "synthetic", "", ("otp", true, sixteen));
            var looseEntry = await Add("Loose", "synthetic", "", ("otp", true, loose));
            Require(loose != sixteen && (await session.OneTimePasswordAsync(looseEntry, "otp", at)).Code ==
                    (await session.OneTimePasswordAsync(strictEntry, "otp", at)).Code,
                "1.1.2 P1: a secret with non-zero leftover bits gives the same code as its canonical form");

            // Editing the TOTP field (the entry view's Edit TOTP field action) shows the new code at once.
            await session.EditCustomFieldAsync(broken, new EntryTemplateValue("otp", true, $"otpauth://totp/Fixed?secret={sha1}&digits=8") { PreviousName = "otp" });
            Require((await session.DetailsAsync(broken)).OneTimePasswords is [{ Supported: true }] &&
                    (await session.OneTimePasswordAsync(broken, "otp", at)).Code == "94287082",
                "1.1.2 P1: an edited TOTP field gives its code immediately after saving");
            Require(await session.RevealCustomFieldAsync(bare, "otp") == grouped,
                "1.1.2 P1: the stored otp value is kept exactly as entered (read by Strongbox and KeePassXC as before)");
            await session.CommitChangesAsync();

            await session.LockAsync();
            await session.OpenAsync(path, "synthetic password");
            await Verify("after locking and encrypted reopening", brokenFixed: true);
            Require((await session.OneTimePasswordAsync(broken, "otp", at)).Code == "94287082", "1.1.2 P1: the edited TOTP field survives encrypted reopening");
        }
        finally { Directory.Delete(folder, recursive: true); }

        static async Task<bool> Refused(Func<Task> operation)
        {
            try { await operation(); return false; }
            catch (VaultOperationException) { return true; }
        }
    }
}
