using System.Buffers.Binary;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    // UX-095-14: Password Health ranks issues (reused High; short and expired Medium; missing Low, for logins only), skips the
    // recycle bin, and keeps the "reviewed" mark as KeePassXC's exclude-from-reports flag (custom data KnownBad, or QualityCheck
    // False written by KeePassXC) across encrypted reopening, without changing the KDBX format version.
    private static void Check095PasswordHealth()
    {
        var folder = Directory.CreateTempSubdirectory("Sparta-health-095-");
        try
        {
            using var seed = KdbxDocument.Create("Disposable health check", Quick);
            using var key = Key();
            var path = Path.Combine(folder.FullName, "health.kdbx");
            Vault.SaveEncryptedCopy(path, Save(seed, key));
            Guid reusedOne, reusedTwo, shortOne, emptyLogin, expired;
            uint format;
            using (var vault = Vault.Open(path, Key(), default))
            {
                format = vault.Document.FormatVersion;
                Guid Add(string title, string password, EntryTemplate template = EntryTemplate.Login) =>
                    vault.SetEntry(new(null, seed.Identity, title, "tester", "", "", password, Template: template,
                        TemplateValues: new Dictionary<string, string>()));
                reusedOne = Add("Reused A", "Synthetic shared secret 1");
                reusedTwo = Add("Reused B", "Synthetic shared secret 1");
                shortOne = Add("Short", "pin-1234");
                emptyLogin = Add("Empty login", "");
                Add("Card without password", "", EntryTemplate.CreditCard);
                Add("Note without password", "", EntryTemplate.SecureNote);
                expired = Add("Expired", "Synthetic long secret 42");
                var times = vault.Document.FindEntry(expired)!.Element("Times")!;
                times.SetElementValue("Expires", "True");
                times.SetElementValue("ExpiryTime", KdbxDocument.Time(DateTimeOffset.UtcNow.AddDays(-3)));
                vault.DeleteEntry(Add("Recycled", "abc"));

                var issues = vault.Health(default);
                Require(issues.Count(issue => issue.Issue == "Reused password" && issue.Severity == HealthSeverity.High) == 2 &&
                    issues.Any(issue => issue.Entry == shortOne && issue is { Issue: "Short password", Severity: HealthSeverity.Medium }) &&
                    issues.Any(issue => issue.Entry == expired && issue is { Issue: "Expired", Severity: HealthSeverity.Medium }) &&
                    issues.Any(issue => issue.Entry == emptyLogin && issue is { Issue: "No password", Severity: HealthSeverity.Low }),
                    "Password Health ranks reused, short, expired and missing passwords");
                Require(issues.Count == 5 && !issues.Any(issue => issue.Title is "Recycled" or "Card without password" or "Note without password"),
                    "Password Health skips the recycle bin and entries whose template needs no password");
                Require(issues[0].Severity == HealthSeverity.High && issues[^1].Severity == HealthSeverity.Low && !issues.Any(issue => issue.Reviewed),
                    "Password Health lists the most urgent issues first");

                var revisions = vault.Document.FindEntry(shortOne)!.Element("History")?.Elements("Entry").Count() ?? 0;
                vault.SetHealthReviewed(shortOne, true);
                vault.SetHealthReviewed(shortOne, true);
                Require((vault.Document.FindEntry(shortOne)!.Element("History")?.Elements("Entry").Count() ?? 0) == revisions + 1,
                    "marking an entry as reviewed is one entry edit with history; repeating it changes nothing");
                vault.Document.FindEntry(emptyLogin)!.SetElementValue("QualityCheck", "False");
                vault.Save();
            }
            using (var reopened = Vault.Open(path, Key(), default))
            {
                var issues = reopened.Health(default);
                Require(reopened.Document.FormatVersion == format &&
                    issues.Single(issue => issue.Entry == shortOne).Reviewed && issues.Single(issue => issue.Entry == emptyLogin).Reviewed &&
                    !issues.Any(issue => issue.Entry == reusedOne && issue.Reviewed),
                    "the reviewed mark (KnownBad or QualityCheck False) survives encrypted reopening without a format change");
                reopened.SetHealthReviewed(emptyLogin, false);
                reopened.SetHealthReviewed(shortOne, false);
                var entry = reopened.Document.FindEntry(emptyLogin)!;
                Require(entry.Element("QualityCheck") is null && !reopened.Health(default).Any(issue => issue.Reviewed) &&
                    reopened.Document.FindEntry(shortOne)!.Element("CustomData")?.Elements("Item")
                        .Any(item => item.Element("Key")?.Value == "KnownBad") != true,
                    "clearing the mark removes both flags");
                Require(reopened.Health(default).Count(issue => issue.Entry == reusedTwo) == 1, "each issue is reported once per entry");
            }

            // Older and newer KeePass formats are named before any password is asked for, and opening them explains how to convert.
            static byte[] Header(uint second, uint version)
            {
                var bytes = new byte[12];
                BinaryPrimitives.WriteUInt32LittleEndian(bytes, 0x9AA2D903);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), second);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8), version);
                return bytes;
            }
            var kdbx31 = KdbxFile.UnsupportedFormat(Header(0xB54BFB67, 0x00030001));
            Require(kdbx31 is not null && kdbx31.Contains("KDBX 3.1", StringComparison.Ordinal) &&
                kdbx31.Contains("older format", StringComparison.Ordinal) && kdbx31.Contains("KDBX 4", StringComparison.Ordinal),
                "a KDBX 3.1 header is named as an older, unsupported format with conversion advice");
            Require(KdbxFile.UnsupportedFormat(Header(0xB54BFB65, 0x00030004))?.Contains("KeePass 1.x", StringComparison.Ordinal) == true &&
                KdbxFile.UnsupportedFormat(Header(0xB54BFB67, 0x00050000))?.Contains("newer format", StringComparison.Ordinal) == true &&
                KdbxFile.UnsupportedFormat(Header(0xB54BFB67, 0x00040001)) is null &&
                KdbxFile.UnsupportedFormat(Header(0xB54BFB67, 0x00040000)) is null && KdbxFile.UnsupportedFormat(new byte[12]) is null,
                "KeePass 1.x and newer KDBX are named; KDBX 4.0/4.1 and non-KeePass files are not");
            var legacy = Header(0xB54BFB67, 0x00030001).Concat(new byte[64]).ToArray();
            try
            {
                KdbxFile.Open(legacy, key).Dispose();
                Require(false, "a KDBX 3.1 file must not open");
            }
            catch (KdbxCompatibilityException error) { Require(error.Message == kdbx31, "opening KDBX 3.1 reports the same explanation"); }
            Console.WriteLine("PASS 0.95 UX-095-14: Password Health severities, reviewed mark across reopening, and the KDBX 3.x message.");
        }
        finally { folder.Delete(recursive: true); }
    }
}
