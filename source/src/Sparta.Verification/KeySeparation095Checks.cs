using Sparta.Core;

internal static partial class CoreChecks
{
    // D-095-07: key file separation advice, with synthetic sync roots (no real OneDrive, Dropbox or registry state is read).
    private static void Check095KeySeparation()
    {
        var roots = new KeyFileSeparation.SyncRoot[]
        {
            new(@"C:\Synthetic\OneDrive", "OneDrive", "Personal"),
            new(@"C:\Synthetic\OneDrive - Contoso", "OneDrive", "Business1"),
            new(@"C:\Synthetic\Dropbox", "Dropbox", "personal"),
        };
        KeySeparationAdvice Assess(string vault, string key, string? endpoint = null) => KeyFileSeparation.Assess(vault, endpoint, key, roots);

        var same = Assess(@"C:\Synthetic\OneDrive\Vaults\a.kdbx", @"C:\Synthetic\OneDrive\Keys\a.key");
        Require(same.Level == KeySeparation.SameAccount && same.Message.Contains("both in OneDrive", StringComparison.Ordinal) &&
            same.Fingerprint.Length == 64, "vault and key file in one OneDrive account are flagged");
        Require(Assess(@"C:\Synthetic\OneDrive\a.kdbx", @"C:\Synthetic\OneDrive - Contoso\a.key").Level == KeySeparation.BothOnline &&
            Assess(@"C:\Synthetic\OneDrive\a.kdbx", @"C:\Synthetic\Dropbox\a.key").Level == KeySeparation.BothOnline,
            "different accounts or providers get the milder note");
        Require(Assess(@"C:\Synthetic\OneDrive\a.kdbx", @"C:\Synthetic\Keys\a.key").Level == KeySeparation.Separate &&
            Assess(@"C:\Synthetic\Local\a.kdbx", @"C:\Synthetic\OneDrive\a.key").Level == KeySeparation.Separate &&
            Assess(@"C:\Synthetic\OneDriveOther\a.kdbx", @"C:\Synthetic\OneDriveOther\a.key").Level == KeySeparation.Separate,
            "a key file on this device is separate, and a sibling folder is not inside a sync root");
        Require(Assess(@"C:\Synthetic\Local\a.kdbx", @"\\dav.example.test@SSL\DavWWWRoot\keys\a.key",
                "https://dav.example.test/vaults/a.kdbx").Level == KeySeparation.SameAccount &&
            Assess(@"C:\Synthetic\Local\a.kdbx", @"C:\Synthetic\Dropbox\a.key", "https://dav.example.test/vaults/a.kdbx").Level ==
                KeySeparation.BothOnline &&
            Assess(@"C:\Synthetic\Local\a.kdbx", @"C:\Synthetic\Keys\a.key", "https://dav.example.test/vaults/a.kdbx").Level ==
                KeySeparation.Separate,
            "a WebDAV vault compares its server with the key file's location");
        Require(same.Fingerprint == Assess(@"c:\synthetic\onedrive\vaults\A.kdbx", @"C:\Synthetic\OneDrive\Keys\a.key").Fingerprint &&
            same.Fingerprint != Assess(@"C:\Synthetic\OneDrive\Vaults\a.kdbx", @"C:\Synthetic\OneDrive\Keys\b.key").Fingerprint,
            "the acknowledgement fingerprint follows the locations, not letter case");

        var directory = Directory.CreateTempSubdirectory("Sparta095-separation-");
        try
        {
            var store = new ProfileStore(Path.Combine(directory.FullName, "settings.json"));
            var saved = store.Save(new(Guid.NewGuid(), "Synthetic", Path.Combine(directory.FullName, "a.kdbx"), null, null,
                KeySeparationAcknowledged: same.Fingerprint));
            Require(store.List().Single().KeySeparationAcknowledged == same.Fingerprint &&
                !File.ReadAllText(Path.Combine(directory.FullName, "settings.json")).Contains("Keys", StringComparison.Ordinal),
                "the acknowledgement is stored as a hash, without the key file path");
            var refused = false;
            try { store.Save(saved with { KeySeparationAcknowledged = @"C:\Synthetic\OneDrive\Keys\a.key" }); }
            catch (ArgumentException) { refused = true; }
            Require(refused, "a profile refuses an acknowledgement that is not a fingerprint");
        }
        finally { directory.Delete(true); }
    }
}
