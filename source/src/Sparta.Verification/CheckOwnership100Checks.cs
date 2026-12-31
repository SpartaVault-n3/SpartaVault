using System.Diagnostics;
using System.Security.Cryptography;
using Sparta.Core;

// 1.0 stabilization, Lead-Eng task 2: the packaged workflow check removes only resources its own process recorded in a
// write-ahead ownership ledger before creating them. These checks use a disposable managed root and an in-memory
// credential store; nothing here touches the user's real Sparta Vault data or Windows Credential Manager.
internal static partial class CoreChecks
{
    private static Action<ManagedResource>? ownershipObserver;

    internal static void Check100CheckOwnership()
    {
        var root = Path.Combine(Path.GetTempPath(), "sparta-ownership-" + Guid.NewGuid().ToString("N"));
        var vaults = Path.Combine(root, "Vaults");
        var keys = Path.Combine(root, "ManagedKeys");
        Directory.CreateDirectory(vaults);
        Directory.CreateDirectory(keys);
        try
        {
            var run = Guid.NewGuid();
            var ledgerPath = Path.Combine(root, "ownership.ledger");
            var ledger = SyntheticResourceLedger.Create(ledgerPath, run);
            var store = new HashSet<string>(StringComparer.Ordinal);
            bool? Delete(string target) => store.Remove(target) ? true : null;
            static string Id() => Guid.NewGuid().ToString("N");
            static string Target(string profile) => $"SpartaVault080:ManagedKey:v1:{profile}:{Id()}";

            // Resources of the run: recorded first, then created (the order Sparta's creation hook follows).
            var ownProfile = Id();
            var ownKeyFolder = Path.Combine(keys, ownProfile);
            var ownVaultFolder = Path.Combine(vaults, Id());
            var ownGeneration = Path.Combine(ownVaultFolder, Id());
            var ownCredential = Target(ownProfile);
            var ownEnvelope = $"SpartaVault080:LocalVaultEnvelope:v1:{ownProfile}:{Id()}";
            foreach (var folder in new[] { ownKeyFolder, ownVaultFolder, ownGeneration })
            {
                ledger.Record(new(ManagedResourceKind.Folder, folder));
                Directory.CreateDirectory(folder);
                File.WriteAllText(Path.Combine(folder, "synthetic.bin"), "synthetic");
            }
            foreach (var credential in new[] { ownCredential, ownEnvelope })
            {
                ledger.Record(new(ManagedResourceKind.Credential, credential));
                store.Add(credential);
            }

            // Another Sparta instance creates resources during the run, before any profile refers to them: the old
            // before-and-after difference would have taken these for the run's own. They are not in the ledger.
            var otherProfile = Id();
            var otherKeyFolder = Path.Combine(keys, otherProfile);
            var otherVaultFolder = Path.Combine(vaults, Id());
            var otherCredential = Target(otherProfile);
            Directory.CreateDirectory(otherKeyFolder);
            Directory.CreateDirectory(otherVaultFolder);
            store.Add(otherCredential);

            // Interrupted creation: recorded, then the process stopped before the resource existed.
            var neverFolder = Path.Combine(vaults, Id());
            var neverCredential = Target(Id());
            ledger.Record(new(ManagedResourceKind.Folder, neverFolder));
            ledger.Record(new(ManagedResourceKind.Credential, neverCredential));

            // Entries that must never be removed even if recorded: a real profile's folder and credential, folders outside
            // the managed areas, the area itself, a non-opaque name, a traversal, and a nested folder of a folder that
            // is not owned (such as a real vault's generation folder).
            var realProfile = Id();
            var realKeyFolder = Path.Combine(keys, realProfile);
            var realCredential = Target(realProfile);
            var realVaultFolder = Path.Combine(vaults, Id());
            var realGeneration = Path.Combine(realVaultFolder, Id());
            var outside = Path.Combine(root, Id());
            var named = Path.Combine(vaults, "settings-backup");
            foreach (var folder in new[] { realKeyFolder, realGeneration, outside, named })
                Directory.CreateDirectory(folder);
            store.Add(realCredential);
            foreach (var folder in new[] { realKeyFolder, realGeneration, outside, named, vaults, Path.Combine(vaults, "..", "ManagedKeys"),
                         Path.Combine(vaults, Id(), "..", "..", Path.GetFileName(outside)), "relative\\" + Id() })
                ledger.Record(new(ManagedResourceKind.Folder, folder));
            foreach (var credential in new[] { realCredential, "SpartaVault080:WebDav:v1:" + Id() + ":" + Id(), "Other:" + Id() })
                ledger.Record(new(ManagedResourceKind.Credential, credential));

            // A link inside a managed area is refused rather than followed or removed.
            var linkTarget = Path.Combine(root, "link-target-" + Id());
            Directory.CreateDirectory(linkTarget);
            File.WriteAllText(Path.Combine(linkTarget, "keep.bin"), "keep");
            var link = Path.Combine(vaults, Id());
            var junction = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{linkTarget}\"")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
            junction.WaitForExit();
            Require(junction.ExitCode == 0 && (File.GetAttributes(link) & FileAttributes.ReparsePoint) != 0, "ownership fixture: junction created");
            ledger.Record(new(ManagedResourceKind.Folder, link));

            // A torn final record (the process stopped while writing it) is ignored.
            File.AppendAllText(ledgerPath, "folder " + Path.Combine(vaults, Id()));

            var owned = SyntheticResourceLedger.Read(ledgerPath, run);
            var protectedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { realProfile };
            var first = SyntheticResourceLedger.Discard(owned, root, protectedIds, Delete);
            Require(first is { Credentials: 2, Folders: 2, Failed: 0 } && first.Absent == 3 && first.Refused == 12 && first.Entries == 19,
                $"ownership: removes the run's resources only ({first})");
            Require(!Directory.Exists(ownKeyFolder) && !Directory.Exists(ownVaultFolder) && !store.Contains(ownCredential) && !store.Contains(ownEnvelope),
                "ownership: the run's folders, nested folders and credentials are removed");
            Require(Directory.Exists(otherKeyFolder) && Directory.Exists(otherVaultFolder) && store.Contains(otherCredential),
                "ownership: a concurrent instance's new folders and credential are preserved");
            Require(Directory.Exists(realKeyFolder) && Directory.Exists(realGeneration) && store.Contains(realCredential) &&
                Directory.Exists(outside) && Directory.Exists(named) && Directory.Exists(vaults) && Directory.Exists(keys),
                "ownership: real-profile, nested foreign, outside and non-opaque folders are preserved");
            Require(Directory.Exists(link) && File.Exists(Path.Combine(linkTarget, "keep.bin")), "ownership: a junction is neither followed nor removed");

            // Repeating the cleanup (for example the build's emergency pass after the application's own) removes nothing.
            var second = SyntheticResourceLedger.Discard(SyntheticResourceLedger.Read(ledgerPath, run), root, protectedIds, Delete);
            Require(second is { Credentials: 0, Folders: 0, Failed: 0 } && second.Absent == 7 && second.Refused == 12,
                $"ownership: cleanup is idempotent ({second})");

            // A ledger of another run, an unknown header, a malformed record or a missing ledger header removes nothing.
            ExpectInvalidLedger(() => SyntheticResourceLedger.Read(ledgerPath, Guid.NewGuid()), "another run's ledger is rejected");
            var malformed = Path.Combine(root, "malformed.ledger");
            File.WriteAllText(malformed, $"sparta-synthetic-ledger v1 run={run:N}\nfolder {otherVaultFolder}\ndelete {otherKeyFolder}\n");
            ExpectInvalidLedger(() => SyntheticResourceLedger.Read(malformed, run), "a malformed ledger is rejected as a whole");
            File.WriteAllText(malformed, $"folder {otherVaultFolder}\n");
            ExpectInvalidLedger(() => SyntheticResourceLedger.Read(malformed, run), "a ledger without its header is rejected");
            var duplicate = false;
            try { SyntheticResourceLedger.Create(ledgerPath, run); }
            catch (IOException) { duplicate = true; }
            Require(duplicate && SyntheticResourceLedger.Read(ledgerPath, run).Count == 19, "ownership: an existing ledger is never reused or overwritten");
            var badName = false;
            try { ledger.Record(new(ManagedResourceKind.Folder, vaults + "\nfolder " + otherVaultFolder)); }
            catch (ArgumentException) { badName = true; }
            Require(badName, "ownership: a record cannot inject a second line");

            // Sparta's creation hook records a managed folder before it exists, and a failing record prevents creation.
            ownershipObserver = null;
            ManagedResourceCreation.Observe(resource => ownershipObserver?.Invoke(resource));
            var hooked = Guid.NewGuid();
            var seen = new List<(ManagedResource Resource, bool Existed)>();
            ownershipObserver = resource => seen.Add((resource, Directory.Exists(resource.Name)));
            var created = ManagedStorage.Child(vaults, hooked);
            ManagedStorage.Child(vaults, hooked);
            Require(seen.Count == 1 && seen[0].Resource == new ManagedResource(ManagedResourceKind.Folder, created) && !seen[0].Existed &&
                Directory.Exists(created), "ownership: a new managed folder is recorded once, before it is created");
            // The same for a Windows credential: one synthetic credential with random identifiers, created through the real
            // Credential Manager path and deleted again by its exact name (nothing else in Credential Manager is read).
            var credentialSeen = new List<(ManagedResource Resource, bool Existed)>();
            var probeProfile = Guid.NewGuid();
            var probeRecord = Guid.NewGuid();
            var windowsCredentials = new WindowsManagedKeyCredentials(vaultEnvelope: true);
            var probeTarget = $"SpartaVault080:LocalVaultEnvelope:v1:{probeProfile:N}:{probeRecord:N}";
            ownershipObserver = resource => credentialSeen.Add((resource, WindowsManagedKeyCredentials.Exists(resource.Name)));
            try
            {
                windowsCredentials.Write(probeProfile, probeRecord, RandomNumberGenerator.GetBytes(32));
                windowsCredentials.Write(probeProfile, probeRecord, RandomNumberGenerator.GetBytes(32));
                Require(credentialSeen.Count == 1 && credentialSeen[0].Resource == new ManagedResource(ManagedResourceKind.Credential, probeTarget) &&
                    !credentialSeen[0].Existed && WindowsManagedKeyCredentials.Exists(probeTarget),
                    "ownership: a new Windows credential is recorded once, before it is created");
            }
            finally
            {
                ownershipObserver = null;
                windowsCredentials.Delete(probeProfile, probeRecord);
            }
            Require(!WindowsManagedKeyCredentials.Exists(probeTarget), "ownership: the synthetic probe credential is removed");
            ownershipObserver = _ => throw new IOException("synthetic ledger failure");
            var refusedId = Guid.NewGuid();
            var stopped = false;
            try { ManagedStorage.Child(vaults, refusedId); }
            catch (IOException) { stopped = true; }
            ownershipObserver = null;
            Require(stopped && !Directory.Exists(Path.Combine(vaults, refusedId.ToString("N"))), "ownership: a failed record prevents the creation");
            var again = false;
            try { ManagedResourceCreation.Observe(_ => { }); }
            catch (InvalidOperationException) { again = true; }
            Require(again, "ownership: the creation observer cannot be replaced");
        }
        finally
        {
            ownershipObserver = null;
            foreach (var link in Directory.EnumerateDirectories(Path.Combine(root, "Vaults"))
                         .Where(path => (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0))
                Directory.Delete(link);
            Directory.Delete(root, recursive: true);
        }
        Console.WriteLine("PASS 1.0 ownership: synthetic cleanup removes only ledger-recorded resources, idempotently.");

        static void ExpectInvalidLedger(Action read, string label)
        {
            var rejected = false;
            try { read(); }
            catch (InvalidDataException) { rejected = true; }
            Require(rejected, "ownership: " + label);
        }
    }
}
