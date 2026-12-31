using System.Diagnostics;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>
/// 1.1 Phase B: folder policy for protected copies, journaled moves (with an interruption at every journal transition,
/// cancellation and restart), retiring the converted original, its read-only view, and ownership-verified cleanup of
/// obsolete recovery data with exact credential records. Synthetic vaults, a temporary folder and in-memory credentials only.
/// </summary>
internal static partial class CoreChecks
{
    internal static async Task Storage110()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Sparta110-storage-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            CheckLocalCopyFolderPolicy(folder);
            await CheckStorageLifecycle(folder);
        }
        finally
        {
            foreach (var junction in Directory.EnumerateDirectories(folder, "*", SearchOption.AllDirectories)
                         .Where(path => new DirectoryInfo(path).Attributes.HasFlag(FileAttributes.ReparsePoint)).ToArray())
                Directory.Delete(junction);
            Directory.Delete(folder, recursive: true);
        }
    }

    private static void CheckLocalCopyFolderPolicy(string folder)
    {
        static bool Refused(Action action)
        {
            try { action(); return false; }
            catch (VaultOperationException error) when (error.Code == "local_copy_folder_unverified") { return true; }
        }
        var parent = Directory.CreateDirectory(Path.Combine(folder, "chosen")).FullName;
        var root = VaultSession.PrepareLocalCopyFolder(parent);
        Require(Path.GetFileName(root) == "Sparta Vault protected copies" && File.Exists(Path.Combine(root, "sparta-managed-root.json")) &&
                VaultSession.PrepareLocalCopyFolder(parent) == root,
            "B1: a verified fixed-drive folder gets Sparta's own marked subfolder, reused on a second choice");
        var parentAcl = new DirectoryInfo(parent).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
        VaultSession.PrepareLocalCopyFolder(parent);
        Require(new DirectoryInfo(parent).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access) == parentAcl,
            "B1: the chosen parent folder's permissions are not modified");

        var lookalike = Directory.CreateDirectory(Path.Combine(folder, "lookalike", "Sparta Vault protected copies")).FullName;
        Require(Refused(() => VaultSession.PrepareLocalCopyFolder(Path.GetDirectoryName(lookalike)!)),
            "B1: an existing folder with Sparta's name but no ownership record is refused (no substitution)");
        Require(Refused(() => VaultSession.PrepareLocalCopyFolder(@"\\localhost\c$\Synthetic")) &&
                Refused(() => VaultSession.PrepareLocalCopyFolder("relative\\folder")) &&
                Refused(() => VaultSession.PrepareLocalCopyFolder(Directory.CreateDirectory(Path.Combine(folder, "OneDrive", "inside")).FullName)) &&
                Refused(() => VaultSession.PrepareLocalCopyFolder(Environment.GetFolderPath(Environment.SpecialFolder.Windows))),
            "B1: network paths, relative paths, cloud-synchronized folders and system folders are refused");
        var target = Directory.CreateDirectory(Path.Combine(folder, "junction-target")).FullName;
        var junction = Path.Combine(folder, "junction");
        using (var link = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{junction}\" \"{target}\"")
                   { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!)
            link.WaitForExit();
        Require(Directory.Exists(junction) && Refused(() => VaultSession.PrepareLocalCopyFolder(junction)) &&
                Refused(() => VaultSession.PrepareLocalCopyFolder(Directory.CreateDirectory(Path.Combine(junction, "below")).FullName)),
            "B1: a junction, or a folder reached through one, is refused");
        Console.WriteLine("PASS 1.1 B1 folder policy: marked Sparta subfolder, parent ACL untouched, substitution, network, cloud, system and junction refusals.");
    }

    private static async Task CheckStorageLifecycle(string folder)
    {
        const string password = "Synthetic storage lifecycle";
        var storage = Directory.CreateDirectory(Path.Combine(folder, "Vaults")).FullName;
        var credentials = new MemoryCredentials();
        var manager = new ManagedVaults(() => storage, credentials, Path.Combine(folder, "legacy-sync"));
        var profiles = new ProfileStore(Path.Combine(folder, "settings.json"));
        var customRoot = VaultSession.PrepareLocalCopyFolder(Directory.CreateDirectory(Path.Combine(folder, "internal-disk")).FullName);

        // A standalone vault with device-local recovery (as the app keeps it), then converted to a managed WebDAV copy.
        var source = Path.Combine(Directory.CreateDirectory(Path.Combine(folder, "user")).FullName, "Family.kdbx");
        string identity;
        using (var vault = Vault.Create(source, "Lifecycle", KdbxKey.Create(password), default, Quick))
        {
            identity = vault.Identity;
            manager.UseForLocalArtifacts(vault, default);
            vault.SetEntry(new(null, vault.Document.Identity, "Before conversion", "demo", "https://example.test", "", "synthetic"));
            var recovery = vault.Recovery();
            using (recovery.Lock()) vault.Save(beforeSave: before => recovery.Preserve(before, "local_before_save"));
        }
        var profile = profiles.Save(new(Guid.NewGuid(), "Lifecycle", source, Remote.AbsoluteUri, "synthetic"));
        string baselineFolder;
        using (var converted = manager.Open(profiles, profile, KdbxKey.Create(password), default))
        {
            var baseline = converted.Baseline(Remote, null, null);
            var saved = Vault.ReadFile(source);
            Require(baseline.Commit(saved, saved, WriteProtection.None, "synthetic"), "B: verified baseline recorded after conversion");
            baselineFolder = Path.GetFileName(baseline.DirectoryPath);
        }
        profile = profiles.List().Single(item => item.Id == profile.Id);
        Require(profile.ManagedVaultDirectory is not null && profile.OriginalVaultPath == source && profile.ManagedRoot is null,
            "B: conversion records the default root");
        var managedKeys = credentials.Records.Keys.Count(key => key.Profile == profile.Id);

        Snapshot Open(VaultProfile current, out string baselineName, out bool baselineKept)
        {
            using var opened = manager.Open(profiles, current, KdbxKey.Create(password), default, rotate: false);
            var baseline = opened.Baseline(Remote, null, null);
            baselineName = Path.GetFileName(baseline.DirectoryPath);
            baselineKept = baseline.Read() is not null;
            return new Snapshot(Sparta.Kdbx.KdbxFile.Save(opened.Document, KdbxKey.Create(password), default));
        }

        // Move to the chosen folder: profile, pinned sync identity, retained source until the next open.
        profile = manager.Relocate(profiles, profile, customRoot, default);
        var moved = Path.Combine(storage, profile.ManagedVaultDirectory!.Value.ToString("N"));
        Require(profile.ManagedRoot == customRoot && profile.SyncScopeKey == source && profile.VaultPath.StartsWith(customRoot, StringComparison.OrdinalIgnoreCase) &&
                Directory.Exists(moved + ".moved") && !Directory.Exists(moved),
            "B1: a move records the new root and pins the sync identity; the previous copy is retained");
        Open(profile, out var name, out var kept);
        Require(name == baselineFolder && kept && !Directory.Exists(moved + ".moved") &&
                credentials.Records.Keys.Count(key => key.Profile == profile.Id) == managedKeys,
            "B3: after a move the verified baseline is found; the retained copy is removed after authentication; no key deleted");

        // Interrupt at every journal transition (including between the profile update and the journal update), then
        // restart: the profile decides which copy is active, and the vault opens with its sync identity intact.
        var transitions = new[] { "relocation_started", "relocation_verified", "relocation_copied", "relocation_profile_updated",
            "relocation_committed", "relocation_source_retained" };
        foreach (var transition in transitions)
        {
            var before = profiles.List().Single(item => item.Id == profile.Id);
            var target = before.ManagedRoot is null ? customRoot : null;
            manager.Fault = step => { if (step == transition) throw new IOException("injected interruption"); };
            try { manager.Relocate(profiles, before, target, default); }
            catch (IOException) { }
            manager.Fault = null;
            var problems = manager.ResumeTransitions(new ProfileStore(Path.Combine(folder, "settings.json")));
            var after = profiles.List().Single(item => item.Id == profile.Id);
            var committed = Array.IndexOf(transitions, transition) >= Array.IndexOf(transitions, "relocation_profile_updated");
            Require(problems.Count == 0 && after.ManagedRoot == (committed ? target : before.ManagedRoot),
                $"B3: interrupted at {transition}, restart {(committed ? "completes" : "undoes")} the move");
            Open(after, out name, out kept);
            Require(name == baselineFolder && kept && manager.RelocationSettled(after),
                $"B3: after {transition} the vault opens with its verified baseline and the move is settled");
            profile = after;
        }
        using (var cancel = new CancellationTokenSource())
        {
            manager.Fault = step => { if (step == "relocation_started") cancel.Cancel(); };
            try { manager.Relocate(profiles, profile, profile.ManagedRoot is null ? customRoot : null, cancel.Token); throw new InvalidOperationException("not cancelled"); }
            catch (OperationCanceledException) { }
            manager.Fault = null;
            manager.ResumeTransitions(profiles);
            var after = profiles.List().Single(item => item.Id == profile.Id);
            Require(after.ManagedRoot == profile.ManagedRoot && manager.RelocationSettled(after), "B3: a cancelled move is undone at restart");
            Open(after, out _, out kept);
            Require(kept, "B3: the vault opens after a cancelled move");
        }
        static bool RefusedWith(Action action, string code)
        {
            try { action(); return false; }
            catch (PilotFailure error) when (error.Code == code) { return true; }
            catch (VaultOperationException error) when (error.Code == code) { return true; }
        }
        Require(RefusedWith(() => manager.Relocate(profiles, profile, profile.ManagedRoot, default), "local_copy_same_folder"),
            "B1: moving to the current folder is refused");
        // Back to the default for the remaining checks.
        if (profile.ManagedRoot is not null) profile = manager.Relocate(profiles, profile, null, default);
        Open(profile, out _, out _);

        // B2: retire the original after verified publication; the name never replaces an existing file.
        Require(RefusedWith(() => manager.RetireOriginal(profiles, profile, profile.VaultPath, default), "retire_unverified"),
            "B2: retirement waits for a verified publication");
        profile = profiles.Save(profile with { LastVerified = DateTimeOffset.UtcNow });
        var occupied = Path.Combine(Path.GetDirectoryName(source)!, "Family_ImportedToWebDav.kdbx");
        File.WriteAllText(occupied, "unrelated file the user already had");
        var originalBytes = File.ReadAllBytes(source);
        File.AppendAllText(source, "x");
        Require(RefusedWith(() => manager.RetireOriginal(profiles, profile, profile.VaultPath, default), "retire_original_changed"),
            "B2: an original changed after conversion is left unchanged");
        File.WriteAllBytes(source, originalBytes);
        manager.Fault = step => { if (step == "retirement_renamed") throw new IOException("injected interruption"); };
        try { manager.RetireOriginal(profiles, profile, profile.VaultPath, default); } catch (IOException) { }
        manager.Fault = null;
        Require(manager.ResumeTransitions(profiles).Count == 0, "B2: an interrupted rename is completed at restart");
        profile = profiles.List().Single(item => item.Id == profile.Id);
        var retired = Path.Combine(Path.GetDirectoryName(source)!, "Family_ImportedToWebDav (2).kdbx");
        Require(profile.RetiredVaultPath == retired && File.ReadAllBytes(retired).SequenceEqual(originalBytes) && !File.Exists(source) &&
                File.ReadAllText(occupied) == "unrelated file the user already had" && profiles.FindByVaultPath(retired)?.Id == profile.Id,
            "B2: the original is kept as Family_ImportedToWebDav (2).kdbx, an existing backup is untouched, and the backup maps to the managed vault");

        // Read-only view of the backup: no edit, no save, bytes unchanged.
        await using (var session = new VaultSession())
        {
            var view = await session.OpenRetiredBackupAsync(profile, password, null, true);
            var root = view.RootGroup;
            Require(!view.CanEdit && RefusedWith(() => session.CreateGroupAsync(root, "Not allowed").GetAwaiter().GetResult(), "backup_read_only"),
                "B2: the retired backup opens read-only and refuses edits");
            await session.LockAsync();
        }
        Require(File.ReadAllBytes(retired).SequenceEqual(originalBytes), "B2: viewing the backup never writes to it");

        // Cleanup (Lead-Eng correction): nothing is trusted by name or existence; content is read, authenticated and owned.
        var envelope = LocalVaultEnvelope.Open(Path.GetDirectoryName(profile.VaultPath)!, profile.Id, credentials);
        var managedCurrent = new VaultRecovery(profile.VaultPath, null, RecoveryStore.Current, envelope);
        var keptHash = Directory.EnumerateFiles(managedCurrent.Folder, "*.kdbx").Select(Path.GetFileNameWithoutExtension).First()!;
        var legacy = new VaultRecovery(source, null).Folder;
        Directory.CreateDirectory(legacy);
        var scopeKeys = credentials.Records.Keys.Where(key => key.Profile != profile.Id).ToArray();
        string ownedHash;
        using (var open = manager.Open(profiles, profile, KdbxKey.Create(password), default, rotate: false))
        {
            string Refusal() => manager.PlanCleanup(profile, open).Refusal ?? "";
            var lookalike = Path.Combine(legacy, keptHash + ".kdbx");
            File.WriteAllBytes(lookalike, File.ReadAllBytes(retired).Concat(new byte[] { 1 }).ToArray());
            Require(Refusal().Contains("could not be verified"),
                "B2: a file named like a kept snapshot but with other content refuses cleanup (name is not evidence)");
            File.Delete(lookalike);
            var unknown = Path.Combine(legacy, "notes.txt");
            File.WriteAllText(unknown, "unrelated");
            Require(Refusal().Contains("could not be verified"), "B2: an unknown file in a recovery folder refuses cleanup");
            File.Delete(unknown);
            var foreign = Path.Combine(folder, "foreign.kdbx");
            using (Vault.Create(foreign, "Other database", KdbxKey.Create("Another synthetic password"), default, Quick)) { }
            var foreignBytes = File.ReadAllBytes(foreign);
            var foreignPath = Path.Combine(legacy, new Snapshot(foreignBytes).Hash + ".kdbx");
            File.WriteAllBytes(foreignPath, foreignBytes);
            Require(Refusal().Contains("do not open with this vault"),
                "B2: a valid snapshot that does not authenticate as this vault refuses cleanup (ownership not proven)");
            File.Delete(foreignPath);

            // A snapshot this vault owns that only the old location holds: copied into Recovery Center first.
            var owned = new Snapshot(Sparta.Kdbx.KdbxFile.Save(open.Document, KdbxKey.Create(password), default));
            ownedHash = owned.Hash;
            File.WriteAllBytes(Path.Combine(legacy, ownedHash + ".kdbx"), owned.Bytes);
            var plan = manager.PlanCleanup(profile, open);
            Require(plan is { Allowed: true, CopiedFirst: 1, Credentials: > 0 } && plan.Credentials == scopeKeys.Length,
                $"B2: cleanup lists one owned snapshot to copy first and exactly the {plan.Credentials} key records of the old scope");

            // A damaged managed copy at that name is never taken as preservation: the copy fails and nothing is removed.
            var bogus = Path.Combine(managedCurrent.Folder, ownedHash + ".kdbx");
            File.WriteAllBytes(bogus, [0x53, 0x56, 0x45, 0x21, 9, 9, 9]);
            var refused = false;
            try { manager.ExecuteCleanup(profile, open, manager.PlanCleanup(profile, open), default); }
            catch (Exception error) when (error is PilotFailure or InvalidDataException or IOException or System.Security.Cryptography.CryptographicException) { refused = true; }
            Require(refused && File.Exists(Path.Combine(legacy, ownedHash + ".kdbx")) && credentials.Records.Keys.Count(key => key.Profile != profile.Id) == scopeKeys.Length,
                "B2: when the managed copy cannot be verified, cleanup stops and nothing is removed");
            File.Delete(bogus);

            // Interrupted after copying, before the journal: nothing removed; the next plan finds it preserved.
            manager.Fault = step => { if (step == "cleanup_preserved") throw new IOException("injected interruption"); };
            try { manager.ExecuteCleanup(profile, open, manager.PlanCleanup(profile, open), default); } catch (IOException) { }
            manager.Fault = null;
            plan = manager.PlanCleanup(profile, open);
            Require(Directory.Exists(legacy) && plan is { Allowed: true, CopiedFirst: 0 } && managedCurrent.ReadSnapshot(ownedHash) is { } copied && open.OwnsSnapshot(copied, default),
                "B2: the copy in Recovery Center is verified (envelope, content hash, ownership) before anything is deleted");
            manager.Fault = step => { if (step == "cleanup_folders_deleted") throw new IOException("injected interruption"); };
            try { manager.ExecuteCleanup(profile, open, plan, default); } catch (IOException) { }
            manager.Fault = null;
        }
        Require(manager.ResumeTransitions(profiles).Count == 0 && !Directory.Exists(legacy), "B2: an interrupted cleanup completes at restart");
        Require(credentials.Records.Keys.All(key => key.Profile == profile.Id) &&
                credentials.Records.Keys.Count(key => key.Profile == profile.Id) == managedKeys,
            "B2: cleanup deleted only the original's key records; the managed copy's keys are kept");
        Require(managedCurrent.ReadSnapshot(ownedHash) is not null && managedCurrent.ReadSnapshot(keptHash) is not null,
            "B2: after cleanup every removed snapshot is still in Recovery Center");        Open(profile, out name, out kept);
        Require(name == baselineFolder && kept && File.ReadAllBytes(retired).SequenceEqual(originalBytes),
            "B2: after cleanup the vault opens with its sync identity, and the backup is untouched");
        Console.WriteLine("PASS 1.1 B storage lifecycle: moves with 6 interruption points, cancellation and restart; retirement; read-only backup; ownership-verified cleanup.");
    }
}
