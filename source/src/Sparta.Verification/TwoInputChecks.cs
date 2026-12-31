using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static void CheckR3RepresentationAndProtection(KdbxDocument seed, Guid id, DateTimeOffset now)
    {
        using var alternate = Representation(seed, 0x00040000, 2);
        var entry = alternate.FindEntry(id)!;
        entry.Add(new XElement("String", new XElement("Key", "Notes"),
            new XElement("Value", new XAttribute("Protected", "False"))));
        entry.Add(new XElement("IconID", "0"), new XElement("AutoType",
            new XElement("Enabled", "true"), new XElement("DataTransferObfuscation", "0")));
        var times = entry.Element("Times")!;
        times.ReplaceNodes(times.Elements().Reverse().ToArray());
        Require(Reconciler.TwoInputEquivalent(seed, alternate),
            "format, supported stream, absent versus empty built-in fields and explicit defaults are equivalent");
        using (var merged = Reconciler.MergeTwoInputs(seed, alternate, now))
            Require(merged.FormatVersion == seed.FormatVersion && merged.ProtectedAlgorithm == seed.ProtectedAlgorithm,
                "mixed-format output preserves the local serialization configuration");

        using var format40 = Representation(seed, 0x00040000, 2);
        using var tagged = seed.Clone();
        tagged.RootGroup.Add(new XElement("Tags", "synthetic group tag"));
        using (var promoted = Reconciler.MergeTwoInputs(format40, tagged, now, localPreviouslyVerified: true))
        {
            Require(promoted.FormatVersion == 0x00040001 && promoted.RootGroup.Element("Tags")?.Value == "synthetic group tag",
                "4.1-only features require a capable output version");
            using var downgraded = Representation(promoted, 0x00040000, 2);
            Refuse(() => Reconciler.VerifyTwoInputs(format40, tagged, downgraded, now, localPreviouslyVerified: true),
                "candidate_format_would_lose_features");
        }

        using (var weakened = Representation(seed, seed.FormatVersion, seed.ProtectedAlgorithm,
            seed.Settings with { Rounds = seed.Settings.Rounds + 1 }))
            Refuse(() => Reconciler.MergeTwoInputs(seed, weakened, now).Dispose(), "cryptographic_security_mismatch");
        using (var unknown = Representation(seed, seed.FormatVersion, seed.ProtectedAlgorithm,
            publicMetadata: [1, 2, 3]))
            Refuse(() => Reconciler.MergeTwoInputs(seed, unknown, now).Dispose(), "unknown_public_custom_metadata");

        using (var changed = seed.Clone())
        {
            KdbxDocument.SetField(changed.FindEntry(id)!, "Password", "synthetic secret ", true);
            Require(!Reconciler.TwoInputEquivalent(seed, changed), "password whitespace remains substantive");
            Refuse(() => Reconciler.MergeTwoInputs(seed, changed, now).Dispose(), "competing_substantive_changes");
            var value = EntryTemplates.ValueElement(changed.FindEntry(id)!, "Password")!;
            value.RemoveAttributes();
            value.Value = "synthetic secret";
            Require(!Reconciler.TwoInputEquivalent(seed, changed), "different protected flags remain substantive");
            Refuse(() => Reconciler.MergeTwoInputs(seed, changed, now).Dispose(), "competing_substantive_changes");
        }
        using (var changed = seed.Clone())
        {
            KdbxDocument.SetField(changed.FindEntry(id)!, "Synthetic custom", "", true);
            Require(!Reconciler.TwoInputEquivalent(seed, changed), "missing and empty protected custom fields remain different");
            Refuse(() => Reconciler.MergeTwoInputs(seed, changed, now).Dispose(), "competing_substantive_changes");
        }

        static KdbxDocument Representation(KdbxDocument source, uint version, uint stream,
            KdbxSettings? settings = null, byte[]? publicMetadata = null) =>
            new(version, settings ?? source.Settings, stream, publicMetadata ?? source.PublicCustomData,
                new XDocument(source.Xml), source.Binaries.Select(value => value.ToArray()).ToList()) { CanWrite = true };
        static void Refuse(Action command, string stage)
        {
            try { command(); }
            catch (PilotFailure error) when (error.Stage == stage) { return; }
            throw new InvalidOperationException("Expected the precise R3 compatibility or integrity stage " + stage);
        }
    }

    private static void CheckR3BatchPlan(DateTimeOffset now)
    {
        using var original = KdbxDocument.Create("Disposable R3 batch plan", Quick);
        var ids = Enumerable.Range(1, 4).Select(index => Add(original, $"Synthetic contender {index}")).ToArray();
        using var left = original.Clone();
        using var right = original.Clone();
        var independent = Add(right, "Unrelated peer addition");
        foreach (var id in ids)
        {
            Edit(left, id, "Synthetic local contender");
            Edit(right, id, "Synthetic remote contender");
        }

        try
        {
            using var _ = Reconciler.MergeTwoInputs(left, right, now);
            throw new InvalidOperationException("Expected a batch conflict.");
        }
        catch (PilotFailure failure) when (failure.Stage == "competing_substantive_changes")
        {
            Require(failure.ConflictEntries?.ToHashSet().SetEquals(ids) == true,
                "the reconciliation plan supplies exactly the four affected IDs");
        }

        var decisions = ids.Select((id, index) => (id, keepRemote: index % 2 == 0)).ToDictionary(item => item.id, item => item.keepRemote);
        using var approved = Reconciler.MergeTwoInputs(left, right, now, decisions: decisions);
        Require(approved.FindEntry(independent) is not null &&
            ids.All(id => KdbxDocument.Field(approved.FindEntry(id)!, "Password") ==
                (decisions[id] ? "Synthetic remote contender" : "Synthetic local contender")) &&
            ids.All(id => approved.FindEntry(id)!.Element("History")!.Elements("Entry").Count() == 3),
            "approved choices preserve both original revisions, their ancestor and the independent peer entry");
        using var key = Key();
        using var reopened = KdbxFile.Open(KdbxFile.Save(approved, key), key);
        Reconciler.VerifyTwoInputs(left, right, reopened, now, decisions: decisions);
        using var rerun = Reconciler.MergeTwoInputs(reopened, right, now);
        Require(Reconciler.TwoInputEquivalent(reopened, rerun), "settled batch choices do not produce the same review again");

        KdbxDocument.SetField(reopened.FindEntry(ids[0])!, "Password", "Synthetic incorrect selection", true);
        try
        {
            Reconciler.VerifyTwoInputs(left, right, reopened, now, decisions: decisions);
            throw new InvalidOperationException("Candidate substitution should fail.");
        }
        catch (PilotFailure failure) when (failure.Stage == "candidate_unexpected_object_or_revision") { }

        right.Metadata.SetElementValue("HistoryMaxItems", "1");
        left.Metadata.SetElementValue("HistoryMaxItems", "1");
        using var bounded = Reconciler.MergeTwoInputs(left, right, now, decisions: decisions);
        Reconciler.VerifyTwoInputs(left, right, bounded, now, decisions: decisions);
        Require(ids.All(id => bounded.FindEntry(id)!.Element("History")!.Elements("Entry").Count() == 1),
            "a strict imported history limit prunes a resolved batch without revoking the approved current entries");

        void Edit(KdbxDocument document, Guid id, string replacement)
        {
            var entry = document.FindEntry(id)!;
            entry.Add(new XElement("History", new XElement(entry)));
            KdbxDocument.SetField(entry, "Password", replacement, true);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(now));
        }
    }

    private static void CheckR3EmptyTagHistory(DateTimeOffset now)
    {
        using var local = KdbxDocument.Create("Synthetic empty tag history", Quick);
        local.Metadata.SetElementValue("HistoryMaxItems", "10");
        local.Metadata.Element("MemoryProtection")!.ReplaceNodes(new[] { "ProtectUserName", "ProtectPassword", "ProtectURL", "ProtectNotes" }
            .Select(name => new XElement(name, "False")));
        var stable = Add(local, "Six retained revisions");
        var changed = Add(local, "Notes successor");
        var entry = local.FindEntry(stable)!;
        entry.Add(new XElement("Tags"));
        KdbxDocument.SetField(entry, "Notes", "", false);
        var history = new XElement("History");
        for (var version = 1; version <= 6; version++)
        {
            var revision = new XElement(entry);
            KdbxDocument.SetField(revision, "Notes", $"Synthetic history revision {version}", false);
            revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(now.AddMinutes(-version)));
            history.Add(revision);
        }
        entry.Add(history);
        var oldNotes = local.FindEntry(changed)!;
        oldNotes.Add(new XElement("Tags"));
        KdbxDocument.SetField(oldNotes, "Notes", "Synthetic original note", false);
        oldNotes.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(now.AddSeconds(-2)));
        using var remote = local.Clone();
        remote.Metadata.Element("MemoryProtection")!.Remove();
        remote.RootGroup.Descendants("Tags").Remove();
        var rewritten = remote.FindEntry(stable)!;
        rewritten.Elements("String").Where(field => field.Element("Key")?.Value == "Notes").Remove();
        var successor = remote.FindEntry(changed)!;
        successor.Add(new XElement("History", new XElement(successor)));
        KdbxDocument.SetField(successor, "Notes", "Synthetic later note", false);
        successor.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(now));
        var independent = Add(remote, "Independent peer addition");

        using var result = Reconciler.MergeTwoInputs(local, remote, now);
        using var key = Key();
        using var reopened = KdbxFile.Open(KdbxFile.Save(result, key), key);
        Reconciler.VerifyTwoInputs(local, remote, reopened, now);
        Require(reopened.FindEntry(stable)!.Element("History")!.Elements("Entry").Count() == 6 &&
            KdbxDocument.Field(reopened.FindEntry(changed)!, "Notes") == "Synthetic later note" &&
            reopened.FindEntry(independent) is not null && reopened.Metadata.Element("HistoryMaxItems")?.Value == "10",
            "empty tags and disabled default flags do not duplicate six shared histories or mask a history-proven successor");

        rewritten.SetElementValue("Tags", "meaningful new synthetic tag");
        try
        {
            using var unexpected = Reconciler.MergeTwoInputs(local, remote, now);
            throw new InvalidOperationException("A substantive tag change requires revision evidence.");
        }
        catch (PilotFailure error) when (error.Stage == "competing_substantive_changes")
        {
            Require(error.ConflictEntries?.SequenceEqual(new[] { stable }) == true, "the genuine tag change alone requires review");
        }
        Console.WriteLine("PASS R3 empty tags, absent defaults, history deduplication and genuine tag changes.");
    }

    private static void CheckTwoInputReconciliation()
    {
        using var initial = KdbxDocument.Create("Disposable two-input fixture", Quick);
        var revision = Add(initial, "Shared synthetic login");
        var deleted = Add(initial, "Disposable deleted entry");
        var now = DateTimeOffset.UtcNow;
        using var peer = initial.Clone();
        using var local = initial.Clone();
        var localAddition = Add(local, "Matching display title");
        var remoteAddition = Add(peer, "Matching display title");
        Change(peer, revision, "Synthetic successor", now);
        using var result = Reconciler.MergeTwoInputs(local, peer, now);
        Require(result.FindEntry(localAddition) is not null && result.FindEntry(remoteAddition) is not null,
            "both independent UUIDs survive when titles match");
        Require(KdbxDocument.Field(result.FindEntry(revision)!, "Password") == "Synthetic successor" &&
            result.FindEntry(revision)!.Element("History")?.Elements("Entry").Count() == 1,
            "complete history-evidenced successor and prior revision survive");

        using var key = Key();
        using var reopened = KdbxFile.Open(KdbxFile.Save(result, key), key);
        Reconciler.VerifyTwoInputs(local, peer, reopened, now);
        using var equivalent = reopened.Clone();
        Require(Reconciler.TwoInputEquivalent(reopened, equivalent), "logical equality uses two decrypted models");

        foreach (var id in new[] { localAddition, remoteAddition })
        {
            using var missing = reopened.Clone();
            missing.FindEntry(id)!.Remove();
            Refuse(() => Reconciler.VerifyTwoInputs(local, peer, missing, now), "candidate_missing_object");
        }
        using (var invalid = reopened.Clone())
        {
            KdbxDocument.SetField(invalid.FindEntry(revision)!, "Password", "Substituted synthetic value", false);
            Refuse(() => Reconciler.VerifyTwoInputs(local, peer, invalid, now), "candidate_unexpected_object_or_revision");
        }
        using (var competing = local.Clone())
        {
            Change(competing, revision, "Synthetic competing password", now.AddSeconds(-1));
            Refuse(() => Reconciler.MergeTwoInputs(competing, peer, now).Dispose(), "competing_substantive_changes");
        }

        using (var rewritten = initial.Clone())
        {
            var entry = rewritten.FindEntry(revision)!;
            var strings = entry.Elements("String").Reverse().ToArray();
            foreach (var field in strings) field.Remove();
            entry.Add(strings);
            entry.Add(new XElement("String", new XElement("Key", "URL"), new XElement("Value")));
            entry.Element("Times")!.SetElementValue("LastAccessTime", KdbxDocument.Time(now.AddMinutes(1)));
            Require(Reconciler.TwoInputEquivalent(initial, rewritten), "unprotected empty optional fields, field order and access time are equivalent");
            var addition = Add(rewritten, "Peer-only synthetic addition after a representation rewrite");
            using var adopted = Reconciler.MergeTwoInputs(initial, rewritten, now, localPreviouslyVerified: true);
            Require(adopted.FindEntry(addition) is not null && Reconciler.TwoInputEquivalent(adopted, rewritten),
                "authenticated remote-only addition survives a rewrite without a PUT");
        }

        using (var historyFree = initial.Clone())
        {
            var entry = historyFree.FindEntry(revision)!;
            var newer = now.AddSeconds(3);
            Change(historyFree, revision, "Synthetic newer value with no supplied history", newer);
            entry.Element("History")?.Remove();
            using var accepted = Reconciler.MergeTwoInputs(initial, historyFree, newer, localPreviouslyVerified: true);
            Require(KdbxDocument.Field(accepted.FindEntry(revision)!, "Password") == "Synthetic newer value with no supplied history" &&
                accepted.FindEntry(revision)!.Element("History")!.Elements("Entry").Count() == 1,
                "the exactly verified prior input provides evidence and its meaningful revision is retained");
            Refuse(() => Reconciler.MergeTwoInputs(initial, historyFree, newer).Dispose(), "competing_substantive_changes");
            var priorTime = KdbxDocument.ReadTime(initial.FindEntry(revision)!.Element("Times")!.Element("LastModificationTime"))!.Value;
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(priorTime.AddSeconds(-1)));
            Refuse(() => Reconciler.MergeTwoInputs(initial, historyFree, newer, localPreviouslyVerified: true).Dispose(),
                "untrusted_revision_chronology");
        }

        CheckR3RepresentationAndProtection(initial, revision, now);
        CheckR3BatchPlan(now);
        CheckR3EmptyTagHistory(now);

        using var removal = initial.Clone();
        removal.FindEntry(deleted)!.Remove();
        var tombstones = removal.DatabaseRoot.Element("DeletedObjects") ?? new XElement("DeletedObjects");
        if (tombstones.Parent is null) removal.DatabaseRoot.Add(tombstones);
        tombstones.Add(new XElement("DeletedObject", new XElement("UUID", KdbxDocument.Pack(deleted)),
            new XElement("DeletionTime", KdbxDocument.Time(now.AddSeconds(2)))));
        Refuse(() => Reconciler.MergeTwoInputs(initial, removal, now).Dispose(), "delete_versus_edit");
        using var removed = Reconciler.MergeTwoInputs(initial, removal, now, localPreviouslyVerified: true);
        Require(removed.FindEntry(deleted) is null, "verified unchanged input allows valid deletion without a baseline database");
        Console.WriteLine("PASS R3 two-input Core: independent UUIDs, history-evidenced whole entry, valid deletion, conflicts and invalid candidates.");

        static void Change(KdbxDocument document, Guid id, string secret, DateTimeOffset time)
        {
            var entry = document.FindEntry(id)!;
            var revision = new XElement(entry);
            revision.Element("History")?.Remove();
            entry.Element("History")?.Remove();
            entry.Add(new XElement("History", revision));
            KdbxDocument.SetField(entry, "Password", secret, true);
            entry.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(time));
        }

        static void Refuse(Action action, string stage)
        {
            try { action(); }
            catch (PilotFailure error) when (error.Stage == stage) { return; }
            throw new InvalidOperationException("Expected reconciliation refusal " + stage);
        }
    }
}
