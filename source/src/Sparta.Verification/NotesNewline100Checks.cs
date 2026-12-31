using System.Xml.Linq;
using Sparta.Core;
using Sparta.Kdbx;

// Issue #10 (1.0 stabilization): Notes written by the WinUI editor hold a lone CR per line break (KdbxXml entitizes it, so it
// survives encrypted reopening) while peers such as Strongbox write LF. R3 compares Notes line breaks semantically
// (CRLF, CR and LF are one line break) and every other field, flag, blank line and trailing space exactly. Each fixture is
// saved and authenticated again before it is compared, so the checks exercise what an encrypted peer copy contains.
internal static partial class CoreChecks
{
    // 31 characters with one line break, the length the Product Owner observed in the December 16 rehearsal.
    private const string NoteHead = "Recovery code";
    private const string NoteTail = "stored offline 01";

    internal static async Task Check100NotesNewlines()
    {
        var now = DateTimeOffset.UtcNow;
        using var key = Key();

        // Encrypted reopening keeps each representation exactly, so the difference reaches R3 unchanged.
        foreach (var (separator, cr, lf) in new[] { ("\r", 1, 0), ("\n", 0, 1), ("\r\n", 1, 1) })
        {
            using var reopened = Reopen(Fixture(NoteHead + separator + NoteTail, protect: false, out var id), key);
            var notes = KdbxDocument.Field(reopened.FindEntry(id)!, "Notes");
            Require(notes.Count(c => c == '\r') == cr && notes.Count(c => c == '\n') == lf &&
                notes.Length == NoteHead.Length + separator.Length + NoteTail.Length,
                $"encrypted reopening preserves Notes line-break bytes ({Escape(separator)})");
        }
        Require((NoteHead + "\r" + NoteTail).Length == 31, "the reproduction note has the observed length");

        // Equivalent line breaks, both directions, unprotected and protected Notes, equal modification times.
        foreach (var protect in new[] { false, true })
        foreach (var (a, b) in new[] { ("\r", "\n"), ("\r\n", "\n"), ("\r\n", "\r") })
        {
            var label = $"{(protect ? "protected" : "unprotected")} Notes {Escape(a)} versus {Escape(b)}";
            using var seed = Fixture(NoteHead + a + NoteTail, protect, out var id);
            using var local = Reopen(seed, key);
            using var remote = Reopen(WithNotes(seed, id, NoteHead + b + NoteTail, protect), key);
            RequireEquivalent(local, remote, id, now, key, label);
            RequireEquivalent(remote, local, id, now, key, label + " (reverse)");
            var original = KdbxDocument.Field(local.FindEntry(id)!, "Notes");
            using var merged = Reconciler.MergeTwoInputs(local, remote, now);
            using var saved = Reopen(merged, key);
            Require(KdbxDocument.Field(saved.FindEntry(id)!, "Notes") == original &&
                KdbxDocument.IsProtected(EntryTemplates.ValueElement(saved.FindEntry(id)!, "Notes")!) == protect,
                label + ": the selected local representation and protection survive encrypted reopening");
        }

        // Three line-break styles in one note, with blank lines kept as the same number of line breaks.
        using (var seed = Fixture("one\r\rtwo\r\nthree\nfour", protect: false, out var id))
        using (var local = Reopen(seed, key))
        using (var remote = Reopen(WithNotes(seed, id, "one\n\ntwo\nthree\nfour", false), key))
            RequireEquivalent(local, remote, id, now, key, "mixed line breaks with a blank line");

        // Substantive differences stay substantive, in both directions, with identical modification times.
        var substantive = new (string Label, Func<KdbxDocument, Guid, KdbxDocument> Change)[]
        {
            ("additional blank line", (seed, id) => WithNotes(seed, id, NoteHead + "\n\n" + NoteTail, false)),
            ("trailing whitespace before the line break", (seed, id) => WithNotes(seed, id, NoteHead + " \n" + NoteTail, false)),
            ("trailing line break", (seed, id) => WithNotes(seed, id, NoteHead + "\n" + NoteTail + "\n", false)),
            ("genuine competing Notes text", (seed, id) => WithNotes(seed, id, NoteHead + "\nstored offline 02", false)),
            ("protection flag", (seed, id) => WithNotes(seed, id, NoteHead + "\r" + NoteTail, true)),
            ("protection flag with equivalent line breaks", (seed, id) => WithNotes(seed, id, NoteHead + "\n" + NoteTail, true)),
            ("password line breaks", (seed, id) => WithField(seed, id, "Password", "synthetic\nsecret", true)),
            ("custom field line breaks", (seed, id) => WithField(seed, id, "Synthetic recovery", "first\nsecond", false)),
            ("protected custom field line breaks", (seed, id) => WithField(seed, id, "Synthetic token", "alpha\nbeta", true)),
            ("title line breaks", (seed, id) => WithField(seed, id, "Title", "Synthetic\ntitle", false)),
        };
        foreach (var (label, change) in substantive)
        {
            using var seed = Fixture(NoteHead + "\r" + NoteTail, protect: false, out var id);
            KdbxDocument.SetField(seed.FindEntry(id)!, "Password", "synthetic\rsecret", true);
            KdbxDocument.SetField(seed.FindEntry(id)!, "Synthetic recovery", "first\rsecond", false);
            KdbxDocument.SetField(seed.FindEntry(id)!, "Synthetic token", "alpha\rbeta", true);
            KdbxDocument.SetField(seed.FindEntry(id)!, "Title", "Synthetic\rtitle", false);
            using var local = Reopen(seed, key);
            using var changed = change(seed, id);
            using var remote = Reopen(changed, key);
            RequireConflict(local, remote, id, now, label);
            RequireConflict(remote, local, id, now, label + " (reverse)");
        }

        // The conflict view names only the genuinely different field when Notes differ only by line breaks.
        using (var seed = Fixture(NoteHead + "\r" + NoteTail, protect: false, out var id))
        using (var local = Reopen(seed, key))
        using (var both = WithNotes(seed, id, NoteHead + "\n" + NoteTail, false))
        {
            KdbxDocument.SetField(both.FindEntry(id)!, "Password", "synthetic competing secret", true);
            using var remote = Reopen(both, key);
            RequireConflict(local, remote, id, now, "Notes line breaks with a competing password");
            var differences = Reconciler.R3DifferentStringKeys(Reconciler.Index(local)[id], Reconciler.Index(remote)[id]);
            Require(differences.SetEquals(["Password"]), "line-break-only Notes are not reported as a differing field");
        }
        using (var seed = Fixture(NoteHead + "\r" + NoteTail, protect: false, out var id))
        using (var local = Reopen(seed, key))
        using (var remote = Reopen(WithNotes(seed, id, NoteHead + "\nstored offline 02", false), key))
            Require(Reconciler.R3DifferentStringKeys(Reconciler.Index(local)[id], Reconciler.Index(remote)[id]).SetEquals(["Notes"]),
                "a genuine Notes change is reported as Notes");

        // History revisions match across line-break representations, so shared history is neither duplicated nor disputed.
        using (var seed = Fixture(NoteHead + "\r" + NoteTail, protect: true, out var id))
        {
            var entry = seed.FindEntry(id)!;
            var revision = new XElement(entry);
            revision.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddMinutes(-5)));
            KdbxDocument.SetField(revision, "Notes", "Earlier\rsynthetic note", true);
            entry.Add(new XElement("History", revision));
            using var local = Reopen(seed, key);
            using var peer = WithNotes(seed, id, NoteHead + "\n" + NoteTail, true);
            KdbxDocument.SetField(peer.FindEntry(id)!.Element("History")!.Element("Entry")!, "Notes", "Earlier\nsynthetic note", true);
            using var remote = Reopen(peer, key);
            RequireEquivalent(local, remote, id, now, key, "historical revisions with equivalent line breaks");
            using var merged = Reconciler.MergeTwoInputs(local, remote, now);
            Require(merged.FindEntry(id)!.Element("History")!.Elements("Entry").Count() == 1,
                "an equivalent historical revision is retained once");

            // A newer remote revision with LF notes is still a history-evidenced successor of the CR local revision.
            using var successor = WithNotes(seed, id, NoteHead + "\n" + NoteTail, true);
            var current = successor.FindEntry(id)!;
            var prior = new XElement(current);
            prior.Element("History")?.Remove();
            KdbxDocument.SetField(prior, "Notes", NoteHead + "\n" + NoteTail, true);
            current.Element("History")!.Add(prior);
            KdbxDocument.SetField(current, "Notes", "Successor\nsynthetic note", true);
            current.Element("Times")!.SetElementValue("LastModificationTime", KdbxDocument.Time(At.AddMinutes(5)));
            using var newer = Reopen(successor, key);
            using var adopted = Reconciler.MergeTwoInputs(local, newer, now);
            Require(KdbxDocument.Field(adopted.FindEntry(id)!, "Notes") == "Successor\nsynthetic note",
                "a history-evidenced successor whose history uses other line breaks is selected without review");
        }

        await CheckNotesNewlineSynchronization(key);
        Console.WriteLine("PASS 1.0 Notes line breaks: CR, LF and CRLF equivalence, protected Notes, history, substantive differences and zero PUTs.");
    }

    private static async Task CheckNotesNewlineSynchronization(KdbxKey key)
    {
        var folder = Directory.CreateTempSubdirectory("Sparta-100-notes-").FullName;
        try
        {
            foreach (var (localBreak, remoteBreak) in new[] { ("\r", "\n"), ("\n", "\r"), ("\r\n", "\n") })
            {
                var scenario = $"sync-{Escape(localBreak)}-{Escape(remoteBreak)}";
                using var seed = Fixture(NoteHead + localBreak + NoteTail, protect: false, out var id);
                var localBytes = KdbxFile.Save(seed, key);
                using var peer = WithNotes(seed, id, NoteHead + remoteBreak + NoteTail, false);
                var remoteBytes = KdbxFile.Save(peer, key);
                var path = Path.Combine(folder, scenario + ".kdbx");
                File.WriteAllBytes(path, localBytes);
                using var server = new DavFixture(remoteBytes);
                using var client = new HttpClient(server);
                var options = new SyncOptions(SyncMode.Intelligent)
                {
                    StateDirectory = Path.Combine(folder, scenario),
                    Delay = static (_, _) => Task.CompletedTask
                };
                using (var vault = Vault.Open(path, Key(), default))
                {
                    for (var run = 1; run <= 3; run++)
                    {
                        var result = await TwoInputSync.Run(vault, client, Remote, options, false, default);
                        Require(result.Result is SyncResult.Equivalent or SyncResult.AlreadyCurrent && server.VaultPuts == 0,
                            $"{scenario}: synchronization {run} is complete without review or a PUT (was {result.Result})");
                    }
                }
                Require(server.Contents.AsSpan().SequenceEqual(remoteBytes), scenario + ": the remote copy is untouched");
                using var reopened = Vault.Open(path, Key(), default);
                Require(KdbxDocument.Field(reopened.Document.FindEntry(id)!, "Notes") == NoteHead + localBreak + NoteTail,
                    scenario + ": the local Notes representation survives encrypted reopening");
            }

            // A genuine competing Notes change still requires review, keeps the local copy and sends no PUT.
            {
                using var seed = Fixture(NoteHead + "\r" + NoteTail, protect: false, out var id);
                var localBytes = KdbxFile.Save(seed, key);
                using var peer = WithNotes(seed, id, NoteHead + "\nstored offline 02", false);
                using var server = new DavFixture(KdbxFile.Save(peer, key));
                using var client = new HttpClient(server);
                var path = Path.Combine(folder, "sync-genuine.kdbx");
                File.WriteAllBytes(path, localBytes);
                var before = File.ReadAllBytes(path);
                using var vault = Vault.Open(path, Key(), default);
                var options = new SyncOptions(SyncMode.Intelligent)
                {
                    StateDirectory = Path.Combine(folder, "sync-genuine"),
                    Delay = static (_, _) => Task.CompletedTask
                };
                var result = await TwoInputSync.Run(vault, client, Remote, options, false, default);
                Require(result.Result == SyncResult.ReviewRequired && server.VaultPuts == 0 &&
                    KdbxDocument.Field(vault.Document.FindEntry(id)!, "Notes") == NoteHead + "\r" + NoteTail,
                    "a genuine competing Notes change requires review without a PUT and keeps the local revision");
            }
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static KdbxDocument Fixture(string notes, bool protect, out Guid id)
    {
        var document = KdbxDocument.Create("Disposable 1.0 Notes fixture", Quick);
        id = Add(document, "Synthetic DR rehearsal entry");
        KdbxDocument.SetField(document.FindEntry(id)!, "Notes", notes, protect);
        return document;
    }

    private static KdbxDocument WithNotes(KdbxDocument seed, Guid id, string notes, bool protect) =>
        WithField(seed, id, "Notes", notes, protect);

    private static KdbxDocument WithField(KdbxDocument seed, Guid id, string field, string value, bool protect)
    {
        var copy = seed.Clone();
        var entry = copy.FindEntry(id)!;
        // Replace the value so a change of protection flag is represented exactly.
        entry.Elements("String").Where(item => (string?)item.Element("Key") == field).Remove();
        KdbxDocument.SetField(entry, field, value, protect);
        return copy;
    }

    private static KdbxDocument Reopen(KdbxDocument document, KdbxKey key) => KdbxFile.Open(KdbxFile.Save(document, key), key);

    private static void RequireEquivalent(KdbxDocument local, KdbxDocument remote, Guid id, DateTimeOffset now, KdbxKey key, string label)
    {
        Require(Reconciler.TwoInputEquivalent(local, remote), label + ": authenticated models are equivalent");
        using var merged = Reconciler.MergeTwoInputs(local, remote, now);
        using var reopened = Reopen(merged, key);
        Reconciler.VerifyTwoInputs(local, remote, reopened, now);
        Require(Reconciler.TwoInputEquivalent(reopened, local) && Reconciler.TwoInputEquivalent(reopened, remote) &&
            !Reconciler.IsDirectEntryConflict(Reconciler.Index(local)[id], Reconciler.Index(remote)[id]),
            label + ": the reopened result is complete for both inputs with no direct conflict");
    }

    private static void RequireConflict(KdbxDocument local, KdbxDocument remote, Guid id, DateTimeOffset now, string label)
    {
        Require(!Reconciler.TwoInputEquivalent(local, remote), label + ": remains substantive");
        try
        {
            using var _ = Reconciler.MergeTwoInputs(local, remote, now);
            throw new InvalidOperationException("Core regression: " + label + " merged without review");
        }
        catch (PilotFailure failure) when (failure.Stage == "competing_substantive_changes")
        {
            Require(failure.ConflictEntries?.SequenceEqual([id]) == true, label + ": the entry requires a decision");
        }
    }

    private static string Escape(string value) => value.Replace("\r", "CR").Replace("\n", "LF");
}
