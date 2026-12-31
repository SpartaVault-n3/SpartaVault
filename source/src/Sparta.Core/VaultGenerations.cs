using System.Security.Cryptography;

namespace Sparta.Core;

/// <summary>The Windows credential anchor is the commit point. The disk intent makes that commit replayable.</summary>
internal sealed class VaultGenerations(string directory, Guid profile, IManagedKeyCredentials credentials)
{
    private string ActiveFile => Path.Combine(directory, "vault.kdbx");
    private string IntentPath => Path.Combine(directory, "envelope-transition.json");
    private string ActivationMarker => Path.Combine(directory, "envelope-generation.json");

    // No encryption key can have an empty ID. This reserved credential contains only identifiers.
    private const int AnchorSize = 32;

    internal FileStream Lock() => LocalVaultEnvelope.Hold(Path.Combine(directory, "envelope-generation.lock"));

    internal void AssertWritable(Guid sessionKey)
    {
        var anchor = ReadAnchor();
        if (anchor?.Generation == sessionKey || anchor is null && !ManagedStorage.ExistsRegular(ActivationMarker) &&
            LocalVaultEnvelope.Open(directory, profile, credentials).KeyId == sessionKey)
            return;
        throw new PilotFailure("vault_generation_obsolete", "Local protection changed in another operation. Close and reopen this vault before making changes.");
    }

    internal LocalVaultEnvelope Open(CancellationToken token = default)
    {
        using var held = Lock();
        return Recover(token);
    }

    internal LocalVaultEnvelope Rotate(Snapshot verified, Guid identity, CancellationToken token,
        Action<string>? fault = null)
    {
        using var held = Lock();
        var current = Recover(token);
        if (ReadAnchor() is { Identity: var expected } && expected != identity)
            throw Failure();
        if (current.Read(ActiveFile, EnvelopePurpose.Active, "active", token).Hash != verified.Hash)
            throw new PilotFailure("local_changed", "The local vault changed during authentication. Reopen to try again.");

        return Activate(current.KeyId, identity, verified, preservePrior: false, token, fault);
    }

    internal Guid? RecordedIdentity => ReadAnchor()?.Identity;

    internal LocalVaultEnvelope ActivateRecovery(Snapshot verified, Guid identity, bool authenticatedHistorical,
        CancellationToken token, bool requireMissing = false, Action? committing = null, Action<string>? step = null)
    {
        using var held = Lock();
        if (requireMissing && ManagedStorage.ExistsRegular(ActiveFile))
            throw new PilotFailure("local_copy_appeared", "A local copy is available. Reopen it to preserve local changes.");
        var anchor = ReadAnchor();
        if (anchor is not null ? anchor.Identity != identity : !authenticatedHistorical && !requireMissing)
            throw new PilotFailure("recovery_identity_unavailable", "The selected recovery vault does not prove the identity of this local profile.");
        var prior = anchor?.Generation ?? LocalVaultEnvelope.Open(directory, profile, credentials).KeyId;
        return Activate(prior, identity, verified, preservePrior: true, token, step, installMissing: requireMissing, committing);
    }

    private LocalVaultEnvelope Activate(Guid prior, Guid identity, Snapshot verified, bool preservePrior,
        CancellationToken token, Action<string>? fault = null, bool installMissing = false, Action? committing = null)
    {
        token.ThrowIfCancellationRequested();
        DiscardUnactivatedCandidate(prior);
        var next = Guid.NewGuid();
        var transition = new Transition(prior, next, identity, verified.Hash, preservePrior, installMissing);
        // Record the identifier before provisioning. An interruption before the anchor is
        // committed can only discard this candidate, never make it an active writer.
        VerifiedBaseline.WriteRecord(IntentPath, transition);
        var nextDirectory = GenerationDirectory(next);
        LocalVaultEnvelope.Provision(nextDirectory, profile, credentials, next);
        fault?.Invoke("credential_provisioned");
        var staging = LocalVaultEnvelope.ForGeneration(directory, nextDirectory, profile, next, credentials, staging: true);
        var stage = StagedFile(next);
        Vault.WriteNewFile(stage, verified, staging, EnvelopePurpose.Active, "active", token);
        fault?.Invoke("candidate_verified");
        token.ThrowIfCancellationRequested();

        // No cancellation after the durable commit starts. Recovery finishes the same verified
        // rename if the process stops between writing the credential anchor and installing it.
        committing?.Invoke();
        VerifiedBaseline.WriteRecord(ActivationMarker, new { Version = 1, Profile = profile });
        SetAnchor(new(next, identity));
        fault?.Invoke("anchor_committed");
        return Recover(CancellationToken.None);
    }

    /// <summary>
    /// Finds the current encryption key generation, completing a change of generation that was interrupted. The anchor
    /// in Credential Manager decides: if it already names the new generation the file exchange is finished, otherwise
    /// the old one stays. Any contradiction between anchor, record and file stops access instead of choosing one.
    /// </summary>
    private LocalVaultEnvelope Recover(CancellationToken token)
    {
        var anchor = ReadAnchor();
        var pending = ManagedStorage.ExistsRegular(IntentPath) ? VerifiedBaseline.ReadRecord<Transition>(IntentPath) : null;
        if (pending is not null)
        {
            if (pending.Previous == Guid.Empty || pending.Next == Guid.Empty || pending.Previous == pending.Next ||
                pending.Identity == Guid.Empty || !VerifiedBaseline.ValidHash(pending.Hash))
                throw Failure();
            if (anchor?.Generation == pending.Next)
            {
                if (anchor.Identity != pending.Identity) throw Failure();
                var activated = Resolve(anchor.Generation);
                var stage = StagedFile(pending.Next);
                var hasStage = ManagedStorage.ExistsRegular(stage);
                var installed = activated.Read(hasStage ? stage : ActiveFile, EnvelopePurpose.Active, "active", token);
                if (installed.Hash != pending.Hash) throw Failure();
                if (hasStage)
                {
                    var archive = pending.PreservePrior ? Path.Combine(GenerationDirectory(pending.Next), "retained-prior-active.kdbx") : null;
                    if (archive is not null && ManagedStorage.ExistsRegular(archive)) throw Failure();
                    if (pending.InstallMissing) File.Move(stage, ActiveFile);
                    else File.Replace(stage, ActiveFile, archive);
                }
                File.Delete(IntentPath);
                return activated;
            }
            if (anchor is not null && anchor.Generation != pending.Previous) throw Failure();
            // The candidate was never activated. Retain its journal until bounded cleanup can
            // verify the current generation. It is never eligible for ordinary writes.
            var retained = anchor is null ? LocalVaultEnvelope.Open(directory, profile, credentials) : Resolve(anchor.Generation);
            if (retained.KeyId != pending.Previous) throw Failure();
            return retained;
        }

        if (anchor is not null) return Resolve(anchor.Generation);
        if (ManagedStorage.ExistsRegular(ActivationMarker)) throw Failure();
        return LocalVaultEnvelope.Open(directory, profile, credentials);
    }

    /// <summary>
    /// Deletes the keys of old generations once no encrypted file names them. One unreadable file is enough to keep
    /// every key: a key that is kept costs nothing, and a deleted one cannot be recovered.
    /// </summary>
    internal void RetireUnreferenced(string verifiedHash)
    {
        try
        {
            using var held = Lock();
            var active = Recover(CancellationToken.None);
            if (active.Read(ActiveFile, EnvelopePurpose.Active, "active").Hash != verifiedHash) return;
            var referenced = new HashSet<Guid> { active.KeyId };
            // Include both standalone persistent artifacts and interrupted staging files.
            // A malformed or inaccessible ciphertext prevents retirement, never access.
            foreach (var file in ProtectedFiles(directory))
            {
                using var input = File.OpenRead(file);
                if (input.Length == 0 && file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
                var prefix = new byte[40];
                var size = input.ReadAtLeast(prefix, prefix.Length, false);
                if (size != prefix.Length || !prefix.AsSpan(0, 4).SequenceEqual("SVE!"u8))
                {
                    if (file.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase)) return;
                    continue; // Ordinary JSON record staging has no key reference.
                }
                if (new Guid(prefix.AsSpan(24, 16)) != profile) return;
                referenced.Add(new Guid(prefix.AsSpan(8, 16)));
            }
            if (ManagedStorage.ExistsRegular(IntentPath))
            {
                var pending = VerifiedBaseline.ReadRecord<Transition>(IntentPath) ?? throw Failure();
                referenced.Add(pending.Previous);
                referenced.Add(pending.Next);
            }

            var legacy = LocalVaultEnvelope.Open(directory, profile, credentials);
            if (!referenced.Contains(legacy.KeyId)) credentials.Delete(profile, legacy.KeyId);
            foreach (var child in System.IO.Directory.EnumerateDirectories(directory))
            {
                if (!Guid.TryParseExact(Path.GetFileName(child), "N", out var id) || id == Guid.Empty ||
                    referenced.Contains(id) || !LocalVaultEnvelope.IsProvisioned(child)) continue;
                var known = LocalVaultEnvelope.Open(child, profile, credentials);
                if (known.KeyId == id) credentials.Delete(profile, id);
            }
            new PilotLog(PilotLog.DefaultFolder).Begin().Write("historical_generation_retention", ("retained_generations", referenced.Count));
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error))
        {
            new PilotLog(PilotLog.DefaultFolder).Begin().Write("historical_cleanup_failed", ("reason", "credential_retained"));
        }
    }

    private static IEnumerable<string> ProtectedFiles(string root)
    {
        ManagedStorage.RequireRegular(root, directory: true);
        foreach (var file in System.IO.Directory.EnumerateFiles(root))
        {
            if (!file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) &&
                !file.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase)) continue;
            ManagedStorage.RequireRegular(file);
            yield return file;
        }

        foreach (var child in System.IO.Directory.EnumerateDirectories(root))
            foreach (var file in ProtectedFiles(child))
                yield return file;
    }

    private void DiscardUnactivatedCandidate(Guid active)
    {
        if (!ManagedStorage.ExistsRegular(IntentPath)) return;
        var pending = VerifiedBaseline.ReadRecord<Transition>(IntentPath) ?? throw Failure();
        if (pending.Previous != active || pending.Next == active || pending.Next == Guid.Empty) throw Failure();
        // This path is derived from the never-activated transaction and is not an ordinary
        // backup or synchronization artifact. Remove the duplicate before forgetting the intent.
        File.Delete(StagedFile(pending.Next));
        File.Delete(IntentPath);
    }

    private LocalVaultEnvelope Resolve(Guid key) =>
        LocalVaultEnvelope.ForGeneration(directory, GenerationDirectory(key), profile, key, credentials);

    private string GenerationDirectory(Guid id) => ManagedStorage.Child(directory, id);
    private string StagedFile(Guid id) => Path.Combine(GenerationDirectory(id), "transition.kdbx");

    private Anchor? ReadAnchor()
    {
        var bytes = credentials.Read(profile, Guid.Empty);
        if (bytes is null) return null;
        try
        {
            if (bytes.Length != AnchorSize) throw Failure();
            var generation = new Guid(bytes.AsSpan(0, 16));
            var identity = new Guid(bytes.AsSpan(16, 16));
            if (generation == Guid.Empty || identity == Guid.Empty) throw Failure();
            return new(generation, identity);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private void SetAnchor(Anchor anchor)
    {
        var bytes = new byte[AnchorSize];
        anchor.Generation.TryWriteBytes(bytes.AsSpan(0, 16));
        anchor.Identity.TryWriteBytes(bytes.AsSpan(16, 16));
        try { credentials.Write(profile, Guid.Empty, bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static PilotFailure Failure() => new("vault_generation_review",
        "Sparta could not authenticate the local encryption generation. The encrypted database and recovery evidence were retained.");

    private sealed record Anchor(Guid Generation, Guid Identity);
    private sealed record Transition(Guid Previous, Guid Next, Guid Identity, string Hash, bool PreservePrior = false, bool InstallMissing = false);
}
