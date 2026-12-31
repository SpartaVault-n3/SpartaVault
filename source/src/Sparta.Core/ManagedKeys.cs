using System.Security.Cryptography;
using System.Text;
using Sparta.Kdbx;

namespace Sparta.Core;

/// <summary>Whether a profile has a protected key-file copy, and whether the original key file is needed again.</summary>
public sealed record ManagedKeyStatus(bool Configured, bool OriginalRequired, bool UsesPassword);

/// <summary>
/// Protected key-file copies ("Protect a new local key copy"): enrolls a copy of the user's key file, encrypted for the
/// current Windows user, and uses it to unlock the vault without the original file. Used by the unlock and vault
/// settings screens.
/// </summary>
public sealed class ManagedKeys
{
    private readonly Func<string> root;
    private readonly IManagedKeyCredentials credentials;
    private readonly Action<string> warn;

    public ManagedKeys() : this(() => ManagedStorage.Root("ManagedKeys"), new WindowsManagedKeyCredentials(),
        reason => new PilotLog(PilotLog.DefaultFolder).Begin().Write("managed_key_invalidated",
            ("severity", "warning"), ("reason", reason))) { }

    internal ManagedKeys(Func<string> root, IManagedKeyCredentials credentials, Action<string> warn)
    {
        this.root = root;
        this.credentials = credentials;
        this.warn = warn;
    }

    // Enumeration reads metadata only. It never calls CredRead.
    public ManagedKeyStatus Status(Guid profile, bool checkLocalRecord = false)
    {
        var folder = GetFolder(profile);
        var state = Read(folder);
        var missing = checkLocalRecord && state.Active is Guid active && !File.Exists(RecordPath(folder, active));
        return new(state.Active is not null && !missing,
            state.RequireOriginal || state.AttemptInProgress || missing, state.UsesPassword);
    }

    /// <summary>
    /// Unlocks with the protected key-file copy. The attempt is recorded before it is made, so ending the process
    /// cannot hide a wrong password; the third failure removes the copy and the original key file is needed again.
    /// </summary>
    internal T Authenticate<T>(Guid profile, string password, bool usePassword, Func<KdbxKey, T> open, CancellationToken token)
    {
        var folder = GetFolder(profile);
        using var held = Lock(folder);
        var state = Recover(folder, profile, Read(folder));
        if (state.Active is not Guid active) throw OriginalRequired();
        token.ThrowIfCancellationRequested();

        KdbxKey composite;
        try
        {
            var plaintext = Decrypt(folder, profile, active, state.UsesPassword);
            try { composite = KdbxKey.Create(password.AsSpan(), usePassword, plaintext); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (AuthenticationTagMismatchException)
        {
            Invalidate(folder, profile, state, "record_authentication_failed");
            throw OriginalRequired();
        }
        catch (InvalidDataException)
        {
            Invalidate(folder, profile, state, "record_invalid");
            throw OriginalRequired();
        }

        T result;
        try
        {
            token.ThrowIfCancellationRequested();
            // If the process dies before we can record the outcome, require the original instead
            // of treating the unfinished attempt as either a success or a counted failure.
            Write(folder, state with { AttemptInProgress = true });
            try
            {
                result = open(composite);
            }
            catch (KdbxAuthenticationException)
            {
                if (state.Failures == 2)
                {
                    Invalidate(folder, profile, state, "attempt_limit");
                    throw OriginalRequired();
                }
                var failures = state.Failures + 1;
                Write(folder, state with { Failures = failures });
                throw new PilotFailure("incorrect_database_credentials", failures == 2
                    ? "Vault unlock failed. One attempt remains before the managed key file is removed."
                    : "Vault unlock failed. Check the master password and key file.");
            }
            catch
            {
                Write(folder, state);
                throw;
            }
        }
        catch { composite.Dispose(); throw; }

        try
        {
            Write(folder, state with { Failures = 0 });
            return result; // The authenticated vault now owns only the KDBX composite key.
        }
        catch
        {
            if (result is IDisposable disposable) disposable.Dispose();
            else composite.Dispose();
            throw;
        }
    }

    internal void Enroll(Guid profile, byte[] original, bool usePassword)
    {
        if (original.Length is 0 or > KdbxLimits.KeyFileBytes) throw new ArgumentException("Select a valid original key file.");
        var folder = GetFolder(profile);
        using var held = Lock(folder);
        var previous = Recover(folder, profile, Read(folder));
        if (previous.Cleanup.Length >= 32)
            throw new PilotFailure("managed_cleanup_pending", "Windows could not finish managed key cleanup. Retry after local storage is available.");
        var id = Guid.NewGuid();
        var pending = previous with { Cleanup = [.. previous.Cleanup, id] };
        Write(folder, pending);
        var encryptionKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[28 + original.Length];
            nonce.CopyTo(ciphertext, 0);
            using (var gcm = new AesGcm(encryptionKey, 16))
                gcm.Encrypt(nonce, original, ciphertext.AsSpan(28), ciphertext.AsSpan(12, 16), Binding(profile, id, usePassword));

            using (var file = new FileStream(RecordPath(folder, id), FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(ciphertext);
                file.Flush(flushToDisk: true);
            }
            credentials.Write(profile, id, encryptionKey);
            var verified = Decrypt(folder, profile, id, usePassword);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(original, verified))
                    throw new CryptographicException("Managed record verification failed.");
            }
            finally { CryptographicOperations.ZeroMemory(verified); }

            var cleanup = previous.Active is Guid retired ? previous.Cleanup.Append(retired).ToArray() : previous.Cleanup;
            Write(folder, new(1, id, 0, false, false, usePassword, cleanup));
        }
        catch
        {
            // Re-read the committed state. A failed cleanup never rolls back a live association.
            Recover(folder, profile, Read(folder));
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(encryptionKey); }
        Recover(folder, profile, Read(folder));
    }

    public void Remove(Guid profile)
    {
        var folder = GetFolder(profile);
        using var held = Lock(folder);
        var state = Recover(folder, profile, Read(folder));
        if (state.Active is Guid active)
        {
            state = state with { Active = null, Cleanup = [.. state.Cleanup, active], Failures = 0 };
            Write(folder, state);
            Recover(folder, profile, state);
        }
    }

    // Called only after a user-selected original authenticated successfully.
    public void OriginalAuthenticated(Guid profile)
    {
        var folder = GetFolder(profile);
        using var held = Lock(folder);
        var state = Recover(folder, profile, Read(folder));
        if (state.RequireOriginal || state.Failures != 0)
            Write(folder, state with { RequireOriginal = false, Failures = 0 });
    }

    public void RetryCleanup()
    {
        foreach (var folder in Directory.EnumerateDirectories(root()))
        {
            if (!Guid.TryParseExact(Path.GetFileName(folder), "N", out var profile) || profile == Guid.Empty) continue;
            try
            {
                var checkedFolder = GetFolder(profile);
                using var held = Lock(checkedFolder);
                Recover(checkedFolder, profile, Read(checkedFolder));
            }
            catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
        }
    }

    private State Recover(string folder, Guid profile, State state)
    {
        if (state.AttemptInProgress)
            return Invalidate(folder, profile, state, "authentication_interrupted");
        var remaining = state.Cleanup.Where(id => !Delete(folder, profile, id)).ToArray();
        if (remaining.Length == state.Cleanup.Length) return state;
        state = state with { Cleanup = remaining };
        try { Write(folder, state); }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
        return state;
    }

    private State Invalidate(string folder, Guid profile, State state, string reason)
    {
        var retired = state.Active ?? throw new InvalidDataException();
        var invalid = state with { Active = null, RequireOriginal = true, AttemptInProgress = false,
            Failures = 0, Cleanup = [.. state.Cleanup, retired] };
        // The durable association is cleared before either deletion can fail.
        Write(folder, invalid);
        warn(reason);
        return Recover(folder, profile, invalid);
    }

    private bool Delete(string folder, Guid profile, Guid id)
    {
        var removedCredential = false;
        var removedFile = false;
        try { credentials.Delete(profile, id); removedCredential = true; }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
        try
        {
            // Removing a reparse point itself on Windows does not follow its target.
            File.Delete(RecordPath(folder, id));
            removedFile = true;
        }
        catch (Exception error) when (VerifiedBaseline.IsStorageError(error)) { }
        return removedCredential && removedFile;
    }

    private byte[] Decrypt(string folder, Guid profile, Guid record, bool usePassword)
    {
        var file = RecordPath(folder, record);
        if (!ManagedStorage.ExistsRegular(file)) throw OriginalRequired();
        using var input = File.OpenRead(file);
        if (input.Length is <= 28 or > 28 + KdbxLimits.KeyFileBytes) throw new InvalidDataException();
        var encrypted = new byte[(int)input.Length];
        input.ReadExactly(encrypted);
        var key = credentials.Read(profile, record) ?? throw OriginalRequired();
        var plaintext = new byte[encrypted.Length - 28];
        try
        {
            if (key.Length != 32) throw new InvalidDataException();
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(encrypted.AsSpan(0, 12), encrypted.AsSpan(28), encrypted.AsSpan(12, 16), plaintext,
                Binding(profile, record, usePassword));
            return plaintext;
        }
        catch { CryptographicOperations.ZeroMemory(plaintext); throw; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private string GetFolder(Guid profile) => ManagedStorage.Child(root(), profile);
    private static string RecordPath(string folder, Guid id) => Path.Combine(folder, id.ToString("N") + ".key");
    private static string StatePath(string folder) => Path.Combine(folder, "association.json");
    private static byte[] Binding(Guid profile, Guid record, bool usePassword) =>
        Encoding.UTF8.GetBytes($"SpartaVault080/ManagedKey/AES256GCM/v1/{profile:N}/{record:N}/{(usePassword ? 1 : 0)}");

    private static FileStream Lock(string folder)
    {
        var file = Path.Combine(folder, "operation.lock");
        ManagedStorage.ExistsRegular(file);
        try { return new FileStream(file, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None); }
        catch (IOException error) when ((error.HResult & 0xffff) is 32 or 33)
        {
            throw new PilotFailure("managed_key_busy", "Another authentication operation is in progress for this vault.");
        }
    }

    private static State Read(string folder)
    {
        var path = StatePath(folder);
        if (!ManagedStorage.ExistsRegular(path)) return new(1, null, 0, false, false, true, []);
        var state = VerifiedBaseline.ReadRecord<State>(path);
        if (state is null || state.Version != 1 || state.Active == Guid.Empty || state.Failures is < 0 or > 2 ||
            state.Cleanup is null || state.Cleanup.Length > 64 || state.Cleanup.Contains(Guid.Empty) ||
            (state.Active is Guid id ? state.RequireOriginal || state.Cleanup.Contains(id) : state.AttemptInProgress || state.Failures != 0))
            throw new InvalidDataException("Managed key association is invalid.");
        return state;
    }

    private static void Write(string folder, State state) => VerifiedBaseline.WriteRecord(StatePath(folder), state);
    private static PilotFailure OriginalRequired() => new("managed_key_original_required",
        "The managed key cannot be used. Select your original key file to unlock.");

    /// <summary>The stored state of a protected key-file copy, including the failed attempts so far.</summary>
    private sealed record State(int Version, Guid? Active, int Failures, bool AttemptInProgress,
        bool RequireOriginal, bool UsesPassword, Guid[] Cleanup);
}
