using System.Runtime.InteropServices.WindowsRuntime;
using Sparta.Core;
using Windows.Security.Credentials;
using Windows.Security.Cryptography.Core;

namespace SpartaVault;

/// <summary>
/// 1.1 D1: Windows Hello keys through KeyCredentialManager (no dependency beyond the Windows SDK projection). Returns the
/// raw attestation for Core to verify (HelloAttestation); Windows' own status is necessary but not sufficient. Deletion
/// failures are never suppressed, and deletion is confirmed only by a definite NotFound.
/// </summary>
internal sealed class WindowsHelloKeys : IHelloKeyProvider
{
    public async Task<bool> IsAvailableAsync()
    {
        try { return await KeyCredentialManager.IsSupportedAsync(); }
        catch (Exception error) when (error is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { return false; }
    }

    public async Task<HelloKeyCreation> CreateAsync(string name)
    {
        var creation = await KeyCredentialManager.RequestCreateAsync(name, KeyCredentialCreationOption.ReplaceExisting);
        if (creation.Status is KeyCredentialStatus.UserCanceled or KeyCredentialStatus.UserPrefersPassword)
            throw new VaultOperationException("hello_cancelled", "Windows Hello was cancelled. Windows Hello unlock is still off.");
        if (creation.Status != KeyCredentialStatus.Success)
            throw Unavailable(creation.Status);
        var attestation = await creation.Credential.GetAttestationAsync();
        if (attestation.Status != KeyCredentialAttestationStatus.Success ||
            attestation.AttestationBuffer is not { Length: > 0 } || attestation.CertificateChainBuffer is not { Length: > 0 })
        {
            // Core deletes and confirms through its revocation journal; this error says why.
            throw attestation.Status == KeyCredentialAttestationStatus.TemporaryFailure
                ? new VaultOperationException("hello_attestation_unavailable",
                    "Windows could not confirm right now that the Windows Hello key is protected by this computer's TPM. Try again later.")
                : new VaultOperationException("hello_not_hardware_backed",
                    "Windows Hello on this computer does not keep its key in a TPM, so Sparta does not offer Windows Hello unlock here.");
        }
        return new(creation.Credential.RetrievePublicKey(CryptographicPublicKeyBlobType.X509SubjectPublicKeyInfo).ToArray(),
            attestation.AttestationBuffer.ToArray(), attestation.CertificateChainBuffer.ToArray());
    }

    public async Task<byte[]?> SignAsync(string name, byte[] data)
    {
        var opened = await KeyCredentialManager.OpenAsync(name);
        if (opened.Status == KeyCredentialStatus.NotFound)
            throw new VaultOperationException("hello_key_missing", "The Windows Hello key no longer exists.");
        if (opened.Status != KeyCredentialStatus.Success) throw Unavailable(opened.Status);
        var signed = await opened.Credential.RequestSignAsync(data.AsBuffer());
        return signed.Status switch
        {
            KeyCredentialStatus.Success => signed.Result.ToArray(),
            KeyCredentialStatus.UserCanceled or KeyCredentialStatus.UserPrefersPassword => null,
            KeyCredentialStatus.NotFound => throw new VaultOperationException("hello_key_missing", "The Windows Hello key no longer exists."),
            _ => throw Unavailable(signed.Status)
        };
    }

    public async Task DeleteAsync(string name)
    {
        // A key that does not exist needs no deletion; any other state is deleted, and any failure propagates.
        if ((await KeyCredentialManager.OpenAsync(name)).Status == KeyCredentialStatus.NotFound) return;
        await KeyCredentialManager.DeleteAsync(name);
    }

    public async Task<bool> ExistsAsync(string name) =>
        (await KeyCredentialManager.OpenAsync(name)).Status != KeyCredentialStatus.NotFound;

    private static VaultOperationException Unavailable(KeyCredentialStatus status) => new("hello_unavailable", status switch
    {
        KeyCredentialStatus.SecurityDeviceLocked => "The security device is locked after too many attempts. Unlock with your master password and key file.",
        KeyCredentialStatus.CredentialAlreadyExists => "Windows Hello reported a conflicting key. Turn Windows Hello unlock off and on again.",
        _ => "Windows Hello is not available right now. Unlock with your master password and key file."
    });
}
