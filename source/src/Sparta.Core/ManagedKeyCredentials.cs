using System.Runtime.InteropServices;

namespace Sparta.Core;

/// <summary>
/// Stores small key secrets per profile outside the vault folder. Implemented by WindowsManagedKeyCredentials; tests
/// substitute an in-memory store.
/// </summary>
internal interface IManagedKeyCredentials
{
    void Write(Guid profile, Guid record, byte[] key);
    byte[]? Read(Guid profile, Guid record);
    void Delete(Guid profile, Guid record);
}

/// <summary>Windows Credential Manager store (CurrentUser, DPAPI-protected) for managed key-file copies and local envelope keys.</summary>
internal sealed class WindowsManagedKeyCredentials(bool vaultEnvelope = false) : IManagedKeyCredentials
{
    private const uint Generic = 1;
    private const uint LocalMachine = 2;
    private const int NotFound = 1168;

    private string Target(Guid profile, Guid record) =>
        $"SpartaVault080:{(vaultEnvelope ? "LocalVaultEnvelope" : "ManagedKey")}:v1:{profile:N}:{record:N}";

    public void Write(Guid profile, Guid record, byte[] key)
    {
        var target = Target(profile, record);
        // Only the synthetic workflow check observes creation; it records the target before a new credential exists.
        if (ManagedResourceCreation.Observed && !Exists(target))
            ManagedResourceCreation.BeforeCreate(ManagedResourceKind.Credential, target);
        var pin = GCHandle.Alloc(key, GCHandleType.Pinned);
        try
        {
            var credential = new Credential
            {
                Type = Generic, TargetName = target, CredentialBlobSize = checked((uint)key.Length),
                CredentialBlob = pin.AddrOfPinnedObject(), Persist = LocalMachine
            };
            if (!CredWrite(ref credential, 0)) throw Unavailable();
        }
        finally { pin.Free(); }
    }

    public byte[]? Read(Guid profile, Guid record)
    {
        if (!CredRead(Target(profile, record), Generic, 0, out var pointer))
        {
            if (Marshal.GetLastPInvokeError() == NotFound) return null;
            throw Unavailable();
        }

        Credential value = default;
        try
        {
            value = Marshal.PtrToStructure<Credential>(pointer);
            if (value.Type != Generic || value.Persist != LocalMachine || value.TargetName != Target(profile, record) ||
                value.CredentialBlobSize != 32 || value.CredentialBlob == IntPtr.Zero)
                throw Unavailable();
            var key = new byte[32];
            Marshal.Copy(value.CredentialBlob, key, 0, key.Length);
            return key;
        }
        finally
        {
            if (value.CredentialBlob != IntPtr.Zero)
                for (var index = 0U; index < value.CredentialBlobSize; index++)
                    Marshal.WriteByte(value.CredentialBlob, checked((int)index), 0);
            CredFree(pointer);
        }
    }

    /// <summary>Whether a credential with this target exists. The secret is cleared and freed without being copied.</summary>
    internal static bool Exists(string target)
    {
        if (!CredRead(target, Generic, 0, out var pointer))
        {
            if (Marshal.GetLastPInvokeError() == NotFound) return false;
            throw Unavailable();
        }
        try
        {
            var value = Marshal.PtrToStructure<Credential>(pointer);
            if (value.CredentialBlob != IntPtr.Zero)
                for (var index = 0U; index < value.CredentialBlobSize; index++)
                    Marshal.WriteByte(value.CredentialBlob, checked((int)index), 0);
        }
        finally { CredFree(pointer); }
        return true;
    }

    public void Delete(Guid profile, Guid record)
    {
        if (!CredDelete(Target(profile, record), Generic, 0) && Marshal.GetLastPInvokeError() != NotFound)
            throw Unavailable();
    }

    private static PilotFailure Unavailable() => new("managed_credential_unavailable",
        "Windows Credential Manager is unavailable. Select your original key file to unlock.");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public uint Flags;
        public uint Type;
        public string? TargetName;
        public string? Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredWrite(ref Credential credential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void CredFree(IntPtr credential);
}
