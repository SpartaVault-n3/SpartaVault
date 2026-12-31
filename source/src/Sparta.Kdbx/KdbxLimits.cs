namespace Sparta.Kdbx;

/// <summary>Hard limits on file, header, payload, key-file and KDF sizes, so hostile files cannot exhaust memory or time.</summary>
internal static class KdbxLimits
{
    internal const int FileBytes = 64 * 1024 * 1024;
    internal const int PayloadBytes = 96 * 1024 * 1024;
    internal const int HeaderBytes = 1024 * 1024;
    internal const int KeyFileBytes = 1024 * 1024;
    internal const int BlockBytes = 4 * 1024 * 1024;
    internal const int MaxDepth = 96;
    internal const int MaxObjects = 100_000;
    internal const int MaxXmlElements = 12 * MaxObjects;
}

/// <summary>Wrong credentials, or a header or block that fails authentication.</summary>
public sealed class KdbxAuthenticationException() : Exception("Incorrect vault credentials or unauthenticated header.");

/// <summary>A file that is authentic but uses an unsupported format or setting.</summary>
public sealed class KdbxCompatibilityException(string message) : Exception(message);
