namespace SpartaVault;

// KDBX sets no length limit on any field: values are XML text inside the encrypted payload, which Sparta.Kdbx bounds as a
// whole (64 MiB file, 96 MiB payload, 100,000 objects). These limits keep what the editor accepts well inside that and
// inside what other KeePass clients handle comfortably. A value already in a vault is never truncated or refused: its
// own length is allowed when it is longer than the limit. Input is checked on save, not cut off while typing or pasting.
public sealed partial class MainWindow
{
    internal const int MasterPasswordLimit = 16_384; // Sparta.Kdbx refuses longer master passwords.
    private const int TitleLimit = 1_024, UserNameLimit = 1_024, PasswordLimit = 4_096, WebsiteLimit = 4_096, TagsLimit = 1_024,
        NotesLimit = 1_000_000, CustomValueLimit = 4_096;

    private static string? FieldTooLong(params (string Value, string? Original, int Limit, string Label)[] fields)
    {
        foreach (var (value, original, limit, label) in fields)
            if (value.Length > Math.Max(limit, original?.Length ?? 0))
                return $"{label} is {value.Length:N0} characters long. Sparta accepts at most {limit:N0}.";
        return null;
    }
}
