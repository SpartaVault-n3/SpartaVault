using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.1.8): the texts for the Open Vault session options (read-only, local copy only).
public sealed partial class MainWindow
{
    private static string SessionRestrictionTitle(SessionRestrictions restrictions) => restrictions switch
    {
        { ReadOnly: true, LocalOnly: true } => "Opened read-only from the local copy",
        { ReadOnly: true } => "Opened read-only",
        _ => "Opened from the local copy only"
    };

    private static string SessionRestrictionMessage(SessionRestrictions restrictions, bool webDav)
    {
        var parts = new List<string>();
        if (restrictions.ReadOnly)
            parts.Add("Viewing, searching, copying and one-time passwords work as usual. Changes, imports, settings of this vault and " +
                (webDav ? "synchronization with WebDAV" : "saves") + " are off. This is a Sparta setting for this session only: the vault file " +
                "is not marked read-only, and other apps or devices can still change it.");
        if (restrictions.LocalOnly)
            parts.Add(webDav
                ? "Sparta makes no connection to the WebDAV server" + (restrictions.ReadOnly ? "." : ": changes are saved in the encrypted local copy and synchronize the next time you open the vault normally.")
                : "This vault is a file on this computer, so it opens as usual.");
        parts.Add("Lock the vault and open it again without these options to return to normal.");
        return string.Join(" ", parts);
    }
}
