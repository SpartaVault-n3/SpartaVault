namespace SpartaVault;

/// <summary>
/// 1.2.0 WP3, WP9: every address the application itself opens. Fixed https addresses only: none is built from a vault, a server or user
/// data, and none carries a version, a device name or diagnostics. build/Test-HelpLinks.ps1 reads this file and checks each one.
/// </summary>
internal static class HelpLinks
{
    internal const string Project = "https://github.com/SpartaVault-n3/SpartaVault";
    internal const string UserManual = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/docs/USER-GUIDE.md";
    internal const string Faq = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/docs/FAQ.md";
    internal const string Discussions = "https://github.com/SpartaVault-n3/SpartaVault/discussions";
    internal const string ReportBug = "https://github.com/SpartaVault-n3/SpartaVault/issues/new?template=bug_report.yml";
    internal const string SuggestFeature = "https://github.com/SpartaVault-n3/SpartaVault/issues/new?template=feature_request.yml";
    // GitHub private vulnerability reporting; the policy page names the private channel.
    internal const string ReportSecurity = "https://github.com/SpartaVault-n3/SpartaVault/security/policy";
    internal const string Releases = "https://github.com/SpartaVault-n3/SpartaVault/releases";
    internal const string WhatsNew = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/CHANGELOG.md";
    internal const string SourceCode = "https://github.com/SpartaVault-n3/SpartaVault/tree/main/source";
    internal const string Privacy = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/PRIVACY.md";
    internal const string LegalNotice = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/LEGAL-NOTICE.md";
    internal const string AiDevelopment = "https://github.com/SpartaVault-n3/SpartaVault/blob/main/AI-DEVELOPMENT.md";

    internal const string KeePass = "https://keepass.info/";
    internal const string KeePassXC = "https://github.com/keepassxreboot/keepassxc";
    internal const string Strongbox = "https://github.com/strongbox-password-safe/Strongbox";
    internal const string KeePassium = "https://github.com/keepassium/KeePassium";
    internal const string BouncyCastle = "https://www.bouncycastle.org/";

    internal const string Welcome = "Welcome and What's New", Licenses = "Licenses and Acknowledgements", About = "About Sparta Vault";

    /// <summary>The Help menu, in order. Null is a separator; an entry without an address opens inside the application.</summary>
    internal static readonly (string Label, string Glyph, string? Address)?[] Menu =
    [
        ("User Manual", "\uE82D", UserManual), ("Frequently Asked Questions", "\uE9CE", Faq), ("Ask a Question", "\uE8F2", Discussions),
        null,
        ("Report a Bug", "\uEBE8", ReportBug), ("Suggest a Feature", "\uEA80", SuggestFeature), ("Report a Security Vulnerability", "\uE83D", ReportSecurity),
        null,
        (Welcome, "\uE789", null), ("Check for Updates", "\uE896", Releases),
        null,
        ("Privacy Policy", "\uE72E", Privacy), ("Legal Notice", "\uE8A5", LegalNotice), (Licenses, "\uE8D4", null),
        null,
        (About, "\uE946", null)
    ];
}
