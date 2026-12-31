# Third-party notices and acknowledgements

The complete license texts are installed with the program, in the folder `licenses`, and can be read without a connection:
**☰ > Help > Licenses and Acknowledgements**.

## Included in the program

| Component | Version | License | Text in `licenses` |
| --- | --- | --- | --- |
| Microsoft .NET runtime | 10.0.16 | MIT, with notices for the parts of others | `Microsoft.NETCore.App.Runtime.win-x64-…` |
| Microsoft Windows App SDK and WinUI | 2.7.0 | Microsoft Software License Terms, Windows App SDK | `Microsoft.WindowsAppSDK.…` |
| Microsoft Windows SDK projection (`Microsoft.Windows.SDK.NET.dll`, `WinRT.Runtime.dll`) | 10.0.26100.57 | Microsoft Software License Terms, Windows SDK | `Microsoft.Windows.SDK.NET.Ref-…` |
| Microsoft WebView2 libraries (delivered with WinUI, not used) | 1.0.3719.77 | BSD style | `Microsoft.Web.WebView2-…` |
| Microsoft ProtectedData | 10.0.16 | MIT | `System.Security.Cryptography.ProtectedData-…` and the .NET license |
| [Bouncy Castle](https://www.bouncycastle.org/) for C#: Argon2, ChaCha20 and Salsa20 | 2.7.0 | Bouncy Castle Licence (MIT style) | `BouncyCastle.Cryptography-…` |
| [EFF large word list](https://www.eff.org/dice), Electronic Frontier Foundation (Joseph Bonneau): words for passphrases, without four hyphenated words | July 18, 2016 | Creative Commons Attribution | – |

**Microsoft Windows components.** The Windows App SDK and Windows SDK components are proprietary software of Microsoft. They are distributed with
Sparta Vault in unchanged form, under Microsoft's terms, and are not covered by Sparta Vault's own license.

The setup program contains the same .NET runtime. Tools used only to build the program are listed in its bill of materials (`sbom.cdx.json`).

## Thank you

These projects are not part of Sparta Vault. It owes them a lot.

| Project | For |
| --- | --- |
| [KeePass](https://keepass.info/) | The KDBX file format and its public description |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | An independent app to test vaults with |
| [Strongbox](https://github.com/strongbox-password-safe/Strongbox) and [KeePassium](https://github.com/keepassium/KeePassium) | Good examples of KDBX apps |

Sparta Vault is independent. It is not affiliated with or endorsed by any of these projects or companies. Their names belong to their owners.
