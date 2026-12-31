# Sparta Vault

**Your secrets. Your infrastructure. Your control.**

**The main goal of this project is to give you full control of your passwords, instead of relying on a third-party company to keep them.** You decide where
your vault is stored, who can open it and when it is backed up.

## ⬇ Download Sparta Vault 1.2.0 for Windows 11

**[Download the setup program](https://github.com/SpartaVault-n3/SpartaVault/releases/download/V1.2.0/SpartaVault-1.2.0-win-x64-Setup.exe)** (145 MB, free, Public Preview)

[Release notes and all files](https://github.com/SpartaVault-n3/SpartaVault/releases/tag/V1.2.0) · [Check your download](docs/FAQ.md#why-does-windows-warn-me-about-the-setup-file-and-how-do-i-check-my-download)

The setup file is not code-signed yet, so Windows may show a warning. Check the file before you start it.

## About Sparta Vault

Sparta Vault is a password manager for Windows 11. Your passwords stay in one encrypted file that you keep: on your computer, in a
folder that OneDrive, Google Drive, Dropbox or a similar service synchronizes, on a network drive, or on your own WebDAV server. There is no Sparta
account and no Sparta cloud.

**Status: Public Preview.** Version 1.2.0 is the first public version. Please tell us what does not work.

![The main window with a vault open](docs/images/04-workspace.png)

## What you can do

- Keep logins, notes, one-time passwords (TOTP), attachments and your own fields in an encrypted KDBX 4 vault.
- Generate passwords and passphrases, and see which ones are reused, short or expired.
- Find entries by search, tags, groups, Favorites and an Archive.
- Use the same vault on several computers through your own WebDAV server, with an encrypted copy for offline use.
- Or keep the vault in a folder of OneDrive, Google Drive, Dropbox or iCloud Drive: the service copies the encrypted file to your other
  computers. [How it works](docs/FAQ.md#can-i-keep-my-vault-in-onedrive-google-drive-or-dropbox)
- Or keep the vault on a network drive, for example a shared folder on another computer or on a NAS.
  [How it works](docs/FAQ.md#can-i-keep-my-vault-on-a-network-drive-or-a-nas)
- Go back to an earlier version of an entry or of the whole vault.
- Bring entries in from 1Password or a CSV file, and take them out again whenever you want.

## Before you start

> **Nobody can recover a lost master password or a lost key file.** Not the project, not anyone else. Write the master password down,
> keep a copy of the key file, and store both in a safe place away from the computer.

## Get it

You need 64-bit Windows 11. Version 1.2.0 is free. Download the setup program only from the
[releases page](https://github.com/SpartaVault-n3/SpartaVault/releases) of this repository.

**The setup file is not code-signed at present.** Windows may warn about an unknown publisher or show a SmartScreen message. Before you start the
file, compare its SHA-256 checksum with the one in the release notes: [how to check your download](docs/FAQ.md#why-does-windows-warn-me-about-the-setup-file-and-how-do-i-check-my-download).
Do not turn off any protection of Windows.

**Sparta Vault does not look for updates and cannot tell you about a security correction.** Choose **Watch > Custom > Releases** at the top of this
page, and GitHub sends you a message.

## Help

- [User guide](docs/USER-GUIDE.md) and [frequently asked questions](docs/FAQ.md)
- [Discussions](https://github.com/SpartaVault-n3/SpartaVault/discussions) for questions and ideas
- [Support](SUPPORT.md): voluntary, by the community, without a promised answer
- [Security problems](SECURITY.md): please report them in private
- [What changed in each version](CHANGELOG.md)

## Works with other apps

Vaults use the open KDBX 4 format. Exchange of vaults was tested with
[KeePassXC 2.8.0](https://github.com/keepassxreboot/keepassxc/releases/tag/2.8.0) and
[KeePass 2.62](https://keepass.info/news/n261104_2.62.html) ([source code](https://sourceforge.net/projects/keepass/)). Strongbox was used
regularly for several weeks, but not tested extensively. Other KDBX apps may work but were not tested with this version.

**iPhone, iPad and Mac:** in the opinion of this project, Strongbox is a great option there. Get it from the
[Apple App Store](https://apps.apple.com/app/strongbox-password-safe/id897283731), or see its [project page](https://github.com/strongbox-password-safe/Strongbox).

Sparta Vault is an independent project. It is not affiliated with or endorsed by KeePass, KeePassXC,
Strongbox or any other project or company named here.

## Developed with the help of AI

Sparta Vault was developed with substantial assistance from OpenAI ChatGPT, OpenAI Codex, Anthropic Claude and Claude Code. Its creator
serves as product owner, system architect and active contributor, reviews AI-generated code and approves each release. Neither company sponsors,
endorses, audits or supports it. **The program itself uses no AI service.** [Read more](AI-DEVELOPMENT.md)

## Acknowledgements

Sparta Vault builds on the work of others. Thank you to:

- **[KeePass](https://keepass.info/)**, Dominik Reichl and contributors: for the KDBX file format and its public description.
- **[KeePassXC](https://github.com/keepassxreboot/keepassxc)** and its team: for an excellent independent app to test our vaults with.
- **[Strongbox](https://github.com/strongbox-password-safe/Strongbox)** and **[KeePassium](https://github.com/keepassium/KeePassium)**: for showing how
  good KDBX apps can be on Apple devices.
- **[Bouncy Castle](https://www.bouncycastle.org/)**: for the C# cryptography library that provides Argon2, ChaCha20 and Salsa20 in Sparta Vault.
- **[Electronic Frontier Foundation](https://www.eff.org/dice)** and Joseph Bonneau: for the word list behind our passphrases.
- **Microsoft and the .NET community**: for [.NET](https://github.com/dotnet/runtime) and the
  [Windows App SDK with WinUI](https://github.com/microsoft/WindowsAppSDK).

Only Bouncy Castle, the word list and the Microsoft components are part of the program. Versions and licenses are in the
[third-party notices](THIRD-PARTY-NOTICES.md).

## Source code, license and policies

Copyright © 2026 Sparta Vault Project. Free software under the [GNU General Public License](COPYING), version 3 or, at your option, any later
version, with an [additional permission](LICENSE-EXCEPTION.md) for the Microsoft components it uses. The source of each published release is in [`source/`](source/).

Provided as is, without warranty, to the maximum extent permitted by applicable law: see the [Legal Notice](LEGAL-NOTICE.md). Further reading:
[Privacy Policy](PRIVACY.md), [third-party notices](THIRD-PARTY-NOTICES.md). Code contributions are [not accepted yet](CONTRIBUTING.md); ideas and
reports are welcome.
