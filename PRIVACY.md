# Sparta Vault: Privacy Policy

**Applies to:** Sparta Vault for Windows, version 1.2.0. **Effective date:** December 31, 2026. **Publisher:** Sparta Vault Project

## In short

- We do not receive your vaults, passwords or any usage data. Sparta Vault has no account, no advertising, no analytics and no automatic
  error reports.
- It connects to the internet in two cases only: to a WebDAV server that **you** set up, and to websites for their icons if **you** turn
  that on.
- What it stores is on your computer, under your Windows account, and stays until you delete it.
- Your vault is never sent to an artificial intelligence service.

## When Sparta Vault uses the network

**Your WebDAV server.** If you set one up, Sparta Vault sends it your server user name and password and the encrypted vault file, over
HTTPS. The operator of the server can see your network address, when you connect, and the name and size of the file, but not its contents.
If a company runs the server for you, its privacy rules apply.

**Website icons (off unless you turn them on).** When you save an entry with a website, Sparta Vault asks that website for its small
picture (`https://website/favicon.ico`). **The website and network operators on the way can see that a computer at your network address
asked for it.** This can reveal which sites you have entries for. Nothing from the entry is sent except the name of the website in the
address: no page, user name or password. No icon service of another company is used.

**Pages you open.** "Open website" and the Help menu open an address in your web browser. The browser and the website then follow their
own rules. Help addresses carry no information about you, your computer or your vault.

**A cloud-synced folder.** If you keep a vault in a folder of OneDrive, Google Drive, Dropbox or iCloud Drive, that app copies the
encrypted file. Its provider's rules apply.

**Looking for a new version.** The program does not do this by itself. **Help > Check for Updates** opens the release page in your browser.

**Windows and Microsoft components.** Windows has its own diagnostic settings, which Sparta Vault does not control. The program includes Microsoft's
Windows App SDK, whose license says that it may collect information and send it to Microsoft. Sparta Vault uses none of its functions for collecting
data. [Microsoft's privacy statement](https://privacy.microsoft.com/) applies.

## Artificial intelligence

AI tools helped to develop Sparta Vault. That does not mean that your data goes to them: the program contains no function that contacts an AI
service, and needs no account with one. See [AI-DEVELOPMENT.md](AI-DEVELOPMENT.md).

## What is stored on your computer

| What | Contents |
| --- | --- |
| Vault files | Your entries, encrypted |
| Local copies and recovery copies | Encrypted copies of the vault |
| Settings | Your preferences, and a list of vaults: names, folders, server addresses, server user names, key file location, times of opening, saving and synchronizing. **This file is plain text.** It also notes the version whose welcome screen you closed |
| Server password, if you choose to store it | Protected by Windows for your account |
| Windows Hello and key file copy, if you turn them on | Data protected by Windows for your account and, for Windows Hello, by the security chip |
| Recently viewed | Identifiers of entries, when and how often you used them. No titles |
| Website icons, if turned on | Small pictures, for up to 14 days, and in the vault |
| Diagnostic log | Technical steps, times, sizes and error codes. No passwords, entry titles, website addresses or server names. Kept for 7 days unless you change it |
| Setup's note, in the program folder | Version, date of installation, and that you accepted Microsoft's terms: date, setup version and a checksum of the texts. Never sent |
| Setup log | Steps of the installation, with folder names, in your temporary folder |

**Clipboard.** When you copy a password, other programs on your computer can read it until it is cleared (after 20 seconds unless you
change it). Sparta Vault asks Windows to keep it out of the clipboard history and the cloud clipboard.

**Files you export.** CSV files, and attachments you save, are not encrypted. Delete them after use.

## Community support

If you contact the project through GitHub, we receive what you choose to write there: your GitHub name, your message, and pictures or files you add.
We use it only to answer, to correct problems and to improve the program.

**Issues and discussions are public**, and GitHub keeps them under [its own privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).
Never post a vault, a password, a key file, a one-time password secret or a server sign-in.

We sell nothing and pass nothing on.

## Your choices

- Turn website icons off in **Settings > Appearance**.
- Clear the log or change how long it is kept in **Settings > Diagnostics**.
- Remove a stored server password or Windows Hello in the vault's settings.
- To remove everything: uninstall the program, then delete `%LOCALAPPDATA%\SpartaVault080` and entries that begin with `SpartaVault080` in
  Windows Credential Manager. **Keep your vault files and key files**, and note that vaults and local copies can be in that folder.

## Retention and your rights

There are no accounts, and we do not receive your vaults, so we normally hold only what you posted on GitHub. You can edit or delete your own posts there,
and you can ask us to correct or remove them, as far as the law that applies to you provides. A private security report is kept only as long as it
is needed to correct the problem and to keep a record of it, or as long as the law requires.

## Privacy contact

Open an issue in the official repository: <https://github.com/SpartaVault-n3/SpartaVault/issues>

**Issues are public.** Say only that you have a privacy request, and link to the post it concerns. Do not include personal information.

## Children and changes

Sparta Vault is not directed at children. If this policy changes, the new version is published in the official repository with its date.
