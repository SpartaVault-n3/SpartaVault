# Frequently asked questions

**Contents:** [About the project](#about-the-project) · [Your passwords](#your-passwords) · [Devices and other apps](#devices-and-other-apps) ·
[Only for WebDAV](#only-for-vaults-on-a-webdav-server) · [Installing and updating](#installing-and-updating) · [Help and safety](#help-and-safety)

## About the project

### Is Sparta Vault free?

Version 1.2.0 is free, without advertising and without paid parts.

### What does "Public Preview" mean?

Version 1.2.0 is the first version for everybody. Before, only a small group used it. It has been tested, but you may find faults that we have not. Keep
independent encrypted backups, and [tell us](../SUPPORT.md) what does not work.

### Is Sparta Vault open source?

Yes. Its license is the [GNU General Public License](../COPYING), version 3 or later, with an [additional permission](../LICENSE-EXCEPTION.md) for the
Microsoft components it uses. Those components are Microsoft's own and not open source. The source of each release is in [`source/`](../source/).

### Was Sparta Vault developed using AI?

Yes, with substantial help from OpenAI ChatGPT, OpenAI Codex, Anthropic Claude and Claude Code. Its creator leads the
design, developed several early modules with AI assistance, reviews AI-generated code and approves each release.
Tests and reviews reduce mistakes but cannot exclude them. Neither company sponsors, endorses or supports Sparta Vault.
[Read more](../AI-DEVELOPMENT.md)

### Is Sparta Vault part of KeePass?

No. It uses the same open file format and is an independent project.

## Your passwords

### Where are my passwords stored?

In the vault file, in the place you chose: your computer, a cloud folder, a network drive or your own WebDAV server. We never receive it. For a vault on a WebDAV server, an
encrypted copy is also on your computer.

### Does Sparta Vault send my passwords to OpenAI or Anthropic?

No. AI tools helped to write the program. The program itself uses no AI service and needs no AI account.

### Do I need a user account?

No. There is no Sparta account.

### Can the developer access my vault?

No. We have neither your vault nor your master password, and the program has no hidden way in.

### What happens if I lose my master password or key file?

Nobody can open the vault without them, and neither can we. Look for a written copy, or for an older backup whose password you remember. If the vault needs
both, losing one is enough to lose the vault.

### Can I use Windows Hello instead of the master password?

For daily use on this computer, yes. You still need the master password on another computer and after a repair or a reset.
To turn it on, unlock the vault and open **Settings > Current vault > Authentication**. **Current vault** is in Settings only while a vault is unlocked: the
[user guide](USER-GUIDE.md#current-vault) explains it.

### How do I back up and recover my vault?

Use **☰ > Export > Encrypted KDBX** regularly and keep the copy in another place. To recover, copy the file to your computer and select **Add Existing
Vault**. For a small mistake, look first at the entry's history, the Recycle bin and the **Recovery Center**. The
[user guide](USER-GUIDE.md#12-back-up-your-vault) has the steps.

### What is the difference between Archive and Recycle Bin?

The Archive keeps entries that you still want but rarely need. The Recycle bin holds deleted entries until you empty it.

## Devices and other apps

### Can Sparta Vault work without internet access?

Yes. The program uses a connection only for a WebDAV server you set up and, if you turn them on, for website icons. Windows itself has connections of its
own, for example to check new program files. The [privacy policy](../PRIVACY.md) lists the details. A vault on a network drive needs the connection to
that drive, but not the internet.

### Where can I keep my vault, and does it synchronize?

| Your vault is | Who copies it to other computers | Does Sparta Vault synchronize it? |
| --- | --- | --- |
| On this computer only | Nobody | No |
| In a folder of OneDrive, Google Drive, Dropbox, iCloud Drive or a similar service | That service's own app | No. For Sparta Vault it is an ordinary file |
| On a network drive, such as a shared folder on another computer or a NAS | Nobody: every computer opens the same file | No. For Sparta Vault it is an ordinary file |
| On your own WebDAV server | Sparta Vault | **Yes** |

Everything about **Synchronize**, synchronization errors and choosing between two versions is only for a vault on a WebDAV server. It has
[its own section](#only-for-vaults-on-a-webdav-server).

### Can I keep my vault in OneDrive, Google Drive or Dropbox?

Yes. Create the vault in a folder on your computer that the service's app manages, or put an existing `.kdbx` file there and open it with **Add Existing
Vault**. Sparta Vault does not connect to the service and does not need your sign-in. The service's app copies the file, which is encrypted.

- **Keep the file on the computer.** In the service's app, choose to keep it available offline.
- **Use one computer at a time.** Save, lock the vault, and wait until the service's app has finished before you open it on another computer. You see the
  other computer's changes when you unlock the vault.
- **If the file was changed on another computer while your vault was open,** Sparta Vault does not overwrite it, and **the change you were saving is not
  kept.** Lock and unlock the vault, then make that change again.
- **Do not keep the key file in the same service**, and still make [independent backups](USER-GUIDE.md#12-back-up-your-vault).

We have not tested every service and its app.

### Can I keep my vault on a network drive or a NAS?

Yes. Use a folder that Windows can open, either with a drive letter (`Z:\Vaults`) or as a network path (`\\server\share\Vaults`). When you create a vault,
choose **This computer** and then that folder. For a `.kdbx` file that is already there, use **Add Existing Vault**. Windows makes the connection and
signs in to the network drive; Sparta Vault does not ask for that password.

- **There is no offline copy.** Without a connection to the network drive, you cannot open or save the vault. If you need that, use a
  [WebDAV server](#only-for-vaults-on-a-webdav-server), which many NAS devices also offer.
- **Use one computer at a time.** Save and lock the vault before you open it on another computer.
- **If the file was changed on another computer while your vault was open,** Sparta Vault does not overwrite it, and **the change you were saving is not
  kept.** Lock and unlock the vault, then make that change again.
- **Do not keep the key file on the same network drive**, and still make [independent backups](USER-GUIDE.md#12-back-up-your-vault).

We have not tested every NAS and server.

### Can I share vaults with my family?

Yes. Everybody needs the same master password and key file. There are no separate permissions for each person: who can open the vault can read and change
everything in it. A good way is one vault for the family and one for each person.

If several people change the vault, keep it on a [WebDAV server](#only-for-vaults-on-a-webdav-server), where Sparta Vault combines the changes. In a shared
cloud folder or on a network drive, only one person at a time should have it open.

### I have an iPhone, iPad or Mac. Which app can I use there?

Sparta Vault is only for Windows 11. In the opinion of this project, **Strongbox is a great option for iPhone, iPad and Mac.** It opens the same KDBX vaults.

- [Strongbox in the Apple App Store](https://apps.apple.com/app/strongbox-password-safe/id897283731)
- [Strongbox on GitHub](https://github.com/strongbox-password-safe/Strongbox)

We have used Strongbox and Sparta Vault together regularly for several weeks, but have not tested the combination extensively. Strongbox is an independent
product with its own terms and prices. The two projects are not connected.

### Can I use KeePassXC, KeePass or another app with the same vault?

Vaults use the open KDBX 4 format. We tested the exchange of vaults with KeePassXC 2.8.0 and KeePass 2.62 on Windows. Other KDBX apps may work, but were not
tested. Do not have the same vault open for changes in two apps at the same time.

### Can I migrate from 1Password or Apple Passwords?

Yes. Sparta Vault reads 1Password's `.1pux` file and CSV files from Apple Passwords and several other apps. The
[user guide](USER-GUIDE.md#10-bring-entries-in) has the steps. Delete the exported file afterwards: it is not protected.

### Does it work on a phone, a Mac or Windows 10?

No, only on 64-bit Windows 11. For Apple devices, see [which app you can use there](#i-have-an-iphone-ipad-or-mac-which-app-can-i-use-there). On other
systems, another KDBX app may be able to open the same file.

### Can it fill in passwords in my browser?

No. Copy them, or open the website from the entry.

### Does it support passkeys?

It keeps passkey data that is already in a vault, but cannot sign in with a passkey.

## Only for vaults on a WebDAV server

If your vault is only on your computer, in a cloud folder or on a network drive, you can skip this section.

### When does Sparta Vault synchronize?

After you save, about once a minute while the vault is open, and when you select **Synchronize**. Without a connection you continue with the encrypted copy
on your computer, and your changes are sent later.

### What happens if synchronization fails?

Your changes are already saved, encrypted, on your computer. Sparta Vault tries again, or you select **Synchronize**.

### What happens if two computers change the vault?

If they changed different entries, both changes are kept. If they changed the same entry, Sparta Vault asks you which version to keep. The
[user guide](USER-GUIDE.md#9-use-a-vault-on-several-computers) has the details.

## Installing and updating

### Why does Windows warn me about the setup file, and how do I check my download?

The setup file is not code-signed at present. Windows therefore cannot name its publisher, and may warn about an unknown publisher or show a SmartScreen
message. The warning does not say whether the file is good or bad. Check your download yourself:

1. Download the setup file and the file ending in `.sha256` only from the
   [releases page](https://github.com/SpartaVault-n3/SpartaVault/releases) of the official Sparta Vault repository.
2. In that folder, open PowerShell and run `Get-FileHash` on the setup file:

   ```powershell
   Get-FileHash .\SpartaVault-1.2.0-win-x64-Setup.exe
   ```

3. Compare the long number with the one in the `.sha256` file and in the release notes. Large and small letters do not matter.
4. Only if they are the same: in the Windows warning, select **More info** and then **Run anyway**.

If they differ, do not start the file. Delete it and [tell us](../SUPPORT.md). Do not turn off any protection of Windows.

**What the check shows:** your download is complete and unchanged, the same file as on our page. **What it does not show:** independent proof of who
published it, which only a code-signing certificate can give. That is why the official page is the only place to download from.

### Why does the first start take longer?

Windows checks new program files. It can take from some seconds to a few minutes, once.

### Why does setup ask me to accept Microsoft's terms?

Sparta Vault contains components of Microsoft that draw its windows and connect it to Windows. Microsoft requires that you accept its terms for them.
They do not limit your rights in Sparta Vault's own code.

### How do I access security updates?

**Nothing tells you about them automatically.** Sparta Vault does not look for new versions. On the
[project page](https://github.com/SpartaVault-n3/SpartaVault), choose **Watch > Custom > Releases**, and GitHub sends you a message for each release. Then
download the new setup file and run it. Your vaults and settings stay.

## Help and safety

### Does the project guarantee that Sparta Vault is secure?

No. Nothing is perfect, and nobody can honestly guarantee that for any program. This is what we do to protect you:

- **Quantum-resistant encryption of the vault file.** Vaults are encrypted with AES-256 or ChaCha20, both with 256-bit keys. Experts regard this kind of
  encryption as resistant to the attacks known for future quantum computers. Argon2 slows down guessing the master password. This is about the vault
  file: Windows Hello and the connection to a server use other methods, which belong to Windows.
- **Development with security in mind.** We aim to follow good practices for secure development. The code is reviewed with the assistance of ChatGPT and
  Claude and checked by automated tests, to help find and correct possible flaws. That reduces mistakes but cannot exclude them.
- **Open source code.** You do not have to believe us: see the next question.

No outside company has audited the code. And no password manager can protect you on a computer that an attacker already controls, or against a weak master
password.

### Can I inspect the code myself?

Yes, please do. The source of each release is in [`source/`](../source/). Read it, or let your favorite AI tool inspect it, and share what you find:

- **A possible security problem:** report it [in private](https://github.com/SpartaVault-n3/SpartaVault/security/advisories/new), never in public. See the
  [security policy](../SECURITY.md).
- **Anything else:** use [Discussions](https://github.com/SpartaVault-n3/SpartaVault/discussions) or the
  [issue forms](https://github.com/SpartaVault-n3/SpartaVault/issues/new/choose).

AI tools also report problems that do not exist. Please check a finding before you send it, and never give an AI tool your real vault, passwords or key file.

### How can I protect my vault better?

**Use a strong master password and look after the key file.** Every vault that you create with Sparta Vault needs both. Somebody who copies your vault and learns or guesses the master password still cannot open it
without the key file.

**Never keep the key file in the same place as the vault.** That is the point of it: if both are in the same OneDrive, Google Drive or Dropbox account, or on
the same WebDAV server, whoever gets in there has both.

| Vault | Key file: good | Key file: not good |
| --- | --- | --- |
| In a cloud folder | On each computer, outside every synchronized folder | In the same cloud service |
| On a network drive | On each computer | On the same network drive |
| On a WebDAV server | On each computer | On the same server |
| On this computer | On a USB drive | In the same folder |

Keep a copy of the key file in another safe place, for example on a USB drive in a locked drawer. **Nobody can recover a lost key file**, and without it the
vault cannot be opened. The [user guide](USER-GUIDE.md#5-master-password-key-file-and-windows-hello) shows how to change it. A vault from another app may
have no key file; Sparta Vault opens it, but cannot add one.

### Is technical support available?

Only from the community, on GitHub. There is no guaranteed answer and no service-level agreement. See [Support](../SUPPORT.md).

### How do I report a bug or security vulnerability?

For a bug, use the [bug report form](https://github.com/SpartaVault-n3/SpartaVault/issues/new?template=bug_report.yml). For a security problem, never use a
public form: follow the [security policy](../SECURITY.md). Never send your vault, passwords, key file or one-time password secrets.

### Somebody from Sparta Vault asks for my password or vault. What now?

It is a fraud. We never ask for them.
