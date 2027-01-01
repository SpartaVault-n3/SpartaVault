# Sparta Vault user guide

For version 1.2.0. All names and accounts in the pictures are invented.

**Contents**

1. [Install, update and remove](#1-install-update-and-remove)
2. [Create your first vault](#2-create-your-first-vault)
3. [Open a vault](#3-open-a-vault)
   - [3.1 Open a remembered vault](#31-open-a-remembered-vault)
   - [3.2 Add an existing vault](#32-add-an-existing-vault)
   - [3.3 Options for one session](#33-options-for-one-session)
4. [Lock a vault](#4-lock-a-vault)
5. [Master password, key file and Windows Hello](#5-master-password-key-file-and-windows-hello)
6. [Entries](#6-entries)
7. [Find and organize](#7-find-and-organize)
8. [Undo a mistake: history, Recycle bin and Recovery Center](#8-undo-a-mistake-history-recycle-bin-and-recovery-center)
9. [Use a vault on several computers](#9-use-a-vault-on-several-computers)
10. [Bring entries in](#10-bring-entries-in)
11. [Take entries out](#11-take-entries-out)
12. [Back up your vault](#12-back-up-your-vault)
13. [Settings](#13-settings)
14. [If something goes wrong](#14-if-something-goes-wrong)

## 1. Install, update and remove

You need 64-bit Windows 11. Setup installs for your Windows account only and does not ask for administrator rights.

1. Download the setup file and the small checksum file next to it, only from the
   [official releases page](https://github.com/SpartaVault-n3/SpartaVault/releases).
2. Check the download: in PowerShell, run `Get-FileHash` on the setup file and compare the result with the checksum file and the release notes. If they
   differ, do not start the file. The check shows that the file is complete and unchanged; it is not independent proof of who published it.
3. Start the setup file. It is not code-signed at present, so Windows may warn about an unknown publisher or show a SmartScreen message: the
   [FAQ](FAQ.md#why-does-windows-warn-me-about-the-setup-file-and-how-do-i-check-my-download) explains what to do. Do not turn off any
   protection of Windows.
4. Read the first page, **Sparta Vault license and important notices**. It is information; you do not have to accept anything.
5. Read the second page, **Microsoft Components — License Terms**. Sparta Vault contains parts made by Microsoft, and Microsoft wants you to
   accept its terms for them. With **Decline**, setup ends and your computer stays as it was.
6. Answer the last questions: a desktop shortcut, and whether to open Sparta Vault now.

![The first page of setup](images/11-setup-notices.png)

![Microsoft's terms](images/12-setup-microsoft.png)

The very first start after installing can take from some seconds to a few minutes, while Windows checks the new files. Later starts are
quick. Then a welcome screen tells you the most important things. It appears once for each new version. Select **Continue**.

![The welcome screen](images/13-welcome.png)

> **Nothing tells you about updates.** Sparta Vault does not look for new versions, and it cannot tell you about a security correction. On the
> [project page](https://github.com/SpartaVault-n3/SpartaVault), choose **Watch > Custom > Releases**: GitHub then sends you a message for each new
> version. You need a free GitHub account for that. Without one, look at the [releases page](https://github.com/SpartaVault-n3/SpartaVault/releases)
> from time to time.

**Which version do I have?** Open **☰ > Help > About Sparta Vault**. The same window has the links to this guide, the policies and the licenses.

![About Sparta Vault](images/14-about.png)

**Update.** Lock your vault, close Sparta Vault and run the newer setup file. Your vaults and settings stay. Make a backup first
([chapter 12](#12-back-up-your-vault)).

**Remove.** Windows **Settings > Apps > Installed apps > Sparta Vault > Uninstall**. Your vaults, key files, settings and recovery copies
stay on the computer. Delete them yourself only when you are sure that you no longer need them.

## 2. Create your first vault

A vault is one encrypted file (`.kdbx`) that holds all your entries. Select **New Vault** and follow the four steps. **Next** and **Previous** move between
them, and nothing is written until you select **Create vault** in the last step. Only a key file that you generate is saved at once.

### Step 1: Vault

![Create Vault, step 1: the name and Remember this vault on this device](images/02-new-vault.png)

- **Vault name:** also becomes the name of the file.
- **Remember this vault on this device:** keeps the vault in the list on the start screen, so that you open it with one click. Without it, you find the
  file yourself each time with **Add Existing Vault**. Passwords are not part of the list. For a
  vault on a WebDAV server it is always on.

### Step 2: Storage

![Create Vault, step 2: where the vault is stored](images/15-create-storage.png)

Choose where the file lives. **Choose folder** changes the folder.

- **This computer:** a folder on this computer, or on a network drive that Windows can open.
- **A cloud-synced folder:** a folder of OneDrive, Google Drive, Dropbox or iCloud Drive. That app copies the encrypted file.
- **A WebDAV server:** your own server. See [chapter 9](#9-use-a-vault-on-several-computers).

### Step 3: Authentication

A new vault needs a master password **and** a key file. [Chapter 5](#5-master-password-key-file-and-windows-hello) explains both.

![Create Vault, step 3: the master password, the key file and its options](images/16-create-authentication.png)

**First, the master password.** Type it twice. The meter shows how strong it is.

**Next, the key file.** Use one of these buttons:

| Button | Use it when |
| --- | --- |
| **Generate key file** | You have no key file yet. Windows asks where to save it and suggests a name such as `Home key 2027-01-31.key`. An existing key file is never replaced |
| **Choose key file** | You already have one, for example the key file of another vault of yours |

Save the key file apart from the vault, for example on a USB drive, and make a copy of it.

**Last, decide how you want to open the vault on this computer.** Both boxes are optional, and you can turn on only one of them. They are available
only if you chose **Remember this vault on this device** in step 1.

| Choice | What it does | What you need to open the vault |
| --- | --- | --- |
| Neither | Sparta Vault does not remember where the key file is | The master password, and you choose the key file each time |
| **Remember the key file location with this vault** | Remembers only *where* the key file is, not its contents | The master password. The key file must still be there: connect the USB drive first |
| **Keep a protected key file copy on this computer** | Keeps a copy that is protected for your Windows account | The master password. The original key file is not needed on this computer |

The protected copy is the most convenient choice, but then the key file is on the same computer as the vault and protects it less. It is not a backup: keep
the original key file.

### Step 4: Encryption

The suggested values (AES-256 and Argon2id) are right for almost everyone. Select **Create vault**.

> **Before you go on:** nobody can recover a lost master password or a lost key file. Write the master password down, copy the key
> file, and keep both in a safe place away from this computer.

## 3. Open a vault

![The Vault locked screen](images/01-vault-locked.png)

- **The vault is in the list:** see [3.1 Open a remembered vault](#31-open-a-remembered-vault).
- **The vault is not in the list,** for example because it comes from another computer or another app: see [3.2 Add an existing vault](#32-add-an-existing-vault).

### 3.1 Open a remembered vault

The vault you opened last is already selected: press Enter or select **Open Vault**. You can also double-click any vault in the list.

![Unlock Vault, with a remembered key file](images/03-unlock.png)

Type the master password, look at the key file line, and select **Unlock**. The eye button shows what you typed.

| The key file line says | What to do |
| --- | --- |
| **Key file selected** | Nothing. Sparta Vault remembers where the key file is |
| **Protected key file configured** | Nothing. Sparta Vault uses the protected copy on this computer |
| **Key file required** | Select **Choose key file**, or **Change key file**, and pick your key file. If it is on a USB drive, connect the drive first |
| **Protected key file unavailable** | The protected copy cannot be used. Select **Choose key file** and pick your original key file |
| **No key file selected** | Nothing, if the vault has no key file. Otherwise select **Choose key file** |

![Unlock Vault, when the key file has to be chosen](images/21-unlock-key-required.png)

While the vault opens, Sparta Vault shows what it is doing. **Cancel** stops it and changes nothing.

To stop choosing the key file each time, unlock the vault and open **Settings > [Current vault](#current-vault) > Authentication**. There, use one of these:

- **Choose key file**, then **Save settings:** remembers where the key file is.
- **Import protected copy:** asks you to unlock once more with the original key file, and can then keep a protected copy on this computer.

### 3.2 Add an existing vault

Use this for a `.kdbx` file that you already have.

1. Select **Add Existing Vault**, then where the vault is: **Local device** or **WebDAV**. **Local device** is also right for a cloud-synced folder and a
   network drive. For WebDAV, see [chapter 9](#a-webdav-server).

   ![Add Existing Vault: choose where the vault is stored](images/17-add-existing-vault.png)

2. Select **Continue** and pick the `.kdbx` file. The unlock screen appears. **It does not show the key file at first:**

   ![Unlock Vault with Authentication options closed](images/18-authentication-options-closed.png)

3. **If the vault has a key file, select Authentication options.** The line opens and shows the key file choices:

   ![Unlock Vault with Authentication options open and a key file selected](images/19-authentication-options-open.png)

   | Option | What it does |
   | --- | --- |
   | **Use a master password** | Leave it on. Turn it off only for a vault from another app that opens with a key file alone |
   | **Choose key file** | Pick the key file of this vault. Its name then appears under **Key file selected** |
   | **Use no key file** | Takes back your choice of a key file |
   | **Remember this key file location** | Next time, Sparta Vault already knows where the key file is. It remembers the location, not the contents |
   | **Keep a protected copy on this computer** | Only for a vault on a WebDAV server. Keeps a copy of the key file that is protected for your Windows account |

4. Type the master password and select **Unlock**.
5. Sparta Vault asks **Remember this vault?** Select **Remember vault** to keep it in the list on the start screen. Otherwise you add it again next time,
   and the key file location is not remembered either.

   ![Remember this vault?](images/20-remember-vault.png)

> **The vault does not open, and the password is right?** Look under **Authentication options** first. Without its key file, a vault that needs one shows
> "Vault unlock failed. Check the master password and key file."

### 3.3 Options for one session

Right-click a vault in the list, or select **⋯**:

- **Open read-only:** look, but change nothing.
- **Open local copy only:** for a WebDAV vault, work without contacting the server. Changes are kept and sent the next time you open the
  vault normally.
- **Vault settings**, **Vault information** and **Remove from list**. Removing a vault from the list does not delete the file. While a vault is locked,
  some of its settings cannot be changed: see [Current vault](#current-vault).

## 4. Lock a vault

**Lock** closes the vault at once. Sparta Vault also locks it by itself when you lock Windows and after five minutes without use; you can change the
time in **Settings > Security**.

## 5. Master password, key file and Windows Hello

**Master password.** Make it long. Several random words are easier to remember and to type than a short, complicated password. Use it
for nothing else.

**Key file.** A small file with random data that is needed *together with* the master password. Every vault that you create with Sparta Vault has one.
It helps only if it is kept apart from the vault, for example on a USB stick. Any change to the file makes it useless, so never edit it.

A vault from another app may have no key file. Sparta Vault opens it with the master password alone, but cannot add a key file to it.

> **Nobody can recover a lost master password or a lost key file.** If the vault needs both, losing one is enough to lose the vault. Keep
> a copy of each in a safe place.

**Windows Hello (optional).** Opens a vault on this computer with your PIN, face or fingerprint. Unlock the vault, then turn
it on in **Settings > [Current vault](#current-vault) > Authentication**. It needs a computer with a security chip (TPM) that Sparta Vault can verify.

> **Windows Hello is a convenience. It does not replace the master password.** It works only on this computer and for your Windows
> account. After a repair, a Windows reset or a new computer, you need the master password and the key file again.

**Change them.** Unlock the vault. In **Settings > [Current vault](#current-vault) > Authentication**, use **Change master password** or
**Change key file**. Older recovery copies
and backups still open only with the old ones, so keep those until you no longer need the copies.

## 6. Entries

![A vault with an entry selected](images/04-workspace.png)

**New Entry** makes one: choose a kind, such as login or note, fill it in and save it. The pencil edits the entry you see. To delete an entry,
open its **More actions** menu; it goes to the **Recycle bin**, if that is on for the vault. The button beside a value copies it; Sparta Vault clears a copied secret
from the clipboard after 20 seconds, and keeps it out of the Windows clipboard history.

![Edit an entry](images/05-edit-entry.png)

**Passwords.** In the editor, the arrows make a new password and the gear changes how it is made: random characters or words. To make a
password without an entry, open the menu **☰ > Quick Generator**.

![Quick Generator](images/10-generator.png)

**One-time passwords (TOTP).** The six digits that some websites ask for after the password.

1. On the website, turn on two-step sign-in and look for "enter the key manually" or "show setup key".
2. In Sparta Vault, edit the entry, select **+** and **One-time password (TOTP)**, and paste that key. Do not type the six digits.
3. Save. The entry now shows the current code.

If the password and the one-time password are in the same vault, whoever opens the vault has both. Keep the website's recovery codes
somewhere else.

**Your own fields.** Select **+** and **Text** or **Protected text**. A protected field is hidden like a password. All fields are
encrypted in the vault file, protected or not.

**Attachments.** You can add small files to an entry, and rename, replace or remove them. They are encrypted inside the vault. Saving an attachment
to a folder makes a copy that is *not* encrypted.

**Password health** lists reused, short and missing passwords and expired entries. The check runs on your computer. Nothing is sent.

![Password Health](images/06-password-health.png)

## 7. Find and organize

- **Search:** press Ctrl+F and type part of a title, user name, website or tag.
- **Tags:** words you give to entries. Type `#` in the search box to choose one.
- **Groups:** folders in the vault, which can hold other groups. Right-click a group, or select **⋯** beside **Groups**, to make a group in it, or to
  rename, move or delete it.
- **Favorites** and **Recently viewed** are above the groups. Mark a favorite in the entry's menu.
- **Archive:** for entries you rarely need. An archived entry is no longer found by search and cannot be edited until you unarchive it.
  Archive one from its **More actions** menu.
- **Copy a group to its own vault:** right-click the group and select **Export to new vault…**. **Import vault here…** does the
  opposite. Both make a copy; the original stays.

**What you can type in the search box**

| Type | Finds |
| --- | --- |
| `bank` | Entries with "bank" in the title, user name, website or a tag |
| `#family` or `tag:family` | Entries with the tag "family" |
| `#"two words"` | Entries with a tag that has a space in it |
| `#family bank` | Entries with the tag "family" and "bank" in one of the places above |

Search does not look into passwords, notes or your own fields. It does not find archived or deleted entries.

**Archive or Recycle bin?** The Archive keeps what you still want but rarely need. The Recycle bin holds what you want to get rid of, until you empty it.

## 8. Undo a mistake: history, Recycle bin and Recovery Center

- **One entry was changed by mistake.** Open its history and restore an earlier version. A vault keeps up to 10 older versions of
  each entry, and an old password stays in them until newer versions replace it.
- **An entry or a group was deleted.** Look in **Recycle bin** and restore it. If the Recycle bin is turned off for a vault, deleting is
  final. Emptying it is final too. To turn it on or off, unlock the vault and open **Settings > Security**.
- **The whole vault should go back in time.** **Settings > Recovery Center** shows encrypted copies that Sparta Vault made before
  risky steps. Select one to see what would change, then **Restore this version**.

![Recovery Center](images/07-recovery-center.png)

**Limits.** Sparta Vault normally keeps the five newest recovery copies, on the same computer as the vault. They do not help when the
computer is lost, and they open only with the master password and key file of that time. They are not a backup: see
[chapter 12](#12-back-up-your-vault).

## 9. Use a vault on several computers

There are three ways:

- **A cloud-synced folder** of OneDrive, Google Drive, Dropbox, iCloud Drive or a similar service. Simple, for one computer at a time.
- **A network drive,** such as a shared folder on another computer or on a NAS. Also for one computer at a time, and only while it is connected.
- **A WebDAV server** of your own. Sparta Vault combines the changes of several computers entry by entry.

### A cloud-synced folder

Install the service's own Windows app. Then create the vault with **A cloud-synced folder**, or select **Add Existing Vault** and open a `.kdbx` file that
is already in that folder. The service's app copies the encrypted file; Sparta Vault does not connect to the service. Keep the file available offline.

Save, lock the vault, and wait until the service's app has finished before you open the vault on another computer. Otherwise that app may create a second
"conflict" copy, which Sparta Vault does not combine for you. Changes from another computer appear when you unlock the vault again.

If the file was changed elsewhere while your vault was open, Sparta Vault does not overwrite it, and the change you were saving is not kept. Lock and unlock
the vault, then make that change again.

### A network drive

First make sure that Windows can open the folder, with a drive letter (`Z:\Vaults`) or as a network path (`\\server\share\Vaults`). Then create the vault
with **This computer** and choose that folder, or select **Add Existing Vault** and open a `.kdbx` file that is already there.

All computers open the same file, so nothing has to be copied. Sparta Vault keeps no offline copy of it: without the network drive, you cannot open or
save the vault. Save and lock the vault before you open it on another computer. If the file was changed elsewhere while your vault was open, the same
applies as for a cloud-synced folder: Sparta Vault does not overwrite it, and the change you were saving is not kept.

### A WebDAV server

You need a WebDAV server with an `https://` address. Sparta Vault does not provide one. Choose **A WebDAV server** when you create a
vault, or **Add Existing Vault** and then the WebDAV choice for a vault that is already there. You can let Sparta Vault store the server password for your
Windows account. To replace or remove it later, unlock the vault and open **Settings > [Current vault](#current-vault) > Synchronization**.

- **Synchronize:** happens after you save, about once a minute while the vault is open, and when you select **Synchronize**.
- **Offline:** an encrypted copy on this computer opens without a connection. Your changes are sent later.
- **It failed:** your changes are already saved on this computer. The status at the top of the window says what is wrong. Correct it, or
  just try again later with **Synchronize**.
- **Two people changed different entries:** both changes are kept.
- **Two people changed the same entry:** Sparta Vault asks. Compare the two versions and choose for each entry: **Keep local**, **Keep remote** or, where offered, **Keep both**.

**Limit to know.** If another device writes to the server in the short moment between Sparta Vault's last check and its upload, that
change can be overwritten. Sparta Vault checks every upload afterwards and keeps recovery copies. Avoid saving on two devices in the same
second.

## 10. Bring entries in

Open **☰ > Import**.

- **1Password:** in 1Password, export to a `.1pux` file, then choose it here.
- **CSV:** from Apple Passwords, KeePassXC, KeePass, Bitwarden, Chrome, Edge, Firefox, LastPass, 1Password or Sparta Vault. For another
  file, you choose what each column means.

You can import into a new vault or into the open one. Existing entries are never changed. Imported entries get the tag `imported`.

**Possible duplicates.** An imported entry with the same title, user name and website as another gets "(Imported Duplicate)" after its title.
**Review duplicates** shows each pair side by side: keep both, or move the imported one to the Recycle bin. To do it later, search for
`Imported Duplicate`.

**Another vault.** To bring in a whole KDBX vault, right-click a group and select **Import vault here…**. Its entries and groups are copied into that
group. The other vault is only read.

> **An exported CSV or 1Password file is not protected.** Anyone who opens it can read every password. Delete it right after the import,
> empty the Windows Recycle Bin, and check that no backup or cloud folder kept a copy.

## 11. Take entries out

Open **☰ > Export**.

| Choose | Result |
| --- | --- |
| **Encrypted KDBX** | A copy of the whole vault, protected by the same master password and key file. Best choice for a backup or for another KDBX app. |
| **Apple-compatible CSV** | A plain text file with the columns that Apple documents for its Passwords app. The import into Apple Passwords was not tested. |
| **Extended CSV** | A plain text file that also has groups, tags and the archive mark. Sparta Vault can read it back. |

![Export to CSV](images/08-csv-export.png)

> **A CSV file is not encrypted.** Make one only when another app needs it, and delete it right after use. It does not contain
> attachments, history, your own fields or passkeys, so it is not a complete backup.

To give someone only a part of your vault, use **Export to new vault…** in the menu of a group. The result is encrypted, with its own
master password and key file.

## 12. Back up your vault

1. Every month, and after big changes, use **☰ > Export > Encrypted KDBX** to a USB disk or another place away from the computer.
2. Keep the written master password and a copy of the key file somewhere else, not beside the backup.
3. Once, try to open the backup. A backup you never opened is only a hope.

**To restore,** copy the file to your computer and select **Add Existing Vault**.

A vault on a server, on a network drive or in a cloud folder is not a backup by itself: a mistake travels to every copy.

## 13. Settings

![Settings](images/09-settings.png)

| Page | What you find |
| --- | --- |
| Appearance | Light or dark, the vault background and the screens that show it, the title bar background, website icons |
| Security | Time until locking, time until the clipboard is cleared, large type |
| Default folders | Where new vaults and local copies go |
| Synchronization | How often a WebDAV server is checked |
| Password Settings | How new passwords are made |
| Recovery Center | Earlier copies of the open vault |
| Diagnostics | Logs for finding problems, how much they record and how long they are kept |
| Current vault (only while a vault is unlocked) | Name, key, server and properties of the open vault |

### Current vault

> **You do not see Current vault?** It is in **Settings** only while a vault is unlocked. Unlock your vault first, then open **Settings** again.

**Settings > Current vault** opens the settings of the vault that is open, in a window of its own named **Current Vault Settings**:

| Page | What you find |
| --- | --- |
| General | The name shown for the vault, and **Export KDBX** |
| Authentication | Master password, key file and Windows Hello |
| Synchronization | Where the vault is stored, and the WebDAV address, user name and password |
| Properties | Details of the vault file |

**Vault settings** in a vault's **⋯** menu on the vault list opens the same pages, also while the vault is locked. To change the master password or the key
file, turn on Windows Hello, export the vault or see its properties, you have to unlock it first.

### Good to know

**Locking.** After the time you set, the vault locks and asks for its password or Windows Hello. A short time is safer on a computer that others can
reach.

**Diagnostics.** The logs stay on this computer; nothing is sent. They hold no passwords and no entries, but they do show when you used the program.
Read a log before you give it to someone.

**Website icons are off at first.** If you turn them on, saving an entry asks that website for its small picture. The website, and
companies on the way, can then see that your computer contacted it. See the [privacy policy](../PRIVACY.md).

## 14. If something goes wrong

| What you see | What to do |
| --- | --- |
| The vault could not be opened; check the master password and key file | Check Caps Lock and the keyboard language. Use the original key file, not an edited one. |
| The vault file could not be read | The file may be damaged. Open a copy from **Recovery Center** or your backup. |
| Synchronization failed (WebDAV server only) | Your changes are saved on this computer. Check the connection and select **Synchronize**. |
| Windows Hello does not work any more | Use the master password and key file, then turn Windows Hello on again. |
| Setup says that Microsoft's terms were declined | Nothing was installed. Start setup again if you want to accept them. |
| The vault file is from an older app | Sparta Vault opens KDBX 4.0 and 4.1. Convert older files with KeePassXC or KeePass. |

More answers are in the [FAQ](FAQ.md). To ask or to report a problem, see [Support](../SUPPORT.md). Never send your vault, password, key
file or server sign-in to anyone, also not to us.
