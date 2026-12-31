# Installing Sparta Vault

Sparta Vault installs for your own Windows account. Setup does not ask for administrator rights, and you need no
Visual Studio, Git or .NET on your computer. It runs on 64-bit Windows 11.

## Before you install: check the download

Download Sparta Vault only from the official repository: <https://github.com/SpartaVault-n3/SpartaVault/releases>. Version 1.2.0 is a Public
Preview.

The setup file is `SpartaVault-<version>-win-x64-Setup.exe`. A checksum file `SpartaVault-<version>-win-x64-Setup.exe.sha256`
is published next to it. In PowerShell, in the folder you downloaded both files to:

```powershell
(Get-FileHash .\SpartaVault-1.2.0-win-x64-Setup.exe -Algorithm SHA256).Hash
```

```powershell
Get-Content .\SpartaVault-1.2.0-win-x64-Setup.exe.sha256
```

The two values must be the same (letter case does not matter). If they differ, do not run the file. Download it
again from the official releases page, and report it if the values still differ.

The same values mean that the file is complete and unchanged: it is the file that was published there. They are not independent proof of who
published it.

The setup file is not code-signed at present. Windows may warn about an unknown publisher, or show the SmartScreen message
"Windows protected your PC", when you start it. Only after the checksum matches, select **More info**, then **Run anyway**. Do not turn off or
change any Windows security setting to install Sparta Vault.

## Install

1. Double-click `SpartaVault-1.2.0-win-x64-Setup.exe`.
2. Read the page **Sparta Vault license and important notices**. It is information: license, warranty, backups, support and the use
   of AI tools. The list at the top opens each complete document. You do not have to accept anything here. Select **Continue**.
3. Read the page **Microsoft Components — License Terms**. Sparta Vault contains components of Microsoft, and Microsoft requires
   that you accept its terms for them. Select **Accept** to go on. With **Decline**, setup ends and your computer stays as it was.
4. Choose whether you want a desktop shortcut. A Start Menu shortcut is always created.
5. Choose whether to open Sparta Vault now.

Sparta Vault is installed in `%LOCALAPPDATA%\Programs\Sparta Vault`. All documents you saw are installed with it: open the
application menu, then **Help** › **Licenses and Acknowledgements**.

Start Sparta Vault later from the Start Menu (type "Sparta Vault") or from the desktop shortcut.

## Upgrade to a later version

Run the new version's setup file. If Sparta Vault is open, lock your vault and close Sparta Vault first; setup asks
you to. Setup replaces only the program files. Your vaults, key files, settings, recovery data and saved credentials
stay as they are, and your desktop shortcut is kept.

Setup shows the two pages again only if their texts have changed since you last installed Sparta Vault.

Running the same setup again reinstalls the same version the same way, which can repair damaged program files.

## Install without questions

For scripts, setup has these options:

| Option | Meaning |
|---|---|
| `/quiet` | Asks nothing |
| `/accept-microsoft-terms` | You have read and accept Microsoft's terms for its components. Needed with `/quiet` for the first installation and whenever those terms have changed. The terms are in `SpartaVault-<version>-licenses.zip` on the release page |
| `/desktop` | Creates the desktop shortcut |
| `/log <file>` | Writes the log to this file |

Exit codes: 0 done, 1 failed, 2 cancelled, 3 Sparta Vault is running, 4 the program folder was not created by setup, 5 Microsoft's
terms were not accepted.

## Uninstall

Open **Settings › Apps › Installed apps**, find **Sparta Vault**, select **…** and then **Uninstall**. Confirm the
question that follows.

Uninstalling removes the program folder, the Start Menu and desktop shortcuts and the entry in Installed apps. It does
**not** remove:

- your vault files (`.kdbx`) and key files, wherever you keep them;
- Sparta Vault settings, the list of vaults, recovery copies and logs in `%LOCALAPPDATA%\SpartaVault080`;
- protected key copies and other entries Sparta Vault saved in Windows Credential Manager.

If you install Sparta Vault again later, it finds all of these again. To remove them for good, you must delete them
yourself; make sure you have a copy of every vault and key file you still need first.

## What setup never does

Setup never opens, changes or deletes a vault, key file, setting, recovery copy or saved credential, and it never
changes Windows security settings. It sends nothing over the internet. The note that you accepted Microsoft's terms (date, setup version and a
checksum of the texts) stays in the program folder on your computer. Setup does not replace a folder named `Sparta Vault` in
`%LOCALAPPDATA%\Programs` that it did not create itself.

## Problems

Setup writes a log to `%TEMP%\SpartaVault-Setup-<date>-<time>.log`. The log contains no passwords or vault contents,
so you can send it to the person who helps you.
