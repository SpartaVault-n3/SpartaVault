# Sparta Vault deployment

This folder builds and validates the Windows installer. It is version-independent: the version comes from the release
package. Users read [INSTALL.md](INSTALL.md), which is shipped with every release.

| File | Purpose |
|---|---|
| `SpartaVault.Setup/` | The setup and uninstaller program (C#, Windows' own controls, no package references) |
| `New-SetupPayload.ps1` | Puts the package, the uninstaller and the list of license texts into the setup |
| `Build-SpartaSetup.ps1` | Builds `SpartaVault-<version>-win-x64-Setup.exe` and the release asset set from a verified package |
| `Test-SpartaInstall.ps1` | Validation in a dedicated standard Windows test account |
| `INSTALL.md` | Installation, upgrade and uninstallation guide for users |

## Building a release

```powershell
.\build\Build-Sparta.ps1
```

```powershell
.\deploy\Build-SpartaSetup.ps1 -Package out\SpartaVault-<version>-<time>
```

`build/Build-Sparta.ps1` stays the only release build, with all its gates (pinned SDK, locked restore, Release
assertions, Core, loopback HTTP, the packaged WinUI check, dependency inventory, SBOM, notices and the SHA-256
manifest). `Build-SpartaSetup.ps1` adds no gate and bypasses none. It:

1. verifies the package again with `build/Test-SpartaPackage.ps1`;
2. builds `SpartaVault.Setup` with the pinned SDK, once without a payload (the uninstaller) and once with the package,
   the uninstaller and the uninstaller's SHA-256 embedded;
3. writes the release assets to `out\Setup-<version>-<time>\`:

| Asset | Contents |
|---|---|
| `SpartaVault-<version>-win-x64-Setup.exe` | The installer |
| `SpartaVault-<version>-win-x64-Setup.exe.sha256` | Its SHA-256 (`sha256sum` format) |
| `SpartaVault-<version>-licenses.zip` | The package's `licenses\` folder: the project GPL, `DEPENDENCIES.md` and every upstream notice |
| `SpartaVault-<version>-sbom.cdx.json` | CycloneDX SBOM of the package |
| `SpartaVault-<version>-build-info.json` | Version, source commit, tree, SDK |
| `SpartaVault-<version>-setup-info.json` | Setup SHA-256, size, uninstaller SHA-256, Authenticode status |
| `PRIVATE-do-not-publish\SpartaVault-<version>-private-source.zip` | Everything in the repository the script ran in, for the project's own archive. Not a release file |
| `INSTALL.md` | The user guide |

Generated files stay out of Git (`out/` and `*.exe` are ignored). They are published as GitHub Release assets, except the `PRIVATE-do-not-publish` folder.

## What setup does

The setup is a self-contained single-file .NET program, so the destination needs no .NET, Visual Studio or Git. Its
manifest requests `asInvoker`: it runs as the signed-in user, never asks for administrator rights and changes only
per-user locations.

| Action | Install or upgrade | Uninstall |
|---|---|---|
| `%LOCALAPPDATA%\Programs\Sparta Vault\` | Extracted to a sibling staging folder, every file checked against the package's `package-sha256.json` (exact file set and SHA-256), then swapped in; on failure the previous installation stays | Removed, only if it holds setup's marker `sparta-install.json` |
| Start Menu shortcut `Sparta Vault.lnk` | Created or refreshed | Removed if it points to the installed program |
| Desktop shortcut | Optional (asked, or `/desktop`); kept on upgrade | Removed if it points to the installed program |
| `HKCU\...\Uninstall\SpartaVault` | Registered (Installed apps; `UninstallString` and `QuietUninstallString`) | Removed |
| Vaults, key files, `%LOCALAPPDATA%\SpartaVault080\`, Credential Manager `SpartaVault080:*` | **Never read, changed or removed** | **Never read, changed or removed** |

Setup refuses to replace a `Sparta Vault` program folder it did not create, and asks for Sparta Vault to be closed
before it replaces or removes the program (in `/quiet` mode it exits with code 3 instead). The uninstaller continues
from a temporary copy of itself, because Windows cannot delete a running program, and that copy deletes itself
afterwards.

Arguments: `/quiet` (no questions), `/accept-microsoft-terms`, `/desktop` (create the desktop shortcut), `/log <file>`. Exit codes: 0 done,
1 failed, 2 cancelled, 3 Sparta Vault is running, 4 the program folder was not created by setup, 5 Microsoft's
terms were not accepted. Setup writes a log to
`%TEMP%\SpartaVault-Setup-<time>.log` (no secrets).

**Upgrades.** A later version's setup replaces the program folder the same way; the user's data is not involved. The
data locations (`SpartaVault080`) are the ones every version since 0.8 uses, so an upgraded program finds the same
vaults, settings and protected key copies.

**License pages (1.2.0).** Before anything is unpacked, setup shows two pages. Page 1 is information about Sparta Vault: it asks for no
acceptance, because the GNU General Public License needs none for using the program. Page 2 shows the complete Microsoft terms for the Windows App SDK
and the Windows SDK and asks for Accept or Decline, because those terms require it. The texts are the package's own license files; `New-SetupPayload.ps1`
picks them from the dependency inventory and stops when a text is missing. The marker file `sparta-install.json` keeps the SHA-256 of
the texts, the date and the setup version. Setup asks again only when the SHA-256 differs. `/quiet` without an earlier acceptance needs
`/accept-microsoft-terms` and otherwise ends with exit code 5, with nothing changed. The setup program contains the .NET runtime; its license and
notices are on page 1, and `Build-SpartaSetup.ps1` stops when its version differs from the package's.

## Signing

The setup, the uninstaller and the application are **not Authenticode-signed**: the project has no code-signing
certificate. `setup-info.json` records the status (`NotSigned`). Windows SmartScreen may warn when the downloaded setup
is started. Integrity rests on the published SHA-256, which users check before running the setup (INSTALL.md), and on
setup's own check of every file against the package manifest. Do not ask users to change Windows security settings.
Code signing is planned as a future improvement. A certificate can be added later without changing the setup design (sign the uninstaller, the application
binaries before packaging, and the setup last).

## Validation

`Test-SpartaInstall.ps1` runs in a dedicated **standard** Windows test account that has never run Sparta Vault, in a
normal (non-elevated) PowerShell window. It uses synthetic data only. Copy the setup files, their `.sha256` files and the
script to a folder the test account can read, sign in as the test account, open PowerShell in that folder and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-SpartaInstall.ps1 -Setup .\SpartaVault-<version>-win-x64-Setup.exe -PreviousSetup .\SpartaVault-<earlier version>-win-x64-Setup.exe
```

`-ExecutionPolicy Bypass` applies to that one PowerShell process only and changes no setting. `-PreviousSetup` is
optional and makes the upgrade a real version change. The script checks the SHA-256 of each setup; installs the
previous version with a desktop shortcut; creates a synthetic settings-folder file, vault, key file and Credential
Manager entry; upgrades; verifies every installed file against the package manifest and the version and commit;
launches the app from both shortcuts; runs the installed app's synthetic KDBX workflow (create, save, lock, reopen,
then remove what it created); uninstalls; reinstalls twice; uninstalls again; and confirms after every step that the
synthetic data is unchanged. It then removes only the synthetic files and credential it created. Results go to
`SpartaVault-install-validation-<time>.txt` beside the script; the exit code is the number of failed checks.

`tests/Test-Setup120.ps1 -Package <package>` checks the license pages, the keyboard, the record of the acceptance and the exit codes with a test
build of setup that works only inside its own temporary folder, so it can run in any account.

Manual checks it does not replace: the interactive setup questions, Installed apps › Uninstall, and the version and
commit shown in **? › About**.

## Development and installed copies

The installed program is independent of the source folder and of every build output. A program you build yourself uses the same settings
folder and Credential Manager entries as the installed one, so try it out with a separate Windows user and with vaults made for testing.
