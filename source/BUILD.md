# Building Sparta Vault from this source

**License:** Copyright © 2026 Sparta Vault Project. Sparta Vault's own code is free software under the GNU General Public License, version 3
(`COPYING`) or, at your option, any later version, with the additional permission in `LICENSE-EXCEPTION.md`
(`GPL-3.0-or-later WITH GPL-3.0-linking-exception`); parts of others keep their licenses
(`legal/THIRD-PARTY-NOTICES.md`). **AI:** it was developed with substantial assistance from AI tools (`legal/AI-DEVELOPMENT.md`).

This folder is the source of one published release. `SOURCE-INFO.md` names the version. No access to another repository is needed.

You need Windows 11 (x64) and the .NET SDK version named in `global.json`. The packages are public on nuget.org; the lock files fix
their exact versions and contents.

Build and start the tests, in PowerShell, from this folder:

```powershell
dotnet build src/Sparta.Verification/Sparta.Verification.csproj -c Release
```

```powershell
dotnet src/Sparta.Verification/bin/Release/net10.0-windows/Sparta.Verification.dll
```

Build the application:

```powershell
dotnet publish src/SpartaVault/SpartaVault.csproj -c Release --self-contained -p:Platform=x64 -o out/SpartaVault
```

`build/Build-Sparta.ps1` and `deploy/Build-SpartaSetup.ps1` are the scripts of the official release. They need a clean Git checkout.

## How your build differs from the official one

- It has no signature and shows "development build" in About, unless you use the official script; then it shows the commit of this
  repository. The official program shows the commit of the private repository, which `SOURCE-INFO.md` also names.
- The files are not identical byte for byte. The project does not claim reproducible builds.
- The application contains its own test mode, which the release script uses. It starts only with the command line option `--ui-check`,
  works with its own temporary settings and invented vaults, and is not active in normal use.

## Tests that cannot run from this folder

- Comparison with KeePass and KeePassXC: their scripts are not part of this source.
- One test with a recording from a real security chip (TPM). Without it, the tests use a synthetic one and say so.

## Names in the comments

Some comments name decisions (such as `D-095-09`), project roles and design documents of the project's internal records. They explain why
something is as it is. They are not part of this source, and nothing here needs them.

## Your own settings

A program you build uses the same settings folder as an installed Sparta Vault of the same Windows user. Use a separate Windows user to
try it out, with vaults made for testing.
