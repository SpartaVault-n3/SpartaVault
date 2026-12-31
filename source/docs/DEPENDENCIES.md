# Dependencies and provenance

| Dependency | Pin or source | Purpose and licensing |
|---|---|---|
| Microsoft .NET | SDK 10.0.405 (runtime 10.0.16) and locked Windows x64 runtime pack | Runtime and platform cryptography. Since 1.0.0 the self-contained runtime pack's `LICENSE.TXT` (MIT) and `THIRD-PARTY-NOTICES.TXT` are in `licenses\` (`Microsoft.NETCore.App.Runtime.win-x64-<version>-*`). |
| Microsoft Windows App SDK | WinUI and Runtime packages 2.7.0, with Foundation, InteractiveExperiences and Base | WinUI 3 and its runtime, delivered with the program. Microsoft Software License Terms for the Windows App SDK; the text is in `licenses\`. |
| Microsoft Windows SDK projection | `Microsoft.Windows.SDK.NET.Ref` 10.0.26100.57, a runtime pack that comes with the .NET SDK and is not in the lock files | Two files, `Microsoft.Windows.SDK.NET.dll` and `WinRT.Runtime.dll`, that let .NET call Windows. Both are on Microsoft's list of files that may be redistributed (https://learn.microsoft.com/en-us/legal/windows-sdk/redist). Microsoft Software License Terms for the Windows SDK, `licenses\Microsoft.Windows.SDK.NET.Ref-10.0.26100.57-license.txt`. Delivered since the first WinUI release, listed here since 1.2.0. |
| Microsoft WebView2 | 1.0.3719.77, transitive through WinUI | Three libraries that WinUI delivers with every application. Sparta Vault shows no web content. BSD-style Microsoft license; its text is in `licenses\`. Shipped since the first WinUI release, listed here since 1.2.0. |
| Microsoft ProtectedData | 10.0.16 | Windows CurrentUser DPAPI for explicitly retained WebDAV credentials. Microsoft .NET package, MIT by SPDX expression; its license text is the .NET runtime `LICENSE.TXT` included since 1.0.0 (same dotnet/dotnet source commit). |
| Windows SDK build tools (build time) | Microsoft.Windows.SDK.BuildTools 10.0.26100.4654 and Microsoft.Windows.SDK.BuildTools.MSIX 1.7.251221100, transitive through the Windows App SDK | Resource and manifest tooling used while building. Microsoft.Windows.SDK.BuildTools ships no license or notice file in its package; its nuspec names the Windows SDK license by URL (https://aka.ms/WinSDKLicenseURL). The MSIX tools package ships `sdk_license.txt` and `NOTICE.txt`, which the package includes. |
| BouncyCastle.Cryptography | 2.7.0 | Managed Argon2d, Argon2id, ChaCha20 and Salsa20. The NuGet notice identifies the MIT-derived Bouncy Castle license and identified bundled components under their own notices. |
| EFF large word list (bundled data, not a package) | `eff_large_wordlist.txt` published 2016-07-18 at https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt, SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e` (7,776 lines) | Passphrase generation. Embedded in `Sparta.Core.dll` as `Resources/eff_large_wordlist.txt`: the word column only, with the four hyphenated words removed (7,772 words). Created by the Electronic Frontier Foundation (Joseph Bonneau), licensed under Creative Commons Attribution (EFF's site states CC BY 4.0 for its original material; the page badge shows CC BY 3.0 US). Attribution: "EFF large word list, Electronic Frontier Foundation, CC BY", shown in About and in this file, which the package includes. |

The build reads the locked NuGet packages and `SpartaVault.deps.json`, which also names the two runtime packs, to generate the dependency inventory and a CycloneDX SBOM. Since 1.2.0 the inventory names every delivered file, traced by SHA-256 to the package it comes from; a file of unknown origin, or a component without an entry in `build/components.json`, stops the build. In the SBOM, `excluded` marks what is used for the build only. The build copies the package notices and includes the project GPL notice. From 1.2.0 project source is `GPL-3.0-or-later WITH GPL-3.0-linking-exception`; earlier releases stay GPL-2.0-or-later. The WebDAV and recovery code comes from the project's own 0.5.1 tree, which was GPL-2.0-or-later: its "or later" permits version 3. The independent KDBX source is written from the public file format contract and interoperable test evidence. No KeePass binary is distributed: the build rejects a package that contains the KeePass runtime.

References [Windows App SDK releases](https://learn.microsoft.com/en-us/windows/apps/windows-app-sdk/downloads), [Bouncy Castle package](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0), [ProtectedData package](https://www.nuget.org/packages/System.Security.Cryptography.ProtectedData/10.0.16). Dependency review and package lock files should be revalidated whenever pins change. The package does not certify freedom from future advisories.

**Package notices and verification.** The build copies every license and notice file each NuGet
package ships (LICENSE, license.txt, sdk_license.txt, NOTICE, THIRD-PARTY-NOTICES) into `licenses\`, named
`<package>-<version>-<file>`. `build/Test-SpartaPackage.ps1` checks that each package's archive matches the SHA-512 in
`packages.lock.json` and the restore, that the inventory and the CycloneDX SBOM (which carries each archive's SHA-512)
match, that the license file a nuspec declares and every shipped notice are present byte for byte, and that a package
shipping none is named here. The license of the Windows SDK projection, whose package only names an address, is kept in
`legal/Microsoft-Windows-SDK-license.txt`: Microsoft's text from https://aka.ms/WinSDKLicenseURL as plain text, read on
December 30, 2026. The setup program contains the same version of the .NET runtime as the application. Two packages ship no license text: Microsoft.Windows.SDK.BuildTools (license by URL, build
time only) and System.Security.Cryptography.ProtectedData (MIT by SPDX expression; it ships only
`THIRD-PARTY-NOTICES.TXT`, which is included). Since 1.0.0 the build also includes the self-contained .NET runtime pack's
`LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT`. The runtime pack and ProtectedData 10.0.16 are built from the same
dotnet/dotnet commit (`70751fc`), so that MIT text (Copyright .NET Foundation and Contributors) is ProtectedData's license
text too. The verifier checks both files against the runtime pack archive, whose content hash must equal the restore's
record. The SHA-256 manifest and these hashes establish that a package is
complete and consistent with its manifest and with the NuGet packages the lock file names; they are not signatures and do
not establish publisher authenticity on their own.

**Distribution.** Release binaries are distributed with the complete corresponding source
(from 1.2.0 the tagged source in the public repository), the project GPL
and every notice above (`SpartaVault-<version>-licenses.zip`), and the SBOM. The installed program folder holds the same
`licenses\` folder.
