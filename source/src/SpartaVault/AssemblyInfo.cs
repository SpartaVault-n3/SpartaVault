using System.Runtime.InteropServices;

// 1.1.9: the default for native functions that do not say more. It covers the start-up code the Windows App SDK compiles
// into this program, whose library is in the application folder; the current folder and PATH are never searched (CWE-427).
// Sparta's own functions name DllImportSearchPath.System32, because they are all part of Windows.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
