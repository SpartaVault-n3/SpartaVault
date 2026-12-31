using System.Runtime.InteropServices;

// 1.1.9: every native function Core calls is part of Windows, so its library is loaded from System32 only, never from the
// application folder, the current folder or PATH (CWE-427).
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
