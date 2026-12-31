using System.Runtime.InteropServices;

namespace SpartaVault.Setup;

// 1.2.0: the setup's page with a text to read and two buttons. Windows' own controls only: the Windows App SDK is one of the components whose terms
// are shown here, so it cannot show them. Keyboard: Tab, arrow keys and Page Down in the text, Space or Enter on a button, Esc for the second
// button. Enter never accepts unless the first button has the focus or is the page's default, and a held key never presses a button.
internal sealed class NoticeWindow
{
    private const int First = 101, Second = 2, List = 103, Reader = 104; // 2 is IDCANCEL, which Esc sends.
    private const int HeaderHeight = 64, Margin = 20, ButtonHeight = 34, ButtonWidth = 150;
    private static readonly uint Teal = Rgb(0x1E, 0x6B, 0x78), White = Rgb(255, 255, 255), Black = Rgb(0, 0, 0);
    private static WindowProcedure? procedure; // Kept: Windows calls it as long as the class exists.

    private readonly (string Title, string Text)[] documents;
    private readonly bool firstIsDefault, highContrast;
    private readonly WindowProcedure mine;
    private readonly nint window, icon, title, explanation, listLabel, list, reader, first, second, headerBrush;
    private nint font, headingFont, focused;
    private int dpi, result = Second;
    private bool done;

    /// <summary>Shows the page and waits. True when the first button was chosen.</summary>
    internal static bool Show(string heading, string explanation, (string Title, string Text)[] documents, string first, string second, bool firstIsDefault) =>
        new NoticeWindow(heading, explanation, documents, first, second, firstIsDefault).Run();

    private NoticeWindow(string heading, string text, (string Title, string Text)[] documents, string firstLabel, string secondLabel, bool firstIsDefault)
    {
        this.documents = documents;
        this.firstIsDefault = firstIsDefault;
        var contrast = new HighContrast { Size = Marshal.SizeOf<HighContrast>() };
        highContrast = SystemParametersInfo(0x0042, contrast.Size, ref contrast, 0) && (contrast.Flags & 1) != 0;
#if SETUP_TEST
        highContrast |= Environment.GetEnvironmentVariable("SPARTA_SETUP_TEST_CONTRAST") == "1";
#endif
        headerBrush = CreateSolidBrush(Teal);
        mine = Handle;
        var instance = GetModuleHandle(null);
        if (procedure is null)
        {
            procedure = DefWindowProc;
            var kind = new WindowClass { Size = Marshal.SizeOf<WindowClass>(), Procedure = Marshal.GetFunctionPointerForDelegate(procedure), Instance = instance,
                Cursor = LoadCursor(0, 32512), Background = 5 + 1, Name = "SpartaVaultSetupPage", Icon = LoadIcon(instance, 32512), SmallIcon = LoadIcon(instance, 32512) };
            if (RegisterClassEx(ref kind) == 0) throw new System.ComponentModel.Win32Exception();
        }
        window = CreateWindowEx(0x00010000, "SpartaVaultSetupPage", "Sparta Vault Setup", 0x00CF0000 | 0x02000000, unchecked((int)0x80000000), 0, 100, 100, 0, 0, instance, 0);
        if (window == 0) throw new System.ComponentModel.Win32Exception();
        SetWindowLongPtr(window, -4, Marshal.GetFunctionPointerForDelegate(mine));
        dpi = Scale(GetDpiForWindow(window));

        nint Add(string kind, string caption, uint style, int id, uint extended = 0)
        {
            var control = CreateWindowEx(extended, kind, caption, 0x50000000 | style, 0, 0, 10, 10, window, id, instance, 0);
            return control != 0 ? control : throw new System.ComponentModel.Win32Exception();
        }
        const uint tab = 0x00010000;
        icon = Add("STATIC", "", 0x3 | 0x40, 0); // SS_ICON, SS_REALSIZECONTROL
        SendMessage(icon, 0x0170, LoadIcon(instance, 32512), 0); // STM_SETICON
        title = Add("STATIC", heading, 0x80, 0); // SS_NOPREFIX
        explanation = Add("STATIC", text, 0x80, 0);
        listLabel = Add("STATIC", documents.Length > 1 ? "&Document:" : documents[0].Title, 0, 0);
        // The label before a control is its name for Narrator, so the list exists only where there is a choice.
        if (documents.Length > 1)
        {
            list = Add("COMBOBOX", "", tab | 0x00200000 | 0x3, List); // CBS_DROPDOWNLIST
            foreach (var document in documents) SendMessage(list, 0x0143, 0, document.Title);
            SendMessage(list, 0x014E, 0, 0);
            SetWindowPos(Add("STATIC", "Text of the document", 0, 0), 0, 4, Px(HeaderHeight + 4), 1, 1, 0x14); // Names the text for Narrator; one pixel in size.
        }
        reader = Add("EDIT", "", tab | 0x00200000 | 0x4 | 0x800, Reader, 0x200); // ES_MULTILINE, ES_READONLY, WS_VSCROLL
        SendMessage(reader, 0x00C5, 0x7FFFFFFE, 0); // EM_SETLIMITTEXT
        first = Add("BUTTON", firstLabel, tab | (firstIsDefault ? 1u : 0u), First);
        second = Add("BUTTON", secondLabel, tab, Second);
        Read(0);
        MakeFonts();

        // As large as is comfortable, and never larger than the work area: at 200 % on a small screen the text part gets smaller.
        var monitor = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        GetMonitorInfo(MonitorFromWindow(window, 2), ref monitor);
        var area = monitor.Work;
        var (width, height) = (Math.Min(Px(820), area.Right - area.Left), Math.Min(Px(680), area.Bottom - area.Top));
        SetWindowPos(window, 0, area.Left + (area.Right - area.Left - width) / 2, area.Top + (area.Bottom - area.Top - height) / 2, width, height, 0x4);
        Arrange();
    }

    private bool Run()
    {
#if SETUP_TEST
        ShowWindow(window, 4); // In the background, so that the test and a person at the keyboard do not disturb each other.
#else
        ShowWindow(window, 1);
        SetForegroundWindow(window);
#endif
        SetFocus(reader);
        SendMessage(reader, 0x00B1, 0, 0); // EM_SETSEL: nothing selected
        while (!done && GetMessage(out var message, 0, 0, 0) > 0)
        {
            const uint keyDown = 0x0100;
            const int enter = 0x0D, space = 0x20, tabKey = 0x09, escape = 0x1B;
            if (message.Message == keyDown && message.Parameter is (nint)enter or (nint)space)
            {
                var focus = GetFocus();
                var held = (message.Data & 0x40000000) != 0;
                if (held && (message.Parameter == enter || focus == first || focus == second)) continue;
                if (message.Parameter == enter)
                {
                    if (focus == first || focus == second) SendMessage(focus, 0x00F5, 0, 0); // BM_CLICK
                    else if (firstIsDefault && focus != list) SendMessage(first, 0x00F5, 0, 0);
                    continue;
                }
            }
            // A field with several lines keeps Tab and Esc for itself outside Windows' own dialogs.
            if (message.Message == keyDown && message.Parameter is tabKey or escape && GetFocus() == reader)
            {
                if (message.Parameter == escape) done = true;
                else SetFocus(GetNextDlgTabItem(window, reader, GetKeyState(0x10) < 0));
                continue;
            }
            var before = GetFocus();
            if (!IsDialogMessage(window, ref message)) { TranslateMessage(ref message); DispatchMessage(ref message); }
            if (before != reader && GetFocus() == reader) SendMessage(reader, 0x00B1, -1, 0); // Tab selects the whole text: undone.
        }
        DestroyWindow(window);
        foreach (var item in new[] { font, headingFont, headerBrush }) DeleteObject(item);
        return result == First;
    }

    private nint Handle(nint target, uint message, nint parameter, nint data)
    {
        switch (message)
        {
            case 0x0005: Arrange(); InvalidateRect(target, 0, true); return 0; // WM_SIZE
            case 0x0006 when (parameter & 0xFFFF) == 0: // WM_ACTIVATE: another window is used. Keep the place for the way back.
                if (GetFocus() is var control && control != 0 && control != target) focused = control;
                break;
            case 0x0007: SetFocus(focused != 0 ? focused : reader); return 0; // WM_SETFOCUS
            case 0x0024: // WM_GETMINMAXINFO
                var limits = Marshal.PtrToStructure<MinMax>(data);
                (limits.Minimum.X, limits.Minimum.Y) = (Px(560), Px(420));
                Marshal.StructureToPtr(limits, data, false);
                return 0;
            case 0x02E0: // WM_DPICHANGED
                dpi = Scale((int)(parameter & 0xFFFF));
                MakeFonts();
                var place = Marshal.PtrToStructure<Area>(data);
                SetWindowPos(target, 0, place.Left, place.Top, place.Right - place.Left, place.Bottom - place.Top, 0x14);
                Arrange();
                return 0;
            case 0x0014 when !highContrast: // WM_ERASEBKGND
                GetClientRect(target, out var all);
                FillRect(parameter, ref all, GetSysColorBrush(5));
                all.Bottom = Px(HeaderHeight);
                FillRect(parameter, ref all, headerBrush);
                return 1;
            case 0x0138 when data != reader: // WM_CTLCOLORSTATIC
                var header = data == title || data == icon;
                if (highContrast) { SetTextColor(parameter, GetSysColor(8)); SetBkColor(parameter, GetSysColor(5)); return GetSysColorBrush(5); }
                SetTextColor(parameter, header ? White : Black);
                SetBkColor(parameter, header ? Teal : White);
                return header ? headerBrush : GetSysColorBrush(5);
            case 0x0138: // The text to read: the window's own colours, not the grey of a disabled field.
                SetTextColor(parameter, GetSysColor(8));
                SetBkColor(parameter, GetSysColor(5));
                return GetSysColorBrush(5);
            case 0x0111: // WM_COMMAND
                var (id, notice) = ((int)(parameter & 0xFFFF), (int)(parameter >> 16) & 0xFFFF);
                if (id == List && notice == 1) Read((int)SendMessage(list, 0x0147, 0, 0));
                else if (id is First or Second && notice == 0) { result = id; done = true; }
                return 0;
            case 0x0010: result = Second; done = true; return 0; // WM_CLOSE
        }
        return DefWindowProc(target, message, parameter, data);
    }

    private void Read(int index)
    {
        SetWindowText(reader, documents[Math.Clamp(index, 0, documents.Length - 1)].Text.ReplaceLineEndings("\r\n"));
        SendMessage(reader, 0x00B1, 0, 0);
    }

    private int Px(int size) => size * dpi / 96;

    private static int Scale(int windows) =>
#if SETUP_TEST
        int.TryParse(Environment.GetEnvironmentVariable("SPARTA_SETUP_TEST_DPI"), out var wanted) ? wanted :
#endif
        windows;

    private void MakeFonts()
    {
        nint Font(int points, int weight) => CreateFont(-points * dpi / 72, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        var old = new[] { font, headingFont };
        (font, headingFont) = (Font(10, 400), Font(16, 600));
        foreach (var control in new[] { explanation, listLabel, list, reader, first, second }) if (control != 0) SendMessage(control, 0x0030, font, 1);
        SendMessage(title, 0x0030, headingFont, 1);
        foreach (var item in old) if (item != 0) DeleteObject(item);
    }

    private void Arrange()
    {
        if (second == 0) return;
        GetClientRect(window, out var area);
        var (width, height, inner) = (area.Right, area.Bottom, area.Right - 2 * Px(Margin));
        void Place(nint control, int x, int y, int w, int h) => SetWindowPos(control, 0, x, y, Math.Max(w, 0), Math.Max(h, 0), 0x14);
        Place(icon, Px(Margin), Px(14), Px(36), Px(36));
        Place(title, Px(Margin + 48), Px(15), inner - Px(48), Px(36));
        // The explanation takes the lines it needs at this width.
        var text = new Area { Right = inner };
        var context = GetDC(window);
        var previous = SelectObject(context, font);
        var words = new char[2048];
        DrawText(context, new string(words, 0, GetWindowText(explanation, words, words.Length)), -1, ref text, 0x0400 | 0x0010 | 0x0800); // DT_CALCRECT, DT_WORDBREAK, DT_NOPREFIX
        SelectObject(context, previous);
        ReleaseDC(window, context);
        var y = Px(HeaderHeight + 12);
        Place(explanation, Px(Margin), y, inner, text.Bottom + 2);
        y += text.Bottom + Px(12);
        Place(listLabel, Px(Margin), y + Px(list == 0 ? 0 : 4), list == 0 ? inner : Px(80), Px(22));
        if (list != 0) Place(list, Px(Margin + 84), y, inner - Px(84), Px(300));
        y += Px(list == 0 ? 26 : 38);
        var row = height - Px(16 + ButtonHeight);
        Place(reader, Px(Margin), y, inner, row - Px(14) - y);
        Place(first, width - Px(Margin + 2 * ButtonWidth + 10), row, Px(ButtonWidth), Px(ButtonHeight));
        Place(second, width - Px(Margin + ButtonWidth), row, Px(ButtonWidth), Px(ButtonHeight));
        InvalidateRect(reader, 0, true);
    }

    private static uint Rgb(int red, int green, int blue) => (uint)(red | green << 8 | blue << 16);

    private delegate nint WindowProcedure(nint window, uint message, nint parameter, nint data);

    [StructLayout(LayoutKind.Sequential)] private struct Spot { internal int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct Area { internal int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct MinMax { internal Spot Reserved, MaximumSize, MaximumPosition, Minimum, Maximum; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { internal int Size; internal Area Screen, Work; internal int Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct HighContrast { internal int Size, Flags; internal nint Scheme; }
    [StructLayout(LayoutKind.Sequential)] private struct QueuedMessage { internal nint Window; internal uint Message; internal nint Parameter, Data; internal uint Time; internal Spot Point; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WindowClass
    {
        internal int Size, Style; internal nint Procedure; internal int ClassExtra, WindowExtra; internal nint Instance, Icon, Cursor, Background;
        internal string? Menu, Name; internal nint SmallIcon;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetModuleHandleW")] private static extern nint GetModuleHandle(string? name);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegisterClassExW", SetLastError = true)] private static extern ushort RegisterClassEx(ref WindowClass kind);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateWindowExW", SetLastError = true)]
    private static extern nint CreateWindowEx(uint extended, string kind, string caption, uint style, int x, int y, int width, int height, nint parent, nint id, nint instance, nint data);
    [DllImport("user32.dll", EntryPoint = "DefWindowProcW")] private static extern nint DefWindowProc(nint window, uint message, nint parameter, nint data);
    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")] private static extern nint SetWindowLongPtr(nint window, int index, nint value);
    [DllImport("user32.dll", EntryPoint = "SendMessageW")] private static extern nint SendMessage(nint window, uint message, nint parameter, nint data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")] private static extern nint SendMessage(nint window, uint message, nint parameter, string data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SetWindowTextW")] private static extern bool SetWindowText(nint window, string text);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetWindowTextW")] private static extern int GetWindowText(nint window, [Out] char[] text, int length);
    [DllImport("user32.dll", EntryPoint = "GetMessageW")] private static extern int GetMessage(out QueuedMessage message, nint window, uint from, uint to);
    [DllImport("user32.dll", EntryPoint = "IsDialogMessageW")] private static extern bool IsDialogMessage(nint window, ref QueuedMessage message);
    [DllImport("user32.dll")] private static extern bool TranslateMessage(ref QueuedMessage message);
    [DllImport("user32.dll", EntryPoint = "DispatchMessageW")] private static extern nint DispatchMessage(ref QueuedMessage message);
    [DllImport("user32.dll")] private static extern bool DestroyWindow(nint window);
    [DllImport("user32.dll")] private static extern bool ShowWindow(nint window, int state);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(nint window);
    [DllImport("user32.dll")] private static extern nint SetFocus(nint window);
    [DllImport("user32.dll")] private static extern nint GetFocus();
    [DllImport("user32.dll")] private static extern nint GetNextDlgTabItem(nint window, nint control, bool previous);
    [DllImport("user32.dll")] private static extern short GetKeyState(int key);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(nint window, nint after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] private static extern bool GetClientRect(nint window, out Area area);
    [DllImport("user32.dll")] private static extern bool InvalidateRect(nint window, nint area, bool erase);
    [DllImport("user32.dll")] private static extern int GetDpiForWindow(nint window);
    [DllImport("user32.dll")] private static extern nint MonitorFromWindow(nint window, uint flags);
    [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW")] private static extern bool GetMonitorInfo(nint monitor, ref MonitorInfo info);
    [DllImport("user32.dll", EntryPoint = "SystemParametersInfoW")] private static extern bool SystemParametersInfo(uint action, int size, ref HighContrast value, uint update);
    [DllImport("user32.dll", EntryPoint = "LoadCursorW")] private static extern nint LoadCursor(nint instance, nint name);
    [DllImport("user32.dll", EntryPoint = "LoadIconW")] private static extern nint LoadIcon(nint instance, nint name);
    [DllImport("user32.dll")] private static extern uint GetSysColor(int index);
    [DllImport("user32.dll")] private static extern nint GetSysColorBrush(int index);
    [DllImport("user32.dll")] private static extern int FillRect(nint context, ref Area area, nint brush);
    [DllImport("user32.dll")] private static extern nint GetDC(nint window);
    [DllImport("user32.dll")] private static extern int ReleaseDC(nint window, nint context);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "DrawTextW")] private static extern int DrawText(nint context, string text, int length, ref Area area, uint format);
    [DllImport("gdi32.dll")] private static extern nint CreateSolidBrush(uint color);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(nint item);
    [DllImport("gdi32.dll")] private static extern nint SelectObject(nint context, nint item);
    [DllImport("gdi32.dll")] private static extern uint SetTextColor(nint context, uint color);
    [DllImport("gdi32.dll")] private static extern uint SetBkColor(nint context, uint color);
    [DllImport("gdi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateFontW")]
    private static extern nint CreateFont(int height, int width, int escapement, int orientation, int weight, uint italic, uint underline, uint strike, uint set, uint output, uint clip, uint quality, uint family, string face);
}
