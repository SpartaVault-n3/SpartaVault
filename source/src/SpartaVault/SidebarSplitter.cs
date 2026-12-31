using Microsoft.UI.Input;
using Microsoft.UI.Xaml.Controls;

namespace SpartaVault;

/// <summary>The draggable divider between the sidebar and the entry list.</summary>
public sealed class SidebarSplitter : ContentControl
{
    public SidebarSplitter() => ProtectedCursor = InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);
}
