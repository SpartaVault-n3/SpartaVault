using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: editing notes in place in the detail pane.
public sealed partial class MainWindow
{
    // Notes in the entry view are read-only; they change only through Edit entry (Product Owner, December 11, 2026).
    private void RefreshInlineNotes()
    {
        if (InlineNotes is null) return;
        var content = model.Detail?.Notes ?? "";
        if (InlineNotes.Text != content) InlineNotes.Text = content;
    }
}
