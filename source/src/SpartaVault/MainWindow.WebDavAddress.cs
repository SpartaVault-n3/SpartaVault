using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// D-095-09: a WebDAV vault address is entered as a folder plus a file name. The file name defaults to the local vault's
// name, so a pasted address cannot silently point a vault at a different database on the server.
public sealed partial class MainWindow
{
    /// <summary>The folder and file name fields, and the functions that check them and read the address.</summary>
    private sealed record WebDavAddressInput(StackPanel View, TextBox Folder, TextBox FileName, Func<Uri?> Read,
        Func<string?> Validate, Action FollowExpectedName);

    /// <param name="existing">The saved vault address, if any: its folder and file name are shown.</param>
    /// <param name="expectedName">This vault's own file name. Null when there is none (opening a vault from WebDAV).</param>
    /// <param name="followExpected">The file name follows <paramref name="expectedName"/> until the user edits it (Create Vault).</param>
    private static WebDavAddressInput WebDavAddressFields(string? existing, Func<string>? expectedName, bool followExpected = false)
    {
        var folderText = "";
        var fileText = expectedName?.Invoke() ?? "";
        if (existing is not null && Uri.TryCreate(existing, UriKind.Absolute, out var saved) && saved.Segments.Length > 1)
        {
            folderText = new Uri(saved, ".").AbsoluteUri;
            fileText = Uri.UnescapeDataString(saved.Segments[^1]);
        }
        var folder = new TextBox { Header = "WebDAV folder URL", PlaceholderText = "https://server/folder/", Text = folderText, MaxLength = 2048 };
        var file = new TextBox { Header = "File name on the server", Text = fileText, MaxLength = 255,
            PlaceholderText = expectedName is null ? "vault.kdbx" : "" };
        var pasted = SupportingText("");
        pasted.Visibility = Visibility.Collapsed;
        var preview = SupportingText("");
        var useExpected = new Button();
        var mismatch = new InfoBar { IsClosable = false, IsOpen = false, Severity = InfoBarSeverity.Warning,
            Title = "Different file name", ActionButton = useExpected };
        // TextChanged is raised asynchronously, so an edit is recognized by its value, not by when the event arrives.
        var edited = !followExpected;
        var automatic = file.Text;

        string FileName()
        {
            var name = file.Text.Trim();
            return name.Length == 0 || name.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) ? name : name + ".kdbx";
        }
        Uri? Read()
        {
            try { return VaultSession.WebDavVaultAddress(folder.Text, FileName()); }
            catch (IOException) { return null; }
        }
        void Refresh()
        {
            preview.Text = Read() is { } address ? "Full address: " + address.AbsoluteUri : "";
            preview.Visibility = preview.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            var expected = expectedName?.Invoke() ?? "";
            mismatch.IsOpen = !followExpected && expected.Length != 0 && FileName().Length != 0 &&
                !string.Equals(FileName(), expected, StringComparison.OrdinalIgnoreCase);
            mismatch.Message = $"This vault's file is {expected}. Using the same name on the server avoids connecting to a different vault.";
            useExpected.Content = ActionContent("\uE73E", $"Use {expected}"); AutomationProperties.SetName(useExpected, $"Use {expected}");
        }
        useExpected.Click += (_, _) => file.Text = expectedName?.Invoke() ?? file.Text;
        folder.TextChanged += (_, _) =>
        {
            // A pasted file address keeps only its folder: the file name stays the one below.
            var text = folder.Text.Trim();
            if (text.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(text, UriKind.Absolute, out var typed) &&
                typed.Segments.Length > 1)
            {
                var named = Uri.UnescapeDataString(typed.Segments[^1]);
                folder.Text = new Uri(typed, ".").AbsoluteUri;
                folder.SelectionStart = folder.Text.Length;
                if (file.Text.Trim().Length == 0) file.Text = named;
                else if (!string.Equals(named, FileName(), StringComparison.OrdinalIgnoreCase))
                {
                    pasted.Text = $"The address you entered ended in {named}. Sparta uses the file name below; " +
                        "change it only if you mean to connect to that file.";
                    pasted.Visibility = Visibility.Visible;
                }
                return;
            }
            Refresh();
        };
        file.TextChanged += (_, _) =>
        {
            if (file.Text != automatic) edited = true;
            pasted.Visibility = Visibility.Collapsed;
            Refresh();
        };
        var view = new StackPanel { Spacing = 10 };
        foreach (var element in new FrameworkElement[] { folder, pasted, file, preview, mismatch }) view.Children.Add(element);
        Refresh();
        return new(view, folder, file, Read, () =>
        {
            try
            {
                VaultSession.WebDavVaultAddress(folder.Text, FileName());
                return null;
            }
            catch (IOException error) { return error.Message; }
        }, () =>
        {
            if (edited || expectedName is null) return;
            automatic = expectedName();
            file.Text = automatic;
        });
    }

    /// <summary>Shown wherever a WebDAV password can be stored.</summary>
    private static InfoBar StoredPasswordWarning() => new()
    {
        IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "WARNING",
        Message = "Sparta encrypts a stored WebDAV password with Windows Data Protection (DPAPI) for your Windows account, so other " +
            "Windows users cannot read it. Any program running under your account, including malware, can still ask Windows to " +
            "decrypt it and use it to reach your WebDAV server. Store it only on a computer you trust. If you don't store it, " +
            "Sparta asks for it when it next connects after you unlock the vault."
    };
}
