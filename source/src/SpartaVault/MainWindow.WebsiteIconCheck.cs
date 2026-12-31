namespace SpartaVault;

public sealed partial class MainWindow
{
    // UX-095-17: an entry's website is untrusted. Only a plain public DNS name leads to a request, always
    // https://host/favicon.ico; hostile or malformed addresses lead to none.
    private static void CheckWebsiteIconAddresses()
    {
        foreach (var (input, expected) in new (string?, string?)[]
        {
            ("https://www.google.com/", "https://www.google.com/favicon.ico"), ("www.google.com", "https://www.google.com/favicon.ico"),
            ("http://github.com/login?next=/x#y", "https://github.com/favicon.ico"), ("  example.com/path  ", "https://example.com/favicon.ico"),
            ("https://bücher.de", "https://xn--bcher-kva.de/favicon.ico"),
            (null, null), ("", null), ("   ", null), ("localhost", null), ("https://localhost/", null), ("intranet", null),
            ("https://127.0.0.1/", null), ("https://[::1]/", null), ("10.0.0.1", null), ("https://192.168.1.1/admin", null),
            ("file:///C:/Windows/win.ini", null), ("\\\\server\\share\\x.ico", null), ("javascript:alert(1)", null),
            ("data:image/png;base64,AAAA", null), ("mailto:someone@example.com", null), ("ftp://example.com/", null),
            ("https://user:secret@example.com/", null), ("someone@example.com", null), ("https://example.com:8443/", null),
            ("example.com:8443", null), ("https://exa mple.com/", null), ("https://example.com/\r\nHost: evil", null),
            ("https://printer.local/", null), ("https://router.lan/", null), ("https://site.internal/", null),
            ("https://x.test/", null), ("https://hidden.onion/", null), ("https://<script>.com/", null),
            ("https://" + new string('a', 64) + ".com/", null), ("https://" + string.Concat(Enumerable.Repeat("abcdefgh.", 30)) + "com/", null),
            (new string('x', 5000) + ".com", null), ("https://example..com/", null), ("https://exa_mple.com/", null)
        })
        {
            var origin = WebsiteIconStore.GetOrigin(input);
            if (origin?.AbsoluteUri != expected)
                throw new InvalidOperationException($"Website icon address check failed for input #{input?.Length ?? -1}: got {(origin is null ? "none" : "a request")}.");
        }
        foreach (var address in new[] { "10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.0.10", "172.20.0.1", "100.64.0.1", "0.0.0.0",
                     "224.0.0.1", "::1", "fe80::1", "fc00::1", "2001:db8::1", "::ffff:127.0.0.1" })
            if (WebsiteIconStore.Public(System.Net.IPAddress.Parse(address)))
                throw new InvalidOperationException("A private or special address was accepted for website icons: " + address);
        if (!WebsiteIconStore.Public(System.Net.IPAddress.Parse("142.250.72.4")) || !WebsiteIconStore.Public(System.Net.IPAddress.Parse("2607:f8b0:4005::1")))
            throw new InvalidOperationException("A public address was refused for website icons.");
        if (WebsiteIconStore.ValidPng(new byte[64]) || WebsiteIconStore.DisplayableIcon("<html>not an icon</html>"u8.ToArray()))
            throw new InvalidOperationException("Website icon validation accepted bytes that are not a PNG.");
    }
}