using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace SpartaVault;

/// <summary>
/// Fetches website icons safely: public HTTPS hosts only, bounded size and time, and re-encoded PNGs in a per-user
/// cache. Used by MainWindow.EntryIcons.
/// </summary>
internal static class WebsiteIconStore
{
    private const int MaxBytes = 64 * 1024;
    private static readonly SemaphoreSlim Requests = new(2, 2);
    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        Credentials = null,
        ConnectTimeout = TimeSpan.FromSeconds(2),
        PooledConnectionLifetime = TimeSpan.FromMinutes(1),
        ConnectCallback = ConnectAsync
    }) { Timeout = Timeout.InfiniteTimeSpan };

    // An entry's website is untrusted text (it may come from another app, an import or a sync peer). Only a plain public
    // DNS name survives: no other scheme (file:, javascript:, data:, ...), no IP literal, port, credentials, whitespace or
    // control characters, nothing over 2048 characters. Only the host is kept; path, query and fragment are dropped and
    // the request always goes to https://host/favicon.ico. Anything unexpected returns null and nothing is fetched.
    public static Uri? GetOrigin(string? value)
    {
        try
        {
            value = value?.Trim();
            if (string.IsNullOrEmpty(value) || value.Length > 2048 || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) ||
                    c is '\\' or '<' or '>' or '"' or '`'))
                return null;
            // An address saved without a scheme ("www.google.com", as KeePassXC and Strongbox often store it) or with http
            // is read as its HTTPS site: icons are only ever fetched over HTTPS.
            if (!value.Contains("://", StringComparison.Ordinal))
            {
                if (value.Contains(':') && !value.Split('/')[0].Contains('.')) return null;   // mailto:, javascript:, ...
                value = "https://" + value;
            }
            else if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) value = "https://" + value[7..];
            if (!Uri.TryCreate(value, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps ||
                url.HostNameType != UriHostNameType.Dns || !url.IsDefaultPort || url.UserInfo.Length != 0)
                return null;
            return OriginFor(url.IdnHost.TrimEnd('.'));
        }
        catch (Exception error) when (error is UriFormatException or ArgumentException or InvalidOperationException) { return null; }
    }

    private static Uri? OriginFor(string host)
    {
        if (host.Length is 0 or > 253 || host.Split('.').Any(label => label.Length is 0 or > 63) ||
            !host.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.'))
            return null;
        if (!host.Contains('.') || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".test", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".onion", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase))
            return null;
        return new UriBuilder(Uri.UriSchemeHttps, host) { Path = "/favicon.ico" }.Uri;
    }

    public static async Task<byte[]?> ReadAsync(Uri origin, CancellationToken parent)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(parent);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        try
        {
            await Requests.WaitAsync(token).ConfigureAwait(false);
            try
            {
                return await Task.Run(() => ReadOrFetchAsync(origin, token), token).ConfigureAwait(false);
            }
            finally { Requests.Release(); }
        }
        catch (Exception error) when (error is IOException or HttpRequestException or UnauthorizedAccessException or OperationCanceledException or
            System.Runtime.InteropServices.COMException or ArgumentException or FormatException or InvalidOperationException or
            NotSupportedException or OverflowException)
        {
            return null;
        }
    }

    private static async Task<byte[]?> ReadOrFetchAsync(Uri origin, CancellationToken token)
    {
        var cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpartaVault080", "website-icons");
        Directory.CreateDirectory(cache);
        var file = Path.Combine(cache, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(origin.Host))) + ".png");
        var existing = new FileInfo(file);
        if (existing.Exists && (existing.Attributes & FileAttributes.ReparsePoint) == 0 && existing.Length <= MaxBytes &&
            existing.LastWriteTimeUtc > DateTime.UtcNow.AddDays(-14))
        {
            var cached = await File.ReadAllBytesAsync(file, token).ConfigureAwait(false);
            if (ValidPng(cached)) return cached;
        }

        var response = await Client.GetAsync(origin, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        // One redirect is followed, and only between a site's bare and www forms over HTTPS ("google.com" moves to
        // "www.google.com"); every other redirect is refused as before.
        if ((int)response.StatusCode is 301 or 302 or 307 or 308 && response.Headers.Location is { } moved &&
            new Uri(origin, moved) is { Scheme: "https", IsDefaultPort: true, HostNameType: UriHostNameType.Dns } target &&
            target.UserInfo.Length == 0 && OriginFor(target.IdnHost) is not null &&
            (string.Equals(target.IdnHost, "www." + origin.IdnHost, StringComparison.OrdinalIgnoreCase) ||
             string.Equals("www." + target.IdnHost, origin.IdnHost, StringComparison.OrdinalIgnoreCase)))
        {
            response.Dispose();
            response = await Client.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        }
        using var _ = response;
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength > MaxBytes ||
            response.Content.Headers.ContentEncoding.Count != 0 ||
            // A page (HTML, script) answering for /favicon.ico is not an icon.
            response.Content.Headers.ContentType?.MediaType is { } type && !type.StartsWith("image/", StringComparison.OrdinalIgnoreCase) &&
                !type.Equals("application/octet-stream", StringComparison.OrdinalIgnoreCase))
            return null;
        using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        var data = new byte[MaxBytes + 1];
        var read = await stream.ReadAtLeastAsync(data, data.Length, false, token).ConfigureAwait(false);
        if (read == data.Length) return null;
        // The site's bytes never reach the cache or the vault as they are: a PNG (on its own or inside an .ico) and a
        // classic .ico are both decoded within the size limits and re-encoded as a fresh PNG Sparta wrote itself.
        var png = ExtractPng(data.AsSpan(0, read)) is { } embedded
            ? await ReencodeAsync(embedded, BitmapDecoder.PngDecoderId, token).ConfigureAwait(false)
            : await ReencodeAsync(data.AsMemory(0, read), BitmapDecoder.IcoDecoderId, token).ConfigureAwait(false);
        if (png is null) return null;

        var temporary = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(temporary, png, token).ConfigureAwait(false);
            File.Move(temporary, file, overwrite: true);
            var oldest = DateTime.UtcNow.AddDays(-14);
            foreach (var item in new DirectoryInfo(cache).EnumerateFiles("*.png").OrderByDescending(f => f.LastWriteTimeUtc)
                .Where((f, i) => i >= 128 || f.LastWriteTimeUtc < oldest))
                item.Delete();
        }
        finally { File.Delete(temporary); }
        return png;
    }

    private static byte[]? ExtractPng(ReadOnlySpan<byte> data)
    {
        if (ValidPng(data)) return data.ToArray();
        if (data.Length < 6 || !data[..4].SequenceEqual(new byte[] { 0, 0, 1, 0 })) return null;
        var count = Math.Min((int)BinaryPrimitives.ReadUInt16LittleEndian(data[4..]), 32);
        for (var i = 0; i < count && 6 + (i + 1) * 16 <= data.Length; i++)
        {
            var entry = data[(6 + (i * 16))..];
            var size = BinaryPrimitives.ReadUInt32LittleEndian(entry[8..]);
            var offset = BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]);
            if (offset > data.Length || size > data.Length - offset) continue;
            var image = data.Slice((int)offset, (int)size);
            if (ValidPng(image)) return image.ToArray();
        }
        return null;
    }

    // D-095-04: most sites serve classic icons (bitmap frames inside .ico). Windows' built-in decoder reads the
    // bounded file (64 KiB, frames at most 256 px), and only a re-encoded PNG reaches the cache or the vault.
    private static async Task<byte[]?> ReencodeAsync(ReadOnlyMemory<byte> data, Guid format, CancellationToken token)
    {
        if (format == BitmapDecoder.IcoDecoderId && (data.Length < 22 || !data.Span[..4].SequenceEqual(new byte[] { 0, 0, 1, 0 })) ||
            format == BitmapDecoder.PngDecoderId && !ValidPng(data.Span))
            return null;
        using var input = new InMemoryRandomAccessStream();
        using (var writer = new DataWriter(input))
        {
            writer.WriteBytes(data.ToArray());
            await writer.StoreAsync();
            writer.DetachStream();
        }
        input.Seek(0);
        var decoder = await BitmapDecoder.CreateAsync(format, input);
        BitmapFrame? chosen = null;
        for (uint index = 0; index < Math.Min(decoder.FrameCount, 32u); index++)
        {
            token.ThrowIfCancellationRequested();
            var frame = await decoder.GetFrameAsync(index);
            if (frame.PixelWidth is < 1 or > 256 || frame.PixelHeight is < 1 or > 256) continue;
            // Prefer the smallest frame of at least 32 px, else the largest available.
            if (chosen is null || Better(frame.PixelWidth, chosen.PixelWidth)) chosen = frame;
        }
        if (chosen is null) return null;
        // Pixels only: no metadata, text chunks or extra frames survive the re-encoding.
        using var bitmap = await chosen.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
        using var output = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, output);
        encoder.SetSoftwareBitmap(bitmap);
        await encoder.FlushAsync();
        if (output.Size > MaxBytes) return null;
        var png = new byte[output.Size];
        using (var reader = new DataReader(output.GetInputStreamAt(0)))
        {
            await reader.LoadAsync((uint)output.Size);
            reader.ReadBytes(png);
        }
        return ValidPng(png) ? png : null;

        static bool Better(uint candidate, uint current) =>
            current < 32 ? candidate > current : candidate >= 32 && candidate < current;
    }

    // A custom icon another KeePass app saved may be larger than the icons Sparta fetches; up to 1024 px and 88 KB still
    // decodes safely at tile size.
    internal static bool DisplayableIcon(ReadOnlySpan<byte> data) =>
        data.Length is >= 33 and <= 88_000 && data[..8].SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }) &&
        data.Slice(12, 4).SequenceEqual("IHDR"u8) && BinaryPrimitives.ReadUInt32BigEndian(data[16..]) is >= 1 and <= 1024 &&
        BinaryPrimitives.ReadUInt32BigEndian(data[20..]) is >= 1 and <= 1024;

    internal static bool ValidPng(ReadOnlySpan<byte> data) =>
        data.Length is >= 33 and <= MaxBytes && data[..8].SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }) &&
        data.Slice(12, 4).SequenceEqual("IHDR"u8) && BinaryPrimitives.ReadUInt32BigEndian(data[16..]) is >= 1 and <= 256 &&
        BinaryPrimitives.ReadUInt32BigEndian(data[20..]) is >= 1 and <= 256;

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token)
    {
        var names = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, token).ConfigureAwait(false);
        if (names.Length == 0 || names.Any(address => !Public(address)))
            throw new HttpRequestException("The website icon address is outside the permitted public ranges.");
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(names, context.DnsEndPoint.Port, token).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }

    internal static bool Public(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var bytes = address.GetAddressBytes();
        if (bytes.Length == 4)
        {
            var a = bytes[0];
            var b = bytes[1];
            var c = bytes[2];
            return a > 0 && a < 224 && a is not (10 or 127) &&
                !(a == 100 && b is >= 64 and <= 127 || a == 169 && b == 254 ||
                    a == 172 && b is >= 16 and <= 31 || a == 192 && (b is 168 or 0 || b == 88 && c == 99) ||
                    a == 198 && (b is 18 or 19 || b == 51 && c == 100) || a == 203 && b == 0 && c == 113);
        }
        // Accept allocated global IPv6 unicast, excluding special-use, documentation,
        // and translation ranges within 2000::/3.
        return (bytes[0] & 0xe0) == 0x20 && !(bytes[0] == 0x20 &&
            (bytes[1] == 0x02 || bytes[1] == 0x01 && (bytes[2] <= 1 || bytes[2] == 0x0d && bytes[3] == 0xb8))) &&
            !(bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0);
    }
}
