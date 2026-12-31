using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using Sparta.Core;

/// <summary>Checks of the HTTP requests sync sends (methods, headers, request budgets) against a loopback server.</summary>
internal static class WireChecks
{
    // Exercise raw responses and concurrent connections through the HTTP handler.
    public static async Task CheckFirstReadback()
    {
        await CheckFirstReadback(changeBytes: false);
        await CheckFirstReadback(changeBytes: true);
        await CheckCompetingSockets();
    }

    private static async Task CheckFirstReadback(bool changeBytes)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var replies = Serve(listener, changeBytes, deadline.Token);
            using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
            using var client = new HttpClient(handler);
            var uri = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/probe.bin");
            var records = new List<Dictionary<string, object?>>();
            try
            {
                await Dav.VerifyConditions(client, uri, deadline.Token, new PilotOperation(records.Add));
                throw new InvalidOperationException("The scripted probe should end at its injected failure.");
            }
            catch (PilotFailure error)
            {
                var expected = changeBytes ? "probe_payload_mismatch" : "unexpected_http_status";
                var stage = changeBytes ? "probe_read_created" : "probe_duplicate_create";
                if (error.Code != expected || error.Stage != stage)
                    throw new InvalidOperationException($"Wire check stopped at {error.Stage}/{error.Code}, expected {stage}/{expected}.");
            }
            await replies;
            var readback = records.Single(record => (string)record["event"]! == "probe_readback_verification");
            if ((bool)readback["matched"]! == changeBytes || (string?)readback["etag_class"] != "strong" ||
                !Equals(readback["actual_bytes"], 256))
                throw new InvalidOperationException("Wire readback evidence did not identify the scripted outcome.");
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task CheckCompetingSockets()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
            using var client = new HttpClient(handler);
            var resource = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/probe.bin");
            var dav = new Dav(client, resource);
            var exact = new EntityTagHeaderValue("\"fixture-opaque\"", isWeak: true);
            var responses = Task.WhenAll(
                dav.Replace(new byte[256], exact, "probe_competing_left", token, true, true),
                dav.Replace(new byte[256], exact, "probe_competing_right", token, true, true));
            using var stopListener = token.Register(listener.Stop);
            using var first = await listener.AcceptTcpClientAsync(deadline.Token);
            using var second = await listener.AcceptTcpClientAsync(deadline.Token);
            using var closeFirst = token.Register(first.Close);
            using var closeSecond = token.Register(second.Close);
            using var firstStream = first.GetStream();
            using var secondStream = second.GetStream();
            // Both connections deliver requests before either gets a final response.
            await Task.WhenAll(ReadPut(firstStream, token), ReadPut(secondStream, token));
            await Task.WhenAll(
                SendAscii(firstStream, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", token),
                SendAscii(secondStream, "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", token));
            var statuses = await responses;
            if (statuses.Count(status => status == HttpStatusCode.NoContent) != 1 ||
                statuses.Count(status => status == HttpStatusCode.PreconditionFailed) != 1)
                throw new InvalidOperationException("Expected a winner and rejected competing PUT on separate connections.");
        }
        finally { listener.Stop(); }

        async Task ReadPut(Stream stream, CancellationToken ct)
        {
            var header = await ReadHeader(stream, ct);
            if (!header.StartsWith("PUT ", StringComparison.Ordinal) ||
                header.IndexOf("If-Match: W/\"fixture-opaque\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                header.IndexOf("Connection: close", StringComparison.OrdinalIgnoreCase) < 0)
                throw new InvalidOperationException("Competing requests did not send the exact weak validator and connection directive.");
            if (header.IndexOf("Expect: 100-continue", StringComparison.OrdinalIgnoreCase) >= 0)
                await SendAscii(stream, "HTTP/1.1 100 Continue\r\n\r\n", ct);
            var payload = new byte[256];
            var read = 0;
            while (read < payload.Length)
            {
                var count = await stream.ReadAsync(payload, read, payload.Length - read, ct);
                if (count == 0)
                    throw new EndOfStreamException();
                read += count;
            }
        }
    }

    private static async Task Serve(TcpListener listener, bool changeBytes, CancellationToken ct)
    {
        byte[] created = [];
        var expected = new[]
        {
            ("GET", "", "404 Not Found"),
            ("PUT", "If-Match: \"spartasync-missing\"", "412 Precondition Failed"),
            ("GET", "", "404 Not Found"),
            ("PUT", "If-None-Match: *", "201 Created"),
            ("GET", "", "200 OK"),
            ("PUT", "If-None-Match: *", "405 Method Not Allowed")
        };
        for (var i = 0; i < expected.Length - (changeBytes ? 1 : 0); i++)
        {
            using var socket = await listener.AcceptTcpClientAsync(ct);
            using var stream = socket.GetStream();
            using var cancel = ct.Register(socket.Close);
            var header = await ReadHeader(stream, ct);
            var (method, condition, status) = expected[i];
            if (!header.StartsWith(method + " ", StringComparison.Ordinal) ||
                header.IndexOf(condition, StringComparison.OrdinalIgnoreCase) < 0 ||
                header.IndexOf("Accept-Encoding: identity", StringComparison.OrdinalIgnoreCase) < 0)
                throw new InvalidOperationException("Wire probe request did not match the scripted method, condition or encoding.");

            if (header.IndexOf("Expect: 100-continue", StringComparison.OrdinalIgnoreCase) >= 0)
                await SendAscii(stream, "HTTP/1.1 100 Continue\r\n\r\n", ct);
            if (method == "PUT")
            {
                var input = new byte[256];
                var offset = 0;
                while (offset < input.Length)
                {
                    var count = await stream.ReadAsync(input, offset, input.Length - offset, ct);
                    if (count == 0)
                        throw new EndOfStreamException();
                    offset += count;
                }
                if (i == 3)
                    created = input;
            }

            var body = i == 4 ? created : [];
            if (i == 4 && changeBytes)
                body[0] ^= 1;
            var headers = i == 4 ? "etag: \"100-661a9c123c8a5\"\r\ncf-ray: sample-fixture\r\n" : "";
            await SendAscii(stream, $"HTTP/1.1 {status}\r\n{headers}Cache-Control: no-store\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n", ct);
            if (body.Length > 0)
                await stream.WriteAsync(body, 0, body.Length, ct);
        }
    }

    private static async Task<string> ReadHeader(Stream stream, CancellationToken ct)
    {
        var header = new StringBuilder();
        var next = new byte[1];
        while (header.Length < 8192 && await stream.ReadAsync(next, 0, 1, ct) == 1)
        {
            header.Append((char)next[0]);
            var count = header.Length;
            if (count >= 4 && header[count - 4] == '\r' && header[count - 3] == '\n' &&
                header[count - 2] == '\r' && header[count - 1] == '\n')
                return header.ToString();
        }
        throw new InvalidDataException("Incomplete scripted HTTP header.");
    }

    private static Task SendAscii(Stream stream, string text, CancellationToken ct)
    {
        var bytes = Encoding.ASCII.GetBytes(text);
        return stream.WriteAsync(bytes, 0, bytes.Length, ct);
    }
}
