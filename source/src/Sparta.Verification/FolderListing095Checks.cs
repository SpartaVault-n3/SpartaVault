using System.Net;
using System.Net.Http;
using System.Text;
using Sparta.Core;

internal static partial class CoreChecks
{
    // D-095-09: listing a WebDAV folder is read-only metadata, bounded, and returns only direct KDBX children.
    private static async Task Check095FolderListing()
    {
        var folder = new Uri("https://example.test/vaults/");
        const string Listing = """
            <?xml version="1.0" encoding="utf-8"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response><d:href>/vaults/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/vaults/Pilot%20KDBX.kdbx</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>1112</d:getcontentlength><d:getlastmodified>Fri, 11 Dec 2026 14:00:00 GMT</d:getlastmodified></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>https://example.test/vaults/Family.KDBX</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/vaults/notes.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/vaults/archive.kdbx/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/vaults/old/nested.kdbx</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/other/elsewhere.kdbx</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>https://attacker.test/vaults/foreign.kdbx</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
              <d:response><d:href>/vaults/a%2Fb.kdbx</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
            </d:multistatus>
            """;
        var listed = await List(folder, new ListingFixture(Listing));
        Require(listed.Select(file => file.Name).SequenceEqual(["Family.KDBX", "Pilot KDBX.kdbx"]) &&
            listed[1].Endpoint == "https://example.test/vaults/Pilot%20KDBX.kdbx" && listed[1].Bytes == 1112 &&
            listed[1].Modified == new DateTimeOffset(2026, 12, 11, 14, 0, 0, TimeSpan.Zero) && listed[0].Bytes is null,
            "a folder listing returns only direct KDBX children on the same origin, with their size and date");

        var dtd = """<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]><d:multistatus xmlns:d="DAV:"/>""";
        Require(await Code(folder, new ListingFixture(dtd)) == "invalid_webdav_listing", "a folder listing refuses DTDs and external entities");
        Require(await Code(folder, new ListingFixture(new string(' ', Dav.MaxListingBytes + 1))) == "invalid_webdav_listing",
            "a folder listing is bounded");
        Require(await Code(folder, new ListingFixture(Listing) { Age = "60" }) == "webdav_cached_response",
            "a cached folder listing is rejected");
        Require(await Code(folder, new ListingFixture(null) { Status = HttpStatusCode.MethodNotAllowed }) == "webdav_listing_unavailable" &&
            await Code(folder, new ListingFixture(null) { Status = HttpStatusCode.Unauthorized }) == "webdav_authentication_failed" &&
            await Code(folder, new ListingFixture(null) { Status = HttpStatusCode.NotFound }) == "remote_folder_missing",
            "a folder listing reports unsupported servers, rejected credentials and missing folders");
        var fixture = new ListingFixture(Listing);
        await List(folder, fixture);
        Require(fixture.Methods.SequenceEqual(["PROPFIND"]) && fixture.Depth == "1" && fixture.NoCache,
            "a folder listing sends one fresh PROPFIND with Depth 1 and nothing else");

        Require(VaultSync.VaultInFolder("https://example.test/vaults", "Pilot KDBX.kdbx").AbsoluteUri ==
            "https://example.test/vaults/Pilot%20KDBX.kdbx", "a vault address joins the folder and the escaped file name");
        foreach (var (address, name) in new[] { ("http://example.test/vaults/", "a.kdbx"), ("https://user@example.test/", "a.kdbx"),
            ("https://example.test/?q", "a.kdbx"), ("https://example.test/", "a.txt"), ("https://example.test/", "../a.kdbx"),
            ("https://example.test/", "a/b.kdbx") })
        {
            var refused = false;
            try { VaultSync.VaultInFolder(address, name); }
            catch (IOException) { refused = true; }
            Require(refused, "a vault address refuses insecure folders and unsafe file names");
        }
    }

    private static async Task<IReadOnlyList<RemoteVaultFile>> List(Uri folder, HttpMessageHandler transport)
    {
        using var client = new HttpClient(transport, disposeHandler: false);
        return await VaultSession.ListRemoteVaultsAsync(folder.AbsoluteUri, client, default);
    }

    private static async Task<string?> Code(Uri folder, HttpMessageHandler transport)
    {
        try { await List(folder, transport); return null; }
        catch (IOException error) { return PilotOperation.Describe(error).Code; }
    }

    private sealed class ListingFixture(string? body) : HttpMessageHandler
    {
        public HttpStatusCode Status = (HttpStatusCode)207;
        public string? Age;
        public readonly List<string> Methods = [];
        public string? Depth;
        public bool NoCache;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Methods.Add(request.Method.Method);
            Depth = request.Headers.TryGetValues("Depth", out var depth) ? string.Join(",", depth) : null;
            NoCache = request.Headers.CacheControl?.NoCache == true;
            var response = new HttpResponseMessage(Status);
            if (body is not null) response.Content = new StringContent(body, Encoding.UTF8, "application/xml");
            if (Age is not null) response.Headers.Add("Age", Age);
            return Task.FromResult(response);
        }
    }
}
