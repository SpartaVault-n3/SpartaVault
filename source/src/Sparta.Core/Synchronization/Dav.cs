using System.Diagnostics;
using System.Net.Http;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace Sparta.Core;

// .NET Framework port of the tray's bounded GET, compare-and-replace and strict probe.
internal sealed class Dav(HttpClient client, Uri resource, PilotOperation? log = null, CancellationToken caller = default)
{
    public async Task<Snapshot?> Get(string stage, CancellationToken ct) => (await Read(stage, null, ct)).Snapshot;

    /// <summary>
    /// Reads the resource unless it still carries <paramref name="known"/>, a strong validator recorded with the last
    /// verified state. A 304 is accepted only when it is fresh and repeats exactly that strong ETag; anything else is
    /// reported as inconclusive so the caller falls back to an ordinary fresh GET.
    /// </summary>
    public Task<DavRead> GetUnlessMatch(string stage, EntityTagHeaderValue known, CancellationToken ct)
    {
        if (known.IsWeak || known.Tag == "*")
            throw new PilotFailure("invalid_if_none_match", "Conditional reads require a specific strong ETag.", stage);
        return Read(stage, known, ct);
    }

    /// <summary>
    /// One GET, accepted only when it proves the server's current content: a fresh (uncached) and unencoded body of the
    /// declared length, within the size limit, or a 304 that repeats exactly the strong validator that was sent.
    /// </summary>
    private async Task<DavRead> Read(string stage, EntityTagHeaderValue? known, CancellationToken ct)
    {
        var elapsed = Stopwatch.StartNew();
        using var request = Request(HttpMethod.Get);
        if (known is not null) request.Headers.IfNoneMatch.Add(known);
        var requestId = Guid.NewGuid().ToString("N");
        using var response = await Send(request, stage, ct, requestId);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return new(null, DavReadStatus.Missing);
        if (known is not null && response.StatusCode == HttpStatusCode.NotModified)
        {
            var (current, currentClass) = ReadTag(HeaderValues(response.Headers, "ETag"));
            var cachedValidation = Cached(response);
            var confirmed = !cachedValidation && currentClass == "strong" && Equals(current, known);
            log?.Write("http_not_modified", ("stage", stage), ("request_id", requestId), ("cached", cachedValidation),
                ("etag_class", currentClass), ("etag_matched", Equals(current, known)),
                ("result", confirmed ? "unchanged" : "inconclusive"), ("duration_ms", elapsed.ElapsedMilliseconds));
            if (cachedValidation)
                throw new PilotFailure("webdav_cached_response", "A cached WebDAV response cannot verify the current vault.", stage);
            return new(null, confirmed ? DavReadStatus.NotModified : DavReadStatus.Inconclusive);
        }
        if (response.StatusCode != HttpStatusCode.OK)
            throw StatusFailure(response.StatusCode, stage, known is null ? "200 or 404" : "200, 304 or 404");

        var explicitlyCached = Cached(response);
        log?.Write("http_freshness", ("stage", stage), ("cached", explicitlyCached));
        if (explicitlyCached)
            throw new PilotFailure("webdav_cached_response", "A cached WebDAV response cannot verify the current vault.", stage);

        var (tag, classification) = ReadTag(HeaderValues(response.Headers, "ETag"));
        var body = response.Content;
        var size = body?.Headers.ContentLength;
        if (body is null || body.Headers.ContentEncoding.Any() || size > Snapshot.MaxBytes)
            throw new PilotFailure("invalid_webdav_representation",
                "WebDAV returned missing, encoded, or oversized content.", stage);

        byte[] bytes;
        var transfer = Stopwatch.StartNew();
        try
        {
            using var stopRead = ct.Register(response.Dispose);
            using var stream = await body.ReadAsStreamAsync();
            bytes = await Snapshot.ReadBounded(stream, ct);
            ct.ThrowIfCancellationRequested();
        }
        catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or
            InvalidDataException or WebException or OperationCanceledException)
        {
            log?.Write("http_body_failed", ("stage", stage), ("request_id", requestId),
                ("network_phase", "response_body"), ("duration_ms", transfer.ElapsedMilliseconds),
                ("cancellation_source", CancellationSource(error, ct)), ("reason", PilotOperation.Describe(error, ct).Code));
            if (ct.IsCancellationRequested)
                throw new PilotFailure("network_timeout", "WebDAV timed out while reading the response.", stage);
            throw new PilotFailure("webdav_read_failed", "WebDAV did not deliver a complete, valid response body.", stage);
        }

        var snapshot = new Snapshot(bytes, tag, classification);
        log?.Write("http_body", ("stage", stage), ("request_id", requestId), ("bytes", bytes.Length),
            ("declared_bytes", size), ("sha256", snapshot.Hash), ("duration_ms", elapsed.ElapsedMilliseconds),
            ("body_ms", transfer.ElapsedMilliseconds));
        if (size is long expected && expected != bytes.LongLength)
            throw new PilotFailure("webdav_length_mismatch", "WebDAV response size did not match Content-Length.", stage);
        return new(snapshot, DavReadStatus.Body);
    }

    private static bool Cached(HttpResponseMessage response)
    {
        var age = HeaderValues(response.Headers, "Age");
        var cache = HeaderValues(response.Headers, "Cache-Status").Concat(HeaderValues(response.Headers, "CF-Cache-Status")).ToArray();
        return age.Any(value => !long.TryParse(value, out var seconds) || seconds != 0) ||
            cache.Any(value => value.Split(new[] { ' ', ';', ',', '=' }, StringSplitOptions.RemoveEmptyEntries)
                .Any(token => new[] { "HIT", "STALE", "UPDATING", "REVALIDATED" }.Contains(token, StringComparer.OrdinalIgnoreCase)));
    }

    public Task<HttpStatusCode> Replace(byte[] bytes, EntityTagHeaderValue tag, string stage, CancellationToken ct,
        bool allowWeak = false, bool independentConnection = false)
    {
        if ((tag.IsWeak && !allowWeak) || tag.Tag == "*")
            throw new PilotFailure("invalid_if_match", "Publishing requires a verified, specific ETag.", stage);
        return Put(bytes, tag, stage, ct, independentConnection: independentConnection);
    }

    public Task<HttpStatusCode> ReplaceUnconditionally(byte[] bytes, CancellationToken ct) =>
        Put(bytes, null, "publish", ct, createOnly: false);

    internal static bool ReplacementSucceeded(HttpStatusCode status) =>
        status is HttpStatusCode.OK or HttpStatusCode.NoContent;

    private async Task<HttpStatusCode> Put(byte[] bytes, EntityTagHeaderValue? tag, string stage, CancellationToken ct,
        bool createOnly = true, bool independentConnection = false)
    {
        using var request = Request(HttpMethod.Put);
        if (tag is not null)
            request.Headers.IfMatch.Add(tag);
        else if (createOnly)
            request.Headers.IfNoneMatch.Add(EntityTagHeaderValue.Any);
        if (independentConnection)
            request.Headers.ConnectionClose = true;
        request.Content = new ByteArrayContent(bytes);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = await Send(request, stage, ct, Guid.NewGuid().ToString("N"), log is null ? null : Snapshot.ComputeHash(bytes));
        if (response.StatusCode is not (HttpStatusCode.PreconditionFailed or HttpStatusCode.Created) && !ReplacementSucceeded(response.StatusCode))
            throw StatusFailure(response.StatusCode, stage, "200, 201, 204 or 412");
        return response.StatusCode;
    }

    public async Task<Snapshot?> Stabilize(Snapshot snapshot, string stage, SyncOptions options, CancellationToken ct,
        Action<Snapshot>? observe = null)
    {
        var originalHash = snapshot.Hash;
        var elapsed = Stopwatch.StartNew();
        for (var retry = 1; retry <= 3 && snapshot.TagClass == "weak"; retry++)
        {
            ct.ThrowIfCancellationRequested();
            await options.Delay(TimeSpan.FromSeconds(2), ct);
            var fresh = await Get(stage, ct);
            if (fresh is not null)
                observe?.Invoke(fresh);
            log?.Write("validator_stabilization", ("stage", stage), ("attempt", retry),
                ("elapsed_ms", elapsed.ElapsedMilliseconds), ("expected_sha256", originalHash),
                ("actual_sha256", fresh?.Hash), ("etag_class", fresh?.TagClass));
            if (fresh is null || fresh.Hash != originalHash)
                return fresh;
            snapshot = fresh;
        }
        return snapshot;
    }

    /// <summary>
    /// Finds out, on a throwaway file, whether this server really honours conditional writes: missing file, duplicate
    /// creation, wrong and stale validators, and two competing writes of which exactly one may win. The vault itself is
    /// never used for the test.
    /// </summary>
    public static async Task VerifyConditions(HttpClient client, Uri probeUri, CancellationToken ct, PilotOperation? log,
        bool weak = false, SyncOptions? options = null)
    {
        options ??= new SyncOptions(SyncMode.Intelligent);
        var probe = new Dav(client, probeUri, log);
        var initial = new byte[256];
        var left = new byte[256];
        var right = new byte[256];
        var next = new byte[256];
        using (var random = RandomNumberGenerator.Create())
        {
            random.GetBytes(initial);
            random.GetBytes(left);
            random.GetBytes(right);
            random.GetBytes(next);
        }

        var age = Stopwatch.StartNew();
        var validators = new HashSet<string>(StringComparer.Ordinal);
        var invalid = new EntityTagHeaderValue("\"probe-invalid-" + Guid.NewGuid().ToString("N") + "\"", weak);
        ProbeAssert(await probe.Get("probe_initial_missing", ct) is null, "probe_initial_missing", "404", "404", "200", log);
        // Preserve the original strong probe's missing-resource test.
        var missingTag = weak ? invalid : new EntityTagHeaderValue("\"spartasync-missing\"");
        VerifyStatus(await probe.Replace(initial, missingTag, "probe_if_match_missing", ct, weak),
            HttpStatusCode.PreconditionFailed, "probe_if_match_missing", log);
        ProbeAssert(await probe.Get("probe_still_missing", ct) is null, "probe_still_missing", "404", "404", "200", log);
        VerifyStatus(await probe.Put(initial, null, "probe_create_only", ct), HttpStatusCode.Created, "probe_create_only", log);
        age.Restart();
        log?.Write("probe_created", ("initial_sha256", Snapshot.ComputeHash(initial)));
        var baseline = await Readback(initial, "probe_read_created");
        VerifyStatus(await probe.Put(left, null, "probe_duplicate_create", ct),
            HttpStatusCode.PreconditionFailed, "probe_duplicate_create", log);
        await Readback(initial, "probe_read_after_duplicate", baseline);

        if (weak)
        {
            var accepted = await probe.Replace(next, baseline, "probe_weak_valid", ct, allowWeak: true);
            if (accepted == HttpStatusCode.PreconditionFailed)
                throw new PilotFailure("weak_condition_unsupported", "The server rejected a valid weak If-Match on the probe.",
                    "probe_weak_valid", conclusiveCapabilityFailure: true);
            ProbeAssert(ReplacementSucceeded(accepted), "probe_weak_valid", "200/204", ((int)accepted).ToString(),
                ((int)accepted).ToString(), log);
            age.Restart();
            var updated = await Readback(next, "probe_weak_read_updated");
            VerifyStatus(await probe.Replace(initial, baseline, "probe_weak_stale", ct, true),
                HttpStatusCode.PreconditionFailed, "probe_weak_stale", log);
            await Readback(next, "probe_weak_read_after_stale", updated);
            baseline = updated;
        }

        var baselineBytes = weak ? next : initial;
        VerifyStatus(await probe.Replace(left, invalid, "probe_if_match_incorrect", ct, weak),
            HttpStatusCode.PreconditionFailed, "probe_if_match_incorrect", log);
        await Readback(baselineBytes, "probe_read_after_incorrect", baseline);

        var results = await Task.WhenAll(probe.Replace(left, baseline, "probe_competing_left", ct, weak, true),
            probe.Replace(right, baseline, "probe_competing_right", ct, weak, true));
        var wonLeft = ReplacementSucceeded(results[0]);
        var wonRight = ReplacementSucceeded(results[1]);
        var oneReplacement = (wonLeft && results[1] == HttpStatusCode.PreconditionFailed) ||
            (wonRight && results[0] == HttpStatusCode.PreconditionFailed);
        var actual = $"{(int)results[0]}/{(int)results[1]}";
        ProbeAssert(oneReplacement, "probe_competing_results", "one 200/204 and one 412", actual, actual, log,
            conclusiveCapabilityFailure: wonLeft && wonRight);
        age.Restart();
        var winner = wonLeft ? left : right;
        var current = await Readback(winner, "probe_read_winner");
        VerifyStatus(await probe.Replace(initial, baseline, "probe_stale_write", ct, weak),
            HttpStatusCode.PreconditionFailed, "probe_stale_write", log);
        await Readback(winner, "probe_read_after_stale", current);
        log?.Write("conditional_probe_passed", ("capability", weak ? "non_standard_weak" : "strong"));

        async Task<EntityTagHeaderValue> Readback(byte[] expected, string stage, EntityTagHeaderValue? previous = null)
        {
            var read = await probe.Get(stage, ct);
            CheckReadback(read, expected, stage, log);
            if (!weak && read!.TagClass == "weak")
            {
                read = await probe.Stabilize(read, stage, options, ct);
                CheckReadback(read, expected, stage, log);
            }

            var tag = weak ? RequireWeakTag(read!, stage) : RequireStrongTag(read!, stage);
            if (previous is not null && !Equals(previous, tag))
                throw new PilotFailure("probe_validator_changed_without_write", "The probe validator changed unexpectedly.", stage);
            if (previous is null && !validators.Add(tag.Tag))
                throw new PilotFailure("probe_validator_reused", "Different probe contents reused the same opaque ETag.", stage);
            log?.Write("probe_validator", ("stage", stage), ("age_from_write_ack_ms", age.ElapsedMilliseconds),
                ("etag_class", read!.TagClass));
            return tag;
        }
    }

    /// <summary>
    /// Sends one request and logs its timing, status and TLS details. Addresses, credentials and content are never
    /// logged: validators and bodies appear only as hashes.
    /// </summary>
    private async Task<HttpResponseMessage> Send(HttpRequestMessage request, string stage, CancellationToken ct, string requestId, string? publicationHash = null)
    {
        var elapsed = Stopwatch.StartNew();
        if (log is not null)
        {
            if (request.Method == HttpMethod.Get) log.Gets++;
            if (request.Method == HttpMethod.Put) log.Puts++;
        }
        log?.Write("http_request", ("stage", stage), ("request_id", requestId), ("method", request.Method.Method),
            ("request_bytes", request.Content?.Headers.ContentLength ?? 0L),
            ("destination_kind", resource.IsLoopback ? "loopback" : resource.HostNameType.ToString()),
            ("timeout_ms", client.Timeout == Timeout.InfiniteTimeSpan ? null : (long?)client.Timeout.TotalMilliseconds),
            ("intended_sha256", request.Method == HttpMethod.Put ? publicationHash : null),
            ("dns_ms", "unavailable"), ("tcp_ms", "unavailable"), ("tls_ms", "unavailable"));
        var tlsBefore = VaultSync.Tls(client);
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        catch (Exception error) when (error is HttpRequestException or WebException or OperationCanceledException)
        {
            var failure = PilotOperation.Describe(error, ct);
            var networkError = (error as HttpRequestException)?.HttpRequestError;
            // No certificate was seen, so the handshake failed on protocol: check whether the server offers only TLS 1.2.
            if (networkError == HttpRequestError.SecureConnectionError && tlsBefore.Observed &&
                VaultSync.Tls(client).Handshakes == tlsBefore.Handshakes &&
                await VaultSync.OffersOnlyLegacyTls(resource, ct).ConfigureAwait(false))
                failure = new("tls_version_unsupported",
                    "The WebDAV server offers only TLS 1.2. Sparta requires TLS 1.3. Enable TLS 1.3 on the server.");
            var phase = networkError switch
            {
                HttpRequestError.NameResolutionError => "dns",
                HttpRequestError.ConnectionError => "connection",
                HttpRequestError.SecureConnectionError => "tls",
                _ => "before_response_headers"
            };
            var socket = (error.InnerException as System.Net.Sockets.SocketException)?.SocketErrorCode.ToString();
            log?.Write("http_failed", ("stage", stage), ("request_id", requestId), ("method", request.Method.Method),
                ("duration_ms", elapsed.ElapsedMilliseconds), ("network_phase", phase), ("network_error", networkError?.ToString()),
                ("socket_error", socket), ("exception_type", error.GetType().Name), ("hresult", error.HResult),
                ("cancellation_source", CancellationSource(error, ct)), ("reason", failure.Code));
            throw new PilotFailure(failure.Code, failure.Message, stage);
        }

        var tls = VaultSync.Tls(client);
        var raw = HeaderValues(response.Headers, "ETag");
        var (responseTag, tagClass) = ReadTag(raw);
        var edge = HeaderValues(response.Headers, "CF-Ray");
        var ray = edge.Length == 1 && CloudflareRay.IsMatch(edge[0])
            ? edge[0] : null;
        var cacheHeaders = HeaderValues(response.Headers, "CF-Cache-Status");
        string? cache = cacheHeaders.Length == 1 ? cacheHeaders[0].ToUpperInvariant() : null;
        if (cache is not ("HIT" or "MISS" or "EXPIRED" or "STALE" or "BYPASS" or "REVALIDATED" or "UPDATING" or "DYNAMIC")) cache = null;
        log?.Write("http_response", ("stage", stage), ("request_id", requestId), ("method", request.Method.Method),
            ("status", (int)response.StatusCode), ("expected_status", ExpectedStatus(stage)), ("http_version", response.Version.ToString()),
            ("connection_reused", tls.Observed ? tls.Handshakes == tlsBefore.Handshakes : "unavailable"),
            ("tls_protocol", tls.Observed ? tls.Protocol ?? "unavailable" : "unavailable"),
            ("tls_cipher", tls.Observed ? tls.Cipher ?? "unavailable" : "unavailable"), ("handshake_count", tls.Observed ? tls.Handshakes : null),
            ("duration_ms", elapsed.ElapsedMilliseconds), ("response_bytes", response.Content?.Headers.ContentLength),
            ("etag_class", tagClass), ("cf_ray", ray), ("cf_cache_status", cache),
            ("etag_sha256", responseTag is null ? null : Snapshot.ComputeHash(System.Text.Encoding.UTF8.GetBytes(responseTag.ToString()))),
            ("intended_sha256", publicationHash),
            ("date_utc", response.Headers.Date?.UtcDateTime.ToString("O")),
            ("last_modified_utc", response.Content?.Headers.LastModified?.UtcDateTime.ToString("O")),
            ("age_seconds", response.Headers.Age?.TotalSeconds),
            ("cache_no_store", response.Headers.CacheControl?.NoStore), ("cache_no_cache", response.Headers.CacheControl?.NoCache),
            ("retry_after_seconds", response.Headers.RetryAfter?.Delta?.TotalSeconds),
            ("retry_after_utc", response.Headers.RetryAfter?.Date?.UtcDateTime.ToString("O")),
            ("authentication", response.StatusCode == HttpStatusCode.Unauthorized ? "rejected" :
                response.StatusCode == HttpStatusCode.Forbidden ? "forbidden" : response.IsSuccessStatusCode ? "request_accepted" : "unavailable"),
            ("precondition", request.Headers.IfMatch.Count > 0 ? (request.Headers.IfMatch.Any(tag => tag.IsWeak) ? "If-Match weak" : "If-Match strong") :
                request.Headers.IfNoneMatch.Count > 0 ? (request.Method == HttpMethod.Get ? "If-None-Match strong" : "If-None-Match: *") :
                request.Method == HttpMethod.Put ? "unconditional" : null));
        return response;
    }

    // The header is the server's text. This pattern runs in linear time whatever the text is.
    private static readonly System.Text.RegularExpressions.Regex CloudflareRay = new(@"^[0-9a-fA-F]{16,32}-[A-Za-z]{3}\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.NonBacktracking);

    private string? CancellationSource(Exception error, CancellationToken token)
    {
        if (caller.IsCancellationRequested) return "caller";
        if (token.IsCancellationRequested) return caller.CanBeCanceled ? "operation_deadline" : "token_cancelled";
        if (error is OperationCanceledException) return error.InnerException is TimeoutException ? "http_client_timeout" : "unavailable";
        return null;
    }

    private HttpRequestMessage Request(HttpMethod method)
    {
        var request = new HttpRequestMessage(method, resource);
        request.Headers.AcceptEncoding.Add(new StringWithQualityHeaderValue("identity"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true, NoTransform = true, MaxAge = TimeSpan.Zero };
        return request;
    }

    private static string[] HeaderValues(HttpHeaders? headers, string name) =>
        headers is not null && headers.TryGetValues(name, out var values) ? values.ToArray() : [];

    private static (EntityTagHeaderValue?, string) ReadTag(string[] values)
    {
        if (values.Length == 0)
            return (null, "missing");
        if (values.Length != 1)
            return (null, "multiple");
        if (!EntityTagHeaderValue.TryParse(values[0], out var tag))
            return (null, "malformed");
        if (tag.Tag == "*")
            return (tag, "wildcard");
        return (tag, tag.IsWeak ? "weak" : "strong");
    }

    internal static EntityTagHeaderValue RequireStrongTag(Snapshot snapshot, string stage)
    {
        if (snapshot.TagClass == "strong" && snapshot.Tag is { IsWeak: false } tag)
            return tag;
        var reason = snapshot.TagClass switch
        {
            "weak" => "WebDAV returned a weak ETag. Publishing requires a strong ETag.",
            "missing" => "WebDAV omitted the ETag. Publishing requires a strong ETag.",
            _ => "WebDAV returned an invalid or ambiguous ETag."
        };
        throw new PilotFailure("etag_" + snapshot.TagClass, reason, stage);
    }

    private static EntityTagHeaderValue RequireWeakTag(Snapshot snapshot, string stage)
    {
        if (snapshot.TagClass == "weak" && snapshot.Tag is { IsWeak: true } tag)
            return tag;
        throw new PilotFailure("weak_probe_validator_unavailable",
            "The probe did not retain a weak validator. Weak conditional protection was not established.", stage);
    }

    private static void CheckReadback(Snapshot? snapshot, byte[] expected, string stage, PilotOperation? log)
    {
        var matched = snapshot?.Bytes.SequenceEqual(expected) == true;
        log?.Write("probe_readback_verification", ("stage", stage), ("matched", matched),
            ("expected_bytes", expected.Length), ("actual_bytes", snapshot?.Bytes.Length),
            ("expected_sha256", Snapshot.ComputeHash(expected)), ("actual_sha256", snapshot?.Hash),
            ("etag_class", snapshot?.TagClass));
        if (snapshot is null)
            throw new PilotFailure("probe_readback_missing", "The conditional-write probe file disappeared after a write.", stage);
        if (!matched)
            throw new PilotFailure("probe_payload_mismatch", "The conditional-write probe returned different bytes from those sent.", stage);
    }

    private static void VerifyStatus(HttpStatusCode actual, HttpStatusCode expected, string stage, PilotOperation? log) =>
        ProbeAssert(actual == expected, stage, ((int)expected).ToString(), ((int)expected).ToString(), ((int)actual).ToString(), log);

    private static void ProbeAssert(bool matched, string stage, string expected, string success, string otherwise, PilotOperation? log,
        bool conclusiveCapabilityFailure = false)
    {
        var actual = matched ? success : otherwise;
        log?.Write("probe_verification", ("stage", stage), ("matched", matched), ("expected", expected), ("actual", actual));
        if (!matched)
            throw new PilotFailure("probe_precondition_failed",
                $"Conditional-write probe failed at {stage}. Expected {expected}, received {actual}.", stage, conclusiveCapabilityFailure);
    }

    private static string ExpectedStatus(string stage) => stage switch
    {
        "probe_initial_missing" or "probe_still_missing" => "404",
        "probe_if_match_missing" or "probe_duplicate_create" or "probe_stale_write" or "probe_weak_stale" or "probe_if_match_incorrect" => "412",
        "probe_create_only" => "201",
        "probe_competing_left" or "probe_competing_right" => "one 200/204 and one 412 across both requests",
        "probe_weak_valid" => "200/204",
        "publish" => "200/204, or 412 if precondition failed",
        _ => "200"
    };

    internal const int MaxListingBytes = 1024 * 1024;
    internal const int MaxListedFiles = 500;
    private static readonly HttpMethod Propfind = new("PROPFIND");

    /// <summary>
    /// D-095-09: lists the KDBX files directly inside this folder (PROPFIND, Depth 1). Read-only metadata: no vault
    /// contents are read or trusted here, and every file the user picks is then downloaded and authenticated as usual.
    /// The response is bounded, DTDs and external entities are refused, cached answers are rejected, and only direct
    /// children on the same origin are returned.
    /// </summary>
    public async Task<IReadOnlyList<RemoteVaultFile>> ListFolder(string stage, CancellationToken ct)
    {
        using var request = Request(Propfind);
        request.Headers.Add("Depth", "1");
        request.Content = new StringContent("""
            <?xml version="1.0" encoding="utf-8"?>
            <propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>
            """, System.Text.Encoding.UTF8, "application/xml");
        using var response = await Send(request, stage, ct, Guid.NewGuid().ToString("N"));
        if (response.StatusCode == HttpStatusCode.NotFound)
            throw new PilotFailure("remote_folder_missing", "No folder was found at this WebDAV address.", stage);
        if (response.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
            throw new PilotFailure("webdav_listing_unavailable", "This server does not list folder contents. Enter the file name instead.", stage);
        if ((int)response.StatusCode != 207)
            throw StatusFailure(response.StatusCode, stage, "207");
        if (Cached(response))
            throw new PilotFailure("webdav_cached_response", "A cached WebDAV response cannot list the current folder.", stage);
        var body = response.Content;
        if (body is null || body.Headers.ContentEncoding.Any() || body.Headers.ContentLength > MaxListingBytes)
            throw new PilotFailure("invalid_webdav_listing", "WebDAV returned a missing, encoded or oversized folder listing.", stage);
        byte[] bytes;
        using (var stream = await body.ReadAsStreamAsync(ct))
        using (var bounded = new MemoryStream())
        {
            var buffer = new byte[16384];
            int count;
            while ((count = await stream.ReadAsync(buffer, ct)) > 0)
            {
                if (bounded.Length + count > MaxListingBytes)
                    throw new PilotFailure("invalid_webdav_listing", "WebDAV returned an oversized folder listing.", stage);
                bounded.Write(buffer, 0, count);
            }
            bytes = bounded.ToArray();
        }
        try { return ParseListing(resource, bytes); }
        catch (System.Xml.XmlException)
        {
            throw new PilotFailure("invalid_webdav_listing", "WebDAV returned a folder listing Sparta could not read.", stage);
        }
    }

    /// <summary>
    /// Reads a PROPFIND answer. The server chooses the addresses in it, so each is resolved and kept only when it is a
    /// .kdbx file directly inside the requested folder on the same scheme, host and port.
    /// </summary>
    internal static IReadOnlyList<RemoteVaultFile> ParseListing(Uri folder, byte[] xml)
    {
        const string DavNamespace = "DAV:";
        var settings = new System.Xml.XmlReaderSettings
        {
            DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxListingBytes,
            IgnoreComments = true, IgnoreProcessingInstructions = true
        };
        System.Xml.Linq.XDocument document;
        using (var reader = System.Xml.XmlReader.Create(new MemoryStream(xml), settings))
            document = System.Xml.Linq.XDocument.Load(reader);
        System.Xml.Linq.XName Dav(string name) => System.Xml.Linq.XName.Get(name, DavNamespace);
        var files = new Dictionary<string, RemoteVaultFile>(StringComparer.Ordinal);
        foreach (var item in document.Root?.Elements(Dav("response")) ?? [])
        {
            if (item.Element(Dav("href"))?.Value.Trim() is not { Length: > 0 } href ||
                !Uri.TryCreate(folder, href, out var location) ||
                location.Scheme != folder.Scheme || !string.Equals(location.IdnHost, folder.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                location.Port != folder.Port || location.Query.Length != 0 || location.Fragment.Length != 0 ||
                location.Segments.Length != folder.Segments.Length + 1 ||
                !location.AbsolutePath.StartsWith(folder.AbsolutePath, StringComparison.Ordinal))
                continue;
            var name = Uri.UnescapeDataString(location.Segments[^1]);
            if (!name.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) || name.IndexOfAny(['/', '\\']) >= 0) continue;
            var properties = item.Elements(Dav("propstat"))
                .Where(state => state.Element(Dav("status"))?.Value.Contains(" 200 ", StringComparison.Ordinal) != false)
                .Select(state => state.Element(Dav("prop"))).OfType<System.Xml.Linq.XElement>().ToArray();
            if (properties.Any(prop => prop.Element(Dav("resourcetype"))?.Element(Dav("collection")) is not null)) continue;
            long? size = long.TryParse(properties.Select(prop => prop.Element(Dav("getcontentlength"))?.Value).FirstOrDefault(value => value is not null),
                System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var length) ? length : null;
            DateTimeOffset? modified = DateTimeOffset.TryParse(properties.Select(prop => prop.Element(Dav("getlastmodified"))?.Value)
                .FirstOrDefault(value => value is not null), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var when) ? when : null;
            string endpoint;
            try { endpoint = VaultSync.ParseResource(location.AbsoluteUri).AbsoluteUri; }
            catch (PilotFailure) { continue; }
            files.TryAdd(endpoint, new(name, endpoint, size, modified));
            if (files.Count >= MaxListedFiles) break;
        }
        return files.Values.OrderBy(file => file.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static PilotFailure StatusFailure(HttpStatusCode status, string stage, string expected) => status switch
    {
        HttpStatusCode.Unauthorized => new("webdav_authentication_failed", "WebDAV rejected the username or password (HTTP 401).", stage),
        HttpStatusCode.Forbidden => new("webdav_access_denied", "WebDAV denied access (HTTP 403). Check the account's permissions.", stage),
        HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests or >= HttpStatusCode.InternalServerError =>
            new("webdav_unavailable", $"WebDAV is temporarily unavailable (HTTP {(int)status}).", stage),
        _ => new("unexpected_http_status", $"WebDAV returned HTTP {(int)status}. Expected {expected}.", stage)
    };
}

/// <summary>A KDBX file listed in a WebDAV folder: metadata only, never trusted as vault contents.</summary>
public sealed record RemoteVaultFile(string Name, string Endpoint, long? Bytes, DateTimeOffset? Modified);

/// <summary>Outcome of a WebDAV read (body, not modified, missing, refused).</summary>
internal enum DavReadStatus { Body, Missing, NotModified, Inconclusive }

/// <summary>A WebDAV read result: status plus the snapshot when one was read.</summary>
internal readonly record struct DavRead(Snapshot? Snapshot, DavReadStatus Status);

/// <summary>
/// An immutable, size-bounded copy of encrypted KDBX bytes with its hash and validator; the unit passed between
/// transport, recovery and reconciliation.
/// </summary>
internal sealed class Snapshot(byte[] bytes, EntityTagHeaderValue? tag = null, string tagClass = "missing")
{
    public const int MaxBytes = 64 * 1024 * 1024;
    private static readonly byte[] Signature = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
    public byte[] Bytes { get; } = bytes;
    public EntityTagHeaderValue? Tag { get; } = tag;
    public string Hash { get; } = ComputeHash(bytes);
    public string TagClass { get; } = tagClass;

    public static void RequireVault(byte[] bytes)
    {
        if (bytes.Length < 12 || !bytes.Take(Signature.Length).SequenceEqual(Signature))
            throw new InvalidDataException("Expected a KDBX file.");
    }

    public static async Task<byte[]> ReadBounded(Stream source, CancellationToken ct)
    {
        using var result = new MemoryStream();
        var buffer = new byte[81920];
        while (true)
        {
            var count = await source.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false);
            if (count == 0)
                return result.ToArray();
            if (result.Length + count > MaxBytes)
                throw new InvalidDataException("File exceeds the 64 MiB limit.");
            result.Write(buffer, 0, count);
        }
    }

    internal static string ComputeHash(byte[] data)
    {
        using var sha = SHA256.Create();
        return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
    }
}
