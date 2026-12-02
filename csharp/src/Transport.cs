using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace Fidelir.Tsa;

/// <summary>One HTTP exchange performed by the SDK (docs/sdk-contract.md §5).
/// <para><c>PinnedAddresses</c> carries the addresses validated by the network policy for
/// certificate-embedded URLs: the built-in transport dials one of them (TLS SNI and Host stay the
/// URL host), so the DNS answer checked by the policy is the answer used for the connection.</para></summary>
public sealed record HttpRequest(string Method, string Url, byte[]? Body, string? ContentType, int MaxBytes, TimeSpan Timeout,
    IReadOnlyList<IPAddress>? PinnedAddresses = null);

/// <summary>
/// Performs a request and returns the body of a 200 response. Must throw <see cref="TransportException"/> on any
/// other status, redirect, timeout, or a body longer than <see cref="HttpRequest.MaxBytes"/>.
/// Plug in proxies, mTLS, or test doubles here.
/// </summary>
public delegate Task<byte[]> Transport(HttpRequest request, CancellationToken cancellationToken);

/// <summary>A network failure (as opposed to a verification failure).</summary>
public sealed class TransportException : Exception
{
    public TransportException(string message) : base(message) { }
}

/// <summary>Built-in transport: no redirects, no environment proxies, bounded body.</summary>
public static class DefaultTransport
{
    private static readonly HttpRequestOptionsKey<IReadOnlyList<IPAddress>> PinnedKey = new("Fidelir.PinnedAddresses");

    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectCallback = async (ctx, ct) =>
        {
            // With pinned addresses (policy-validated for certificate-embedded URLs) dial exactly
            // those; otherwise resolve and dial as the default handler would.
            IReadOnlyList<IPAddress> addrs;
            if (ctx.InitialRequestMessage?.Options.TryGetValue(PinnedKey, out var pinned) == true && pinned is { Count: > 0 })
                addrs = pinned;
            else
                addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct).ConfigureAwait(false);
            Exception? last = null;
            foreach (var ip in addrs)
            {
                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(ip, ctx.DnsEndPoint.Port), ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch (Exception ex) { last = ex; socket.Dispose(); }
            }
            throw last ?? new SocketException((int)SocketError.NotConnected);
        },
    })
    {
        Timeout = System.Threading.Timeout.InfiniteTimeSpan,
    };

    public static async Task<byte[]> SendAsync(HttpRequest r, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(r.Timeout);
        try
        {
            using var msg = new HttpRequestMessage(new HttpMethod(r.Method), r.Url);
            if (r.PinnedAddresses is { Count: > 0 }) msg.Options.Set(PinnedKey, r.PinnedAddresses);
            msg.Headers.UserAgent.ParseAdd(FidelirTsa.UserAgent);
            if (r.Body is not null)
            {
                msg.Content = new ByteArrayContent(r.Body);
                if (r.ContentType is not null)
                    msg.Content.Headers.ContentType = new MediaTypeHeaderValue(r.ContentType);
            }
            using var resp = await Client.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (resp.StatusCode != HttpStatusCode.OK)
                throw new TransportException($"{r.Method} {r.Url} returned HTTP {(int)resp.StatusCode}");
            await using var body = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
            using var ms = new MemoryStream();
            var buf = new byte[64 * 1024];
            int n;
            while ((n = await body.ReadAsync(buf, cts.Token).ConfigureAwait(false)) > 0)
            {
                if (ms.Length + n > r.MaxBytes)
                    throw new TransportException($"{r.Method} {r.Url} response exceeded {r.MaxBytes} byte limit");
                ms.Write(buf, 0, n);
            }
            return ms.ToArray();
        }
        catch (TransportException) { throw; }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransportException($"{r.Method} {r.Url} failed: timed out after {r.Timeout.TotalSeconds:0.###}s");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException or UriFormatException)
        {
            throw new TransportException($"{r.Method} {r.Url} failed: {ex.Message}");
        }
    }
}

internal sealed class Net
{
    public bool AllowHttp { get; init; }
    public bool AllowPrivateNetwork { get; init; }
    public TimeSpan Timeout { get; init; }
    public Transport? Transport { get; init; }
    public CancellationToken Ct { get; init; }

    public async Task<byte[]> FetchAsync(string method, string url, int maxBytes, byte[]? body = null, string? contentType = null,
        IReadOnlyList<IPAddress>? pinnedAddresses = null)
    {
        var req = new HttpRequest(method, url, body, contentType, maxBytes, Timeout, pinnedAddresses);
        byte[] data;
        try
        {
            data = await (Transport ?? DefaultTransport.SendAsync)(req, Ct).ConfigureAwait(false);
        }
        catch (TransportException) { throw; }
        catch (OperationCanceledException) when (Ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            throw new TransportException($"{method} {url} failed: {ex.Message}");
        }
        if (data is null || data.Length > maxBytes)
            throw new TransportException($"{method} {url} response exceeded {maxBytes} byte limit");
        return data;
    }

    /// <summary>The reason a certificate-embedded URL is blocked, or null. DNS failure throws TransportException.</summary>
    public async Task<string?> PolicyViolationAsync(string url)
        => (await PolicyCheckAsync(url).ConfigureAwait(false)).Reason;

    /// <summary>
    /// (Block reason, validated addresses) for a certificate-embedded URL. The addresses are the DNS
    /// answers that passed the policy; callers pin them for the fetch. With AllowPrivateNetwork the
    /// policy is waived and no addresses are pinned. DNS failure throws TransportException.
    /// </summary>
    public async Task<(string? Reason, IReadOnlyList<IPAddress>? Addresses)> PolicyCheckAsync(string url)
    {
        if (!UrlUtil.Split(url, out string scheme, out string host) || (scheme != "http" && scheme != "https") || host.Length == 0)
            return ("unsupported URL scheme", null);
        if (scheme == "http" && !AllowHttp)
            return ("plain HTTP not allowed", null);
        if (AllowPrivateNetwork)
            return (null, null);
        IPAddress[] addrs;
        if (IPAddress.TryParse(host, out var literal))
        {
            addrs = new[] { literal };
        }
        else
        {
            try
            {
                addrs = await Dns.GetHostAddressesAsync(host, Ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                throw new TransportException($"cannot resolve host {host}: {ex.Message}");
            }
        }
        foreach (var a in addrs)
            if (UrlUtil.BlockedIp(a))
                return ($"non-public address {UrlUtil.FormatIp(a)}", null);
        return (null, addrs);
    }
}

internal static class UrlUtil
{
    /// <summary>Lower-case scheme and host per RFC 3986 authority syntax.</summary>
    public static bool Split(string url, out string scheme, out string host)
    {
        scheme = host = "";
        int colon = url.IndexOf(':');
        if (colon <= 0) return false;
        string s = url[..colon];
        foreach (char c in s)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.')) return false;
        scheme = s.ToLowerInvariant();
        string rest = url[(colon + 1)..];
        if (!rest.StartsWith("//", StringComparison.Ordinal)) return true;
        string after = rest[2..];
        int end = after.IndexOfAny(new[] { '/', '?', '#' });
        string authority = end < 0 ? after : after[..end];
        int at = authority.LastIndexOf('@');
        string hostport = at >= 0 ? authority[(at + 1)..] : authority;
        string h;
        if (hostport.StartsWith('['))
        {
            int close = hostport.IndexOf(']');
            h = close < 0 ? hostport[1..] : hostport[1..close];
        }
        else
        {
            int p = hostport.IndexOf(':');
            h = p < 0 ? hostport : hostport[..p];
        }
        host = h.ToLowerInvariant();
        return true;
    }

    public static bool IsHttpUrl(string url) =>
        Split(url, out string s, out string h) && (s == "http" || s == "https") && h.Length > 0;

    private static readonly (uint Net, int Bits)[] V4 =
    {
        (0x00000000, 8), (0x0a000000, 8), (0x64400000, 10), (0x7f000000, 8), (0xa9fe0000, 16), (0xac100000, 12),
        (0xc0000000, 24), (0xc0a80000, 16), (0xc6120000, 15), (0xe0000000, 4), (0xf0000000, 4),
    };

    private static bool BlockedV4(byte[] b)
    {
        uint v = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        foreach (var (net, bits) in V4)
            if (v >> (32 - bits) == net >> (32 - bits)) return true;
        return false;
    }

    public static bool BlockedIp(IPAddress a)
    {
        if (a.AddressFamily == AddressFamily.InterNetwork)
            return BlockedV4(a.GetAddressBytes());
        if (a.IsIPv4MappedToIPv6)
            return BlockedV4(a.MapToIPv4().GetAddressBytes());
        byte[] b = a.GetAddressBytes();
        bool allZero = b.All(x => x == 0);
        bool loopback = b.Take(15).All(x => x == 0) && b[15] == 1;
        return allZero || loopback
            || (b[0] & 0xfe) == 0xfc
            || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
            || (b[0] == 0xfe && (b[1] & 0xc0) == 0xc0)
            || b[0] == 0xff;
    }

    public static string FormatIp(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) return "::ffff:" + a.MapToIPv4();
        string s = a.ToString();
        int pct = s.IndexOf('%');
        return pct >= 0 ? s[..pct] : s;
    }
}
