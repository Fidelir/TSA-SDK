# HTTP transport and network policy for certificate-embedded URLs (docs/sdk-contract.md §4, §5).

# A network failure (as opposed to a verification failure).
class TransportException : System.Exception {
    TransportException([string]$Message) : base($Message) {}
}

# One HTTP exchange performed by the SDK. A -Transport script block receives this object and must return the
# body of a 200 response as [byte[]] (use `return ,$bytes`), and throw on any other status, redirect, timeout,
# or a body longer than MaxBytes. Plug in proxies, mTLS, or test doubles here.
class FidelirHttpRequest {
    [string] $Method
    [string] $Url
    [byte[]] $Body
    [object] $ContentType
    [int] $MaxBytes
    [double] $TimeoutSec
    # Addresses validated by the network policy (docs/sdk-contract.md §5). The built-in transport dials
    # them directly; a custom transport receives them here but enforces pinning itself.
    [System.Net.IPAddress[]] $PinnedAddresses
}

# Built-in transport: no redirects, no environment proxies, no cookies, bounded body, overall deadline.
class FidelirDefaultTransport {
    hidden static [System.Net.Http.HttpClient] $Client = [FidelirDefaultTransport]::NewClient()

    hidden static [System.Net.Http.HttpClient] NewClient() {
        $h = [System.Net.Http.SocketsHttpHandler]::new()
        $h.AllowAutoRedirect = $false
        $h.UseProxy = $false
        $h.UseCookies = $false
        $h.AutomaticDecompression = [System.Net.DecompressionMethods]::None
        $h.PooledConnectionLifetime = [timespan]::FromMinutes(2)
        $c = [System.Net.Http.HttpClient]::new($h, $true)
        $c.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        return $c
    }

    static [byte[]] Send([FidelirHttpRequest]$r) {
        if ($null -ne $r.PinnedAddresses -and $r.PinnedAddresses.Length -gt 0) {
            return [FidelirDefaultTransport]::SendPinned($r)
        }
        $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($r.TimeoutSec))
        try {
            $msg = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($r.Method), $r.Url)
            try {
                $msg.Headers.UserAgent.ParseAdd([FidelirConfig]::UserAgent)
                if ($null -ne $r.Body) {
                    $msg.Content = [System.Net.Http.ByteArrayContent]::new($r.Body)
                    if ($null -ne $r.ContentType) {
                        $msg.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new([string]$r.ContentType)
                    }
                }
                $resp = [FidelirDefaultTransport]::Client.SendAsync($msg, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
                try {
                    if ([int]$resp.StatusCode -ne 200) {
                        throw [TransportException]::new("$($r.Method) $($r.Url) returned HTTP $([int]$resp.StatusCode)")
                    }
                    $body = $resp.Content.ReadAsStreamAsync($cts.Token).GetAwaiter().GetResult()
                    try {
                        $ms = [System.IO.MemoryStream]::new()
                        $buf = [byte[]]::new(64 * 1024)
                        while (($n = $body.ReadAsync($buf, 0, $buf.Length, $cts.Token).GetAwaiter().GetResult()) -gt 0) {
                            if ($ms.Length + $n -gt $r.MaxBytes) {
                                throw [TransportException]::new("$($r.Method) $($r.Url) response exceeded $($r.MaxBytes) byte limit")
                            }
                            $ms.Write($buf, 0, $n)
                        }
                        return $ms.ToArray()
                    } finally {
                        $body.Dispose()
                    }
                } finally {
                    $resp.Dispose()
                }
            } finally {
                $msg.Dispose()
            }
        } catch [TransportException] {
            throw
        } catch {
            $e = [Der]::Unwrap($_.Exception)
            if ($e -is [TransportException]) { throw $e }
            if ($e -is [System.OperationCanceledException]) {
                $secs = $r.TimeoutSec.ToString('0.###', [System.Globalization.CultureInfo]::InvariantCulture)
                throw [TransportException]::new("$($r.Method) $($r.Url) failed: timed out after ${secs}s")
            }
            throw [TransportException]::new("$($r.Method) $($r.Url) failed: $($e.Message)")
        } finally {
            $cts.Dispose()
        }
    }

    # Pinned exchange: dials each validated address directly; TLS SNI and the Host header keep the URL
    # host, mirroring the policy check (docs/sdk-contract.md §5: DNS rebinding defence).
    static [byte[]] SendPinned([FidelirHttpRequest]$r) {
        $label = "$($r.Method) $($r.Url)"
        $uri = [uri]$r.Url
        $isHttps = $uri.Scheme -ceq 'https'
        $port = $uri.Port
        $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($r.TimeoutSec))
        $lastError = $null
        try {
            foreach ($addr in $r.PinnedAddresses) {
                $tcp = $null
                $stream = $null
                try {
                    $tcp = [System.Net.Sockets.TcpClient]::new()
                    $tcp.ConnectAsync($addr, $port, $cts.Token).GetAwaiter().GetResult()
                    $stream = $tcp.GetStream()
                    if ($isHttps) {
                        $ssl = [System.Net.Security.SslStream]::new($stream, $false)
                        $stream = $ssl
                        $auth = [System.Net.Security.SslClientAuthenticationOptions]::new()
                        $auth.TargetHost = $uri.Host
                        $ssl.AuthenticateAsClient($auth, $cts.Token).GetAwaiter().GetResult()
                    }
                    return [FidelirDefaultTransport]::Exchange($r, $label, $uri, $stream, $cts)
                } catch [TransportException] {
                    throw
                } catch {
                    $e = [Der]::Unwrap($_.Exception)
                    if ($e -is [TransportException]) { throw $e }
                    if ($e -is [System.OperationCanceledException]) {
                        $secs = $r.TimeoutSec.ToString('0.###', [System.Globalization.CultureInfo]::InvariantCulture)
                        throw [TransportException]::new("$label failed: timed out after ${secs}s")
                    }
                    $lastError = $e.Message
                } finally {
                    if ($null -ne $stream) { try { $stream.Dispose() } catch {} }
                    if ($null -ne $tcp) { try { $tcp.Dispose() } catch {} }
                }
            }
            throw [TransportException]::new("$label failed: $lastError")
        } finally {
            $cts.Dispose()
        }
    }

    hidden static [byte[]] Exchange([FidelirHttpRequest]$r, [string]$label, [uri]$uri, [System.IO.Stream]$stream, [System.Threading.CancellationTokenSource]$cts) {
        $head = "$($r.Method) $($uri.PathAndQuery) HTTP/1.1`r`nHost: $($uri.Authority)`r`nUser-Agent: $([FidelirConfig]::UserAgent)`r`n"
        if ($null -ne $r.Body) {
            if ($null -ne $r.ContentType) { $head += "Content-Type: $([string]$r.ContentType)`r`n" }
            $head += "Content-Length: $($r.Body.Length)`r`n"
        }
        $head += "Connection: close`r`n`r`n"
        $headBytes = [System.Text.Encoding]::ASCII.GetBytes($head)
        $stream.WriteAsync($headBytes, 0, $headBytes.Length, $cts.Token).GetAwaiter().GetResult()
        if ($null -ne $r.Body) { $stream.WriteAsync($r.Body, 0, $r.Body.Length, $cts.Token).GetAwaiter().GetResult() }
        $stream.FlushAsync($cts.Token).GetAwaiter().GetResult()

        $buf = [byte[]]::new(8192)
        $raw = [System.IO.MemoryStream]::new()
        $body = [System.IO.MemoryStream]::new()
        $parseBody = $false
        $chunked = $false
        $status = -1
        $contentLength = $null
        $seen = 0
        while ($true) {
            $n = $stream.ReadAsync($buf, 0, $buf.Length, $cts.Token).GetAwaiter().GetResult()
            if ($n -le 0) {
                if (-not $parseBody) { throw [TransportException]::new("$label response headers incomplete") }
                break
            }
            if ($parseBody) {
                if ($raw.Length + $n -gt ($r.MaxBytes + 1048576)) {
                    throw [TransportException]::new("$label response exceeded $($r.MaxBytes) byte limit")
                }
                $raw.Write($buf, 0, $n)
                $seen += $n
                continue
            }
            $body.Write($buf, 0, $n)
            $bytes = $body.ToArray()
            $end = -1
            for ($i = 0; $i + 3 -lt $bytes.Length; $i++) {
                if ($bytes[$i] -eq 13 -and $bytes[$i + 1] -eq 10 -and $bytes[$i + 2] -eq 13 -and $bytes[$i + 3] -eq 10) { $end = $i; break }
            }
            if ($end -lt 0) {
                if ($bytes.Length -gt 65536) { throw [TransportException]::new("$label response headers too large") }
                continue
            }
            $statusText = [System.Text.Encoding]::ASCII.GetString($bytes, 0, $end)
            $lines = $statusText -split "`r`n"
            if ($lines.Length -eq 0 -or $lines[0] -notmatch '^HTTP/\S+ (\d{3})') {
                throw [TransportException]::new("$label returned malformed HTTP response")
            }
            $status = [int]$Matches[1]
            if ($status -ne 200) { throw [TransportException]::new("$label returned HTTP $status") }
            $transferChunked = $false
            for ($i = 1; $i -lt $lines.Length; $i++) {
                $colon = $lines[$i].IndexOf(':')
                if ($colon -lt 0) { continue }
                $name = $lines[$i].Substring(0, $colon).Trim().ToLowerInvariant()
                $value = $lines[$i].Substring($colon + 1).Trim()
                if ($name -ceq 'transfer-encoding' -and $value.ToLowerInvariant().Contains('chunked')) { $transferChunked = $true }
                if ($name -ceq 'content-length') {
                    try { $contentLength = [long]$value } catch { throw [TransportException]::new("$label returned malformed HTTP response") }
                }
            }
            $body = [System.IO.MemoryStream]::new()
            $restLen = $bytes.Length - ($end + 4)
            if ($restLen -gt 0) { $body.Write($bytes, $end + 4, $restLen) }
            $parseBody = $true
            $chunked = $transferChunked
            $seen = $restLen
            if ($null -ne $contentLength -and $contentLength -gt $r.MaxBytes) {
                throw [TransportException]::new("$label response exceeded $($r.MaxBytes) byte limit")
            }
        }
        if ($raw.Length -gt 0) { $done = $raw.ToArray() } else { $done = $body.ToArray() }
        # Body bytes accumulated may be chunk-encoded; decode when required.
        if ($chunked) { $done = [FidelirDefaultTransport]::Unchunk($done, $label, $r) }
        elseif ($null -ne $contentLength) {
            if ($done.Length -lt $contentLength) { throw [TransportException]::new("$label response body incomplete") }
            if ($done.Length -gt $contentLength) { $done = $done[0..([int]$contentLength - 1)] }
        }
        if ($done.Length -gt $r.MaxBytes) {
            throw [TransportException]::new("$label response exceeded $($r.MaxBytes) byte limit")
        }
        return $done
    }

    hidden static [byte[]] Unchunk([byte[]]$in, [string]$label, [FidelirHttpRequest]$r) {
        $text = [System.Text.Encoding]::ASCII.GetString($in)
        $crlf = "`r`n"
        $out = [System.IO.MemoryStream]::new()
        $pos = 0
        while ($true) {
            $idx = $text.IndexOf($crlf, $pos)
            if ($idx -lt 0) { throw [TransportException]::new("$label response body incomplete") }
            $sizeText = $text.Substring($pos, $idx - $pos).Trim().ToLowerInvariant()
            $semi = $sizeText.IndexOf(';')
            if ($semi -ge 0) { $sizeText = $sizeText.Substring(0, $semi) }
            $size = 0
            try { $size = [Convert]::ToInt64($sizeText, 16) } catch { throw [TransportException]::new("$label returned malformed chunk") }
            if ($size -eq 0) { break }
            $start = $idx + 2
            if ($start + $size -gt $in.Length) { throw [TransportException]::new("$label response body incomplete") }
            $out.Write($in, $start, [int]$size)
            if ($out.Length -gt $r.MaxBytes) {
                throw [TransportException]::new("$label response exceeded $($r.MaxBytes) byte limit")
            }
            $pos = $start + [int]$size + 2
            if ($pos -gt $text.Length) { throw [TransportException]::new("$label response body incomplete") }
        }
        return $out.ToArray()
    }
}


class Net {
    [bool] $AllowHttp
    [bool] $AllowPrivateNetwork
    [double] $TimeoutSec
    [scriptblock] $Transport

    Net([bool]$allowHttp, [bool]$allowPrivateNetwork, [double]$timeoutSec, [scriptblock]$transport) {
        $this.AllowHttp = $allowHttp
        $this.AllowPrivateNetwork = $allowPrivateNetwork
        $this.TimeoutSec = $timeoutSec
        $this.Transport = $transport
    }

    [byte[]] Fetch([string]$method, [string]$url, [int]$maxBytes, [byte[]]$body, [object]$contentType, [object]$pinned) {
        $req = [FidelirHttpRequest]::new()
        $req.Method = $method
        $req.Url = $url
        $req.Body = $body
        $req.ContentType = $contentType
        $req.MaxBytes = $maxBytes
        $req.TimeoutSec = $this.TimeoutSec
        if ($null -ne $pinned) { $req.PinnedAddresses = [System.Net.IPAddress[]]$pinned }
        $data = $null
        try {
            if ($null -eq $this.Transport) {
                $data = [FidelirDefaultTransport]::Send($req)
            } else {
                $out = $this.Transport.InvokeReturnAsIs($req)
                if ($out -is [byte[]]) { $data = $out }
                elseif ($null -ne $out) { $data = [byte[]]@($out) }
            }
        } catch [TransportException] {
            throw
        } catch {
            $e = [Der]::Unwrap($_.Exception)
            if ($e -is [TransportException]) { throw $e }
            throw [TransportException]::new("$method $url failed: $($e.Message)")
        }
        if ($null -eq $data -or $data.Length -gt $maxBytes) {
            throw [TransportException]::new("$method $url response exceeded $maxBytes byte limit")
        }
        return $data
    }

    [byte[]] Fetch([string]$method, [string]$url, [int]$maxBytes, [byte[]]$body, [object]$contentType) {
        return $this.Fetch($method, $url, $maxBytes, $body, $contentType, $null)
    }

    [byte[]] Get([string]$url, [int]$maxBytes) { return $this.Fetch('GET', $url, $maxBytes, $null, $null, $null) }

    [byte[]] GetPinned([string]$url, [int]$maxBytes, [object]$pinned) { return $this.Fetch('GET', $url, $maxBytes, $null, $null, $pinned) }

    # The reason a certificate-embedded URL is blocked, or $null. DNS failure throws TransportException.
    [object] PolicyViolation([string]$url) { return ([object[]]$this.PolicyCheck($url))[0] }

    # @(reason-or-$null, [System.Net.IPAddress[]] validated addresses (empty when blocked, waived or
    # non-dialable)): the built-in transport dials these addresses directly.
    [object] PolicyCheck([string]$url) {
        $parts = [UrlUtil]::Split($url)
        if ($null -eq $parts -or ($parts[0] -cne 'http' -and $parts[0] -cne 'https') -or $parts[1].Length -eq 0) {
            return @('unsupported URL scheme', @())
        }
        if ($parts[0] -ceq 'http' -and -not $this.AllowHttp) { return @('plain HTTP not allowed', @()) }
        if ($this.AllowPrivateNetwork) { return @($null, @()) }
        $hostName = $parts[1]
        $literal = $null
        $addrs = $null
        if ([System.Net.IPAddress]::TryParse($hostName, [ref]$literal)) {
            $addrs = @($literal)
        } else {
            try {
                $addrs = [System.Net.Dns]::GetHostAddresses($hostName)
            } catch {
                throw [TransportException]::new("cannot resolve host ${hostName}: $([Der]::Msg($_.Exception))")
            }
        }
        foreach ($a in $addrs) {
            if ([UrlUtil]::BlockedIp($a)) { return @("non-public address $([UrlUtil]::FormatIp($a))", @()) }
        }
        return @($null, $addrs)
    }
}

class UrlUtil {
    # @(lower-case scheme, lower-case host) per RFC 3986 authority syntax, or $null.
    static [string[]] Split([string]$url) {
        $colon = $url.IndexOf(':')
        if ($colon -le 0) { return $null }
        $s = $url.Substring(0, $colon)
        if ($s -cnotmatch '^[A-Za-z0-9+.\-]+\z') { return $null }
        $scheme = $s.ToLowerInvariant()
        $rest = $url.Substring($colon + 1)
        if (-not $rest.StartsWith('//', [StringComparison]::Ordinal)) { return @($scheme, '') }
        $after = $rest.Substring(2)
        $end = $after.IndexOfAny([char[]]@('/', '?', '#'))
        $authority = if ($end -lt 0) { $after } else { $after.Substring(0, $end) }
        $at = $authority.LastIndexOf('@')
        $hostport = if ($at -ge 0) { $authority.Substring($at + 1) } else { $authority }
        if ($hostport.StartsWith('[')) {
            $close = $hostport.IndexOf(']')
            $h = if ($close -lt 0) { $hostport.Substring(1) } else { $hostport.Substring(1, $close - 1) }
        } else {
            $p = $hostport.IndexOf(':')
            $h = if ($p -lt 0) { $hostport } else { $hostport.Substring(0, $p) }
        }
        return @($scheme, $h.ToLowerInvariant())
    }

    static [bool] IsHttpUrl([string]$url) {
        $parts = [UrlUtil]::Split($url)
        return $null -ne $parts -and ($parts[0] -ceq 'http' -or $parts[0] -ceq 'https') -and $parts[1].Length -gt 0
    }

    hidden static [long[]] $V4Nets = @(0x00000000L, 0x0a000000L, 0x64400000L, 0x7f000000L, 0xa9fe0000L, 0xac100000L,
        0xc0000000L, 0xc0a80000L, 0xc6120000L, 0xe0000000L, 0xf0000000L)
    hidden static [int[]] $V4Bits = @(8, 8, 10, 8, 16, 12, 24, 16, 15, 4, 4)

    hidden static [bool] BlockedV4([byte[]]$b) {
        [long]$v = ([long]$b[0] -shl 24) -bor ([long]$b[1] -shl 16) -bor ([long]$b[2] -shl 8) -bor [long]$b[3]
        for ($i = 0; $i -lt [UrlUtil]::V4Nets.Length; $i++) {
            $shift = 32 - [UrlUtil]::V4Bits[$i]
            if (($v -shr $shift) -eq ([UrlUtil]::V4Nets[$i] -shr $shift)) { return $true }
        }
        return $false
    }

    static [bool] BlockedIp([System.Net.IPAddress]$a) {
        if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { return [UrlUtil]::BlockedV4($a.GetAddressBytes()) }
        if ($a.IsIPv4MappedToIPv6) { return [UrlUtil]::BlockedV4($a.MapToIPv4().GetAddressBytes()) }
        $b = $a.GetAddressBytes()
        $zeros15 = $true
        for ($i = 0; $i -lt 15; $i++) { if ($b[$i] -ne 0) { $zeros15 = $false; break } }
        return ($zeros15 -and ($b[15] -eq 0 -or $b[15] -eq 1)) -or
            ($b[0] -band 0xfe) -eq 0xfc -or
            ($b[0] -eq 0xfe -and ($b[1] -band 0xc0) -eq 0x80) -or
            ($b[0] -eq 0xfe -and ($b[1] -band 0xc0) -eq 0xc0) -or
            $b[0] -eq 0xff
    }

    static [string] FormatIp([System.Net.IPAddress]$a) {
        if ($a.IsIPv4MappedToIPv6) { return '::ffff:' + $a.MapToIPv4().ToString() }
        $s = $a.ToString()
        $pct = $s.IndexOf('%')
        if ($pct -ge 0) { return $s.Substring(0, $pct) }
        return $s
    }
}
