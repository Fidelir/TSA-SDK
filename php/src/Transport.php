<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use RuntimeException;
use Throwable;

/** A network failure (as opposed to a verification failure). */
final class TransportException extends RuntimeException {}

/**
 * HTTP transport (docs/sdk-contract.md §5).
 *
 * A transport is any callable `fn(array $request): string` receiving
 * `['method' => string, 'url' => string, 'body' => ?string, 'contentType' => ?string, 'maxBytes' => int, 'timeout' => float]`
 * and returning the body of a 200 response. It must fail (throw) on any other status, redirect, timeout, or a
 * body longer than `maxBytes`. Plug in proxies, mTLS, or test doubles here; any exception is a transport failure.
 */
final class Transport
{
    /** Built-in transport: no redirects, no proxies (environment proxies ignored), http/https only, bounded body. */
    public static function send(array $r): string
    {
        $label = $r['method'] . ' ' . $r['url'];
        $ch = curl_init();
        if ($ch === false) {
            throw new TransportException("{$label} failed: cannot initialise curl");
        }
        $max = (int) $r['maxBytes'];
        $buf = '';
        $over = false;
        $headers = ['User-Agent: ' . Config::USER_AGENT, 'Expect:', 'Accept-Encoding:'];
        if ($r['body'] !== null && $r['contentType'] !== null) {
            $headers[] = 'Content-Type: ' . $r['contentType'];
        }
        $timeoutMs = max(1, (int) round((float) $r['timeout'] * 1000));
        $opts = [
            CURLOPT_URL => $r['url'],
            CURLOPT_CUSTOMREQUEST => $r['method'],
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_WRITEFUNCTION => static function ($h, string $chunk) use (&$buf, &$over, $max): int {
                if ((int) curl_getinfo($h, CURLINFO_RESPONSE_CODE) !== 200) {
                    return 0;
                }
                if (strlen($buf) + strlen($chunk) > $max) {
                    $over = true;
                    return 0;
                }
                $buf .= $chunk;
                return strlen($chunk);
            },
        ];
        $opts += defined('CURLOPT_PROTOCOLS_STR')
            ? [CURLOPT_PROTOCOLS_STR => 'http,https']
            : [CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS];
        if ($r['body'] !== null) {
            $opts[CURLOPT_POSTFIELDS] = $r['body'];
        }
        $pins = $r['pinnedAddresses'] ?? null;
        if (is_array($pins) && $pins !== []) {
            // Dial the policy-validated addresses (docs/sdk-contract.md §5): DNS rebinding defence.
            $host = strtolower((string) parse_url($r['url'], PHP_URL_HOST));
            $scheme = strtolower((string) parse_url($r['url'], PHP_URL_SCHEME));
            $port = (int) (parse_url($r['url'], PHP_URL_PORT) ?? ($scheme === 'https' ? 443 : 80));
            if (str_starts_with($host, '[')) {
                $host = trim($host, '[]');
            }
            $opts[CURLOPT_RESOLVE] = array_map(static fn ($ip) => "{$host}:{$port}:{$ip}", array_values($pins));
        }
        if (!curl_setopt_array($ch, $opts)) {
            throw new TransportException("{$label} failed: " . curl_error($ch));
        }
        $ok = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        unset($ch);
        if ($code !== 0 && $code !== 200) {
            throw new TransportException("{$label} returned HTTP {$code}");
        }
        if ($over) {
            throw new TransportException("{$label} response exceeded {$max} byte limit");
        }
        if ($ok === false || $errno !== 0) {
            if ($errno === CURLE_OPERATION_TIMEDOUT) {
                $secs = rtrim(rtrim(sprintf('%.3f', (float) $r['timeout']), '0'), '.');
                throw new TransportException("{$label} failed: timed out after {$secs}s");
            }
            throw new TransportException("{$label} failed: {$error}");
        }
        return $buf;
    }
}

/** @internal Per-call network settings: transport, timeout and the policy for certificate-embedded URLs. */
final class Net
{
    /** @var callable(array): string */
    private $transport;

    public function __construct(
        public readonly bool $allowHttp,
        public readonly bool $allowPrivateNetwork,
        public readonly float $timeout,
        ?callable $transport,
    ) {
        $this->transport = $transport ?? [Transport::class, 'send'];
    }

    public function fetch(string $method, string $url, int $maxBytes, ?string $body = null, ?string $contentType = null, ?array $pinnedAddresses = null): string
    {
        $req = ['method' => $method, 'url' => $url, 'body' => $body, 'contentType' => $contentType, 'maxBytes' => $maxBytes, 'timeout' => $this->timeout];
        if ($pinnedAddresses !== null) {
            $req['pinnedAddresses'] = $pinnedAddresses;
        }
        try {
            $data = ($this->transport)($req);
        } catch (TransportException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new TransportException("{$method} {$url} failed: " . $e->getMessage());
        }
        if (!is_string($data) || strlen($data) > $maxBytes) {
            throw new TransportException("{$method} {$url} response exceeded {$maxBytes} byte limit");
        }
        return $data;
    }

    /** The reason a certificate-embedded URL is blocked, or null. DNS failure throws TransportException. */
    public function policyViolation(string $url): ?string
    {
        return $this->policyCheck($url)[0];
    }

    /**
     * @return array{0:?string,1:list<string>} Block reason (null = allowed) and the validated addresses
     * as text, which the default transport dials directly (§5: DNS rebinding defence).
     */
    public function policyCheck(string $url): array
    {
        $sh = self::split($url);
        if ($sh === null || !in_array($sh[0], ['http', 'https'], true) || $sh[1] === '') {
            return ['unsupported URL scheme', []];
        }
        if ($sh[0] === 'http' && !$this->allowHttp) {
            return ['plain HTTP not allowed', []];
        }
        if ($this->allowPrivateNetwork) {
            return [null, []];
        }
        $addrs = [];
        foreach (self::resolve($sh[1]) as $addr) {
            if (self::blockedIp($addr)) {
                return ['non-public address ' . self::formatIp($addr), []];
            }
            $addrs[] = self::formatIp($addr);
        }
        return [null, $addrs];
    }

    /** @return list<string> packed addresses */
    private static function resolve(string $host): array
    {
        if (str_contains($host, ':')) {
            $packed = self::parseIpv6($host);
            if ($packed === null) {
                throw new TransportException("cannot resolve host {$host}: invalid IPv6 literal");
            }
            return [$packed];
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return [(string) inet_pton($host)];
        }
        $out = [];
        foreach (@gethostbynamel($host) ?: [] as $ip) {
            $p = @inet_pton($ip);
            if ($p !== false) {
                $out[] = $p;
            }
        }
        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $rec) {
            $p = isset($rec['ipv6']) ? @inet_pton($rec['ipv6']) : false;
            if ($p !== false) {
                $out[] = $p;
            }
        }
        if ($out === []) {
            throw new TransportException("cannot resolve host {$host}");
        }
        return $out;
    }

    /** @return array{0:string,1:string}|null [scheme, host] lower-cased per RFC 3986 authority syntax */
    public static function split(string $url): ?array
    {
        $colon = strpos($url, ':');
        if ($colon === false || $colon === 0) {
            return null;
        }
        $scheme = substr($url, 0, $colon);
        if (preg_match('/^[A-Za-z0-9+.\-]+$/D', $scheme) !== 1) {
            return null;
        }
        $scheme = strtolower($scheme);
        $rest = substr($url, $colon + 1);
        if (!str_starts_with($rest, '//')) {
            return [$scheme, ''];
        }
        $after = substr($rest, 2);
        $end = strcspn($after, '/?#');
        $authority = substr($after, 0, $end);
        $at = strrpos($authority, '@');
        $hostport = $at === false ? $authority : substr($authority, $at + 1);
        if (str_starts_with($hostport, '[')) {
            $close = strpos($hostport, ']');
            $host = $close === false ? substr($hostport, 1) : substr($hostport, 1, $close - 1);
        } else {
            $p = strpos($hostport, ':');
            $host = $p === false ? $hostport : substr($hostport, 0, $p);
        }
        return [$scheme, strtolower($host)];
    }

    public static function isHttpUrl(string $url): bool
    {
        $sh = self::split($url);
        return $sh !== null && in_array($sh[0], ['http', 'https'], true) && $sh[1] !== '';
    }

    public static function parseIpv6(string $s): ?string
    {
        $pct = strpos($s, '%');
        if ($pct !== false) {
            $s = substr($s, 0, $pct);
        }
        if (filter_var($s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return null;
        }
        $p = @inet_pton($s);
        return $p === false || strlen($p) !== 16 ? null : $p;
    }

    private const V4_BLOCKED = [
        [0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8], [0xa9fe0000, 16], [0xac100000, 12],
        [0xc0000000, 24], [0xc0a80000, 16], [0xc6120000, 15], [0xe0000000, 4], [0xf0000000, 4],
    ];

    private static function blockedV4(string $b): bool
    {
        $v = unpack('N', $b)[1];
        foreach (self::V4_BLOCKED as [$net, $bits]) {
            if ($v >> (32 - $bits) === $net >> (32 - $bits)) {
                return true;
            }
        }
        return false;
    }

    private static function isV4Mapped(string $b): bool
    {
        return strlen($b) === 16 && substr($b, 0, 12) === str_repeat("\0", 10) . "\xff\xff";
    }

    public static function blockedIp(string $b): bool
    {
        if (strlen($b) === 4) {
            return self::blockedV4($b);
        }
        if (self::isV4Mapped($b)) {
            return self::blockedV4(substr($b, 12));
        }
        $b0 = ord($b[0]);
        $b1 = ord($b[1]);
        return (substr($b, 0, 15) === str_repeat("\0", 15) && ($b[15] === "\0" || $b[15] === "\x01"))
            || ($b0 & 0xfe) === 0xfc
            || ($b0 === 0xfe && ($b1 & 0xc0) === 0x80)
            || ($b0 === 0xfe && ($b1 & 0xc0) === 0xc0)
            || $b0 === 0xff;
    }

    /** RFC 5952 text form; IPv4-mapped addresses as ::ffff:a.b.c.d. */
    public static function formatIp(string $b): string
    {
        if (strlen($b) === 4) {
            return (string) inet_ntop($b);
        }
        if (self::isV4Mapped($b)) {
            return '::ffff:' . inet_ntop(substr($b, 12));
        }
        $w = array_values(unpack('n8', $b));
        $bestStart = -1;
        $bestLen = 1;
        for ($i = 0; $i < 8;) {
            if ($w[$i] !== 0) {
                $i++;
                continue;
            }
            $j = $i;
            while ($j < 8 && $w[$j] === 0) {
                $j++;
            }
            if ($j - $i > $bestLen) {
                $bestStart = $i;
                $bestLen = $j - $i;
            }
            $i = $j;
        }
        $out = '';
        for ($i = 0; $i < 8; $i++) {
            if ($i === $bestStart) {
                $out .= '::';
                $i += $bestLen - 1;
                continue;
            }
            if ($out !== '' && !str_ends_with($out, ':')) {
                $out .= ':';
            }
            $out .= dechex($w[$i]);
        }
        return $out;
    }
}
