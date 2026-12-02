<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;

/** @internal A cryptographic / structural / policy failure. */
final class VerificationException extends RuntimeException {}

/** @internal A failure reading the caller's input stream. */
final class InputReadException extends RuntimeException {}

/** @internal One DER element: full encoding, content octets, class, constructed bit and tag number. */
final class Node
{
    public const UNIVERSAL = 0;
    public const CONTEXT = 2;
    public const BOOLEAN = 1, INTEGER = 2, BIT_STRING = 3, OCTET_STRING = 4, OID = 6, ENUMERATED = 10;
    public const UTC_TIME = 23, GENERALIZED_TIME = 24, SEQUENCE = 16, SET = 17;

    public function __construct(
        public readonly string $full,
        public readonly string $body,
        public readonly int $cls,
        public readonly bool $constructed,
        public readonly int $tag,
    ) {}

    public function isUniv(int $t): bool
    {
        return $this->cls === self::UNIVERSAL && $this->tag === $t;
    }

    public function isCtx(int $t): bool
    {
        return $this->cls === self::CONTEXT && $this->tag === $t;
    }

    /** @return list<Node> */
    public function children(string $what): array
    {
        if (!$this->constructed) {
            throw Der::fail("{$what}: expected a constructed element");
        }
        $out = [];
        $p = 0;
        $len = strlen($this->body);
        while ($p < $len) {
            [$n, $p] = Der::readTlv($this->body, $p, $what);
            $out[] = $n;
        }
        return $out;
    }

    /** @return list<Node> */
    public function seq(string $what): array
    {
        if (!$this->isUniv(self::SEQUENCE) || !$this->constructed) {
            throw Der::fail("{$what}: unexpected ASN.1 element");
        }
        return $this->children($what);
    }

    /** @return list<Node> */
    public function set(string $what): array
    {
        if (!$this->isUniv(self::SET) || !$this->constructed) {
            throw Der::fail("{$what}: unexpected ASN.1 element");
        }
        return $this->children($what);
    }

    public function oid(string $what): string
    {
        if (!$this->isUniv(self::OID) || $this->constructed) {
            throw Der::fail("{$what}: expected OBJECT IDENTIFIER");
        }
        return Der::decodeOid($this->body) ?? throw Der::fail("{$what}: invalid OBJECT IDENTIFIER");
    }

    /** INTEGER content octets in canonical (minimal) two's complement form. */
    public function int(string $what): string
    {
        if (!$this->isUniv(self::INTEGER) || $this->constructed || $this->body === '') {
            throw Der::fail("{$what}: expected INTEGER");
        }
        return Der::intCanon($this->body);
    }

    public function octets(string $what): string
    {
        if (!$this->isUniv(self::OCTET_STRING) || $this->constructed) {
            throw Der::fail("{$what}: expected OCTET STRING");
        }
        return $this->body;
    }

    public function bits(string $what): string
    {
        if (!$this->isUniv(self::BIT_STRING) || $this->constructed || $this->body === '' || $this->body[0] !== "\0") {
            throw Der::fail("{$what}: expected BIT STRING");
        }
        return substr($this->body, 1);
    }

    public function bool(string $what): bool
    {
        if ($this->constructed || strlen($this->body) !== 1) {
            throw Der::fail("{$what}: expected BOOLEAN");
        }
        return $this->body !== "\0";
    }

    public function algOid(string $what): string
    {
        $kids = $this->seq($what);
        if (count($kids) < 1 || count($kids) > 2) {
            throw Der::fail("{$what}: malformed AlgorithmIdentifier");
        }
        return $kids[0]->oid($what);
    }

    public function explicit(string $what): Node
    {
        $kids = $this->children($what);
        if (count($kids) !== 1) {
            throw Der::fail("{$what}: malformed explicit tag");
        }
        return $kids[0];
    }
}

/** @internal Strict DER validation, a minimal DER reader/writer, integers, times, PEM and RFC 4514 names. */
final class Der
{
    public static function fail(string $message): VerificationException
    {
        return new VerificationException($message);
    }

    // ── Strict DER (docs/sdk-contract.md §6) ────────────────────────────────

    private const UNIVERSAL_PRIMITIVE = [1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30];

    private static function derFail(string $reason, int $off): VerificationException
    {
        return new VerificationException("Non-DER encoding: {$reason} at offset {$off}");
    }

    /** End offset of an element already validated by walk(). */
    private static function elementEnd(string $b, int $off): int
    {
        $p = $off + 1;
        if ((ord($b[$off]) & 0x1f) === 0x1f) {
            while ((ord($b[$p]) & 0x80) !== 0) {
                $p++;
            }
            $p++;
        }
        $l = ord($b[$p++]);
        if (($l & 0x80) !== 0) {
            $n = $l & 0x7f;
            $l = 0;
            for ($i = 0; $i < $n; $i++) {
                $l = ($l << 8) | ord($b[$p + $i]);
            }
            $p += $n;
        }
        return $p + $l;
    }

    private static function walk(string $b, int $off, int $end, int $depth): void
    {
        while ($off < $end) {
            $start = $off;
            $tag = ord($b[$off++]);
            if (($tag & 0x1f) === 0x1f) {
                $first = true;
                $num = 0;
                while (true) {
                    if ($off >= $end) {
                        throw self::derFail('truncated', $start);
                    }
                    $c = ord($b[$off++]);
                    if ($first && $c === 0x80) {
                        throw self::derFail('non-minimal tag', $start);
                    }
                    $first = false;
                    $num = ($num << 7) | ($c & 0x7f);
                    if ($num > 1 << 28) {
                        throw self::derFail('truncated', $start);
                    }
                    if (($c & 0x80) === 0) {
                        break;
                    }
                }
                if ($num < 31) {
                    throw self::derFail('non-minimal tag', $start);
                }
            }
            if ($off >= $end) {
                throw self::derFail('truncated', $start);
            }
            $l = ord($b[$off++]);
            if ($l === 0x80) {
                throw self::derFail('indefinite length', $start);
            }
            if (($l & 0x80) !== 0) {
                $n = $l & 0x7f;
                if ($n > 4 || $off + $n > $end) {
                    throw self::derFail('truncated', $start);
                }
                if ($b[$off] === "\0") {
                    throw self::derFail('non-minimal length', $start);
                }
                $l = 0;
                for ($i = 0; $i < $n; $i++) {
                    $l = ($l << 8) | ord($b[$off + $i]);
                }
                $off += $n;
                if ($l < 0x80) {
                    throw self::derFail('non-minimal length', $start);
                }
            }
            if ($l > $end - $off) {
                throw self::derFail('truncated', $start);
            }
            $constructed = ($tag & 0x20) !== 0;
            $universal = ($tag & 0xc0) === 0;
            $number = $tag & 0x1f;
            if ($universal && $constructed && in_array($number, self::UNIVERSAL_PRIMITIVE, true)) {
                throw self::derFail('constructed primitive type', $start);
            }
            if ($universal && !$constructed) {
                if ($number === 1 && ($l !== 1 || ($b[$off] !== "\x00" && $b[$off] !== "\xff"))) {
                    throw self::derFail('invalid BOOLEAN', $start);
                }
                if ($number === 2 || $number === 10) {
                    if ($l === 0) {
                        throw self::derFail('invalid INTEGER', $start);
                    }
                    if ($l > 1) {
                        $b0 = ord($b[$off]);
                        $b1 = ord($b[$off + 1]);
                        if (($b0 === 0x00 && $b1 < 0x80) || ($b0 === 0xff && $b1 >= 0x80)) {
                            throw self::derFail('non-minimal INTEGER', $start);
                        }
                    }
                }
            }
            if ($constructed) {
                if ($depth + 1 > Config::MAX_DER_DEPTH) {
                    throw self::derFail('nesting too deep', $start);
                }
                self::walk($b, $off, $off + $l, $depth + 1);
                if ($tag === 0x31) {
                    $prev = null;
                    for ($p = $off; $p < $off + $l;) {
                        $nxt = self::elementEnd($b, $p);
                        $cur = substr($b, $p, $nxt - $p);
                        if ($prev !== null && strcmp($prev, $cur) > 0) {
                            throw self::derFail('SET OF not sorted', $start);
                        }
                        $prev = $cur;
                        $p = $nxt;
                    }
                }
            }
            $off += $l;
        }
    }

    public static function assertStrict(string $b): void
    {
        if ($b === '') {
            throw self::derFail('truncated', 0);
        }
        self::walk($b, 0, strlen($b), 0);
        $end = self::elementEnd($b, 0);
        if ($end !== strlen($b)) {
            throw self::derFail('trailing bytes', $end);
        }
    }

    // ── Reader ──────────────────────────────────────────────────────────────

    /** @return array{0:Node,1:int} */
    public static function readTlv(string $b, int $start, string $what): array
    {
        $len = strlen($b);
        $p = $start;
        if ($p >= $len) {
            throw self::fail("{$what}: malformed DER");
        }
        $first = ord($b[$p++]);
        $tag = $first & 0x1f;
        if ($tag === 0x1f) {
            $tag = 0;
            while (true) {
                if ($p >= $len || $tag > 1 << 24) {
                    throw self::fail("{$what}: malformed DER");
                }
                $c = ord($b[$p++]);
                $tag = ($tag << 7) | ($c & 0x7f);
                if (($c & 0x80) === 0) {
                    break;
                }
            }
        }
        if ($p >= $len) {
            throw self::fail("{$what}: malformed DER");
        }
        $l = ord($b[$p++]);
        if (($l & 0x80) !== 0) {
            $n = $l & 0x7f;
            if ($n === 0 || $n > 4 || $p + $n > $len) {
                throw self::fail("{$what}: malformed DER");
            }
            $l = 0;
            for ($i = 0; $i < $n; $i++) {
                $l = ($l << 8) | ord($b[$p + $i]);
            }
            $p += $n;
        }
        if ($l > $len - $p) {
            throw self::fail("{$what}: malformed DER");
        }
        $end = $p + $l;
        return [new Node(substr($b, $start, $end - $start), substr($b, $p, $l), $first >> 6, ($first & 0x20) !== 0, $tag), $end];
    }

    public static function readOne(string $b, string $what): Node
    {
        [$n, $end] = self::readTlv($b, 0, $what);
        if ($end !== strlen($b)) {
            throw self::fail("{$what}: trailing data after DER element");
        }
        return $n;
    }

    public static function bitAt(string $payload, int $i): bool
    {
        return intdiv($i, 8) < strlen($payload) && (ord($payload[intdiv($i, 8)]) & (0x80 >> ($i % 8))) !== 0;
    }

    // ── Decimal strings (OID arcs of any size, no bcmath/gmp dependency) ────

    private static function decMulAdd(string $d, int $mul, int $add): string
    {
        $out = '';
        $carry = $add;
        for ($i = strlen($d) - 1; $i >= 0; $i--) {
            $v = (ord($d[$i]) - 48) * $mul + $carry;
            $out = chr(48 + $v % 10) . $out;
            $carry = intdiv($v, 10);
        }
        while ($carry > 0) {
            $out = chr(48 + $carry % 10) . $out;
            $carry = intdiv($carry, 10);
        }
        $out = ltrim($out, '0');
        return $out === '' ? '0' : $out;
    }

    /** @return array{0:string,1:int} */
    private static function decDivMod(string $d, int $div): array
    {
        $q = '';
        $r = 0;
        for ($i = 0, $n = strlen($d); $i < $n; $i++) {
            $r = $r * 10 + (ord($d[$i]) - 48);
            $q .= chr(48 + intdiv($r, $div));
            $r %= $div;
        }
        $q = ltrim($q, '0');
        return [$q === '' ? '0' : $q, $r];
    }

    private static function decCmp(string $a, string $b): int
    {
        return strlen($a) <=> strlen($b) ?: strcmp($a, $b) <=> 0;
    }

    private static function decSubSmall(string $d, int $sub): string
    {
        $digits = str_split($d);
        $i = count($digits) - 1;
        $borrow = $sub;
        while ($borrow > 0 && $i >= 0) {
            $v = (ord($digits[$i]) - 48) - ($borrow % 10);
            $borrow = intdiv($borrow, 10);
            if ($v < 0) {
                $v += 10;
                $borrow++;
            }
            $digits[$i] = chr(48 + $v);
            $i--;
        }
        $out = ltrim(implode('', $digits), '0');
        return $out === '' ? '0' : $out;
    }

    public static function decodeOid(string $b): ?string
    {
        if ($b === '' || (ord($b[strlen($b) - 1]) & 0x80) !== 0) {
            return null;
        }
        $arcs = [];
        $v = '0';
        $started = false;
        for ($i = 0, $n = strlen($b); $i < $n; $i++) {
            $c = ord($b[$i]);
            if (!$started && $c === 0x80) {
                return null;
            }
            $started = true;
            $v = self::decMulAdd($v, 128, $c & 0x7f);
            if (($c & 0x80) === 0) {
                $arcs[] = $v;
                $v = '0';
                $started = false;
            }
        }
        $f = $arcs[0];
        if (self::decCmp($f, '40') < 0) {
            $s = '0.' . $f;
        } elseif (self::decCmp($f, '80') < 0) {
            $s = '1.' . self::decSubSmall($f, 40);
        } else {
            $s = '2.' . self::decSubSmall($f, 80);
        }
        for ($i = 1, $n = count($arcs); $i < $n; $i++) {
            $s .= '.' . $arcs[$i];
        }
        return $s;
    }

    // ── Integers (canonical two's complement byte strings) ──────────────────

    public static function intCanon(string $b): string
    {
        while (strlen($b) > 1 && (($b[0] === "\x00" && ord($b[1]) < 0x80) || ($b[0] === "\xff" && ord($b[1]) >= 0x80))) {
            $b = substr($b, 1);
        }
        return $b;
    }

    private static function isNegative(string $canon): bool
    {
        return (ord($canon[0]) & 0x80) !== 0;
    }

    /** Lower-case hex of a magnitude, without leading zeros ("0" for zero). */
    public static function magHex(string $hex): string
    {
        $h = ltrim(strtolower($hex), '0');
        return $h === '' ? '0' : $h;
    }

    /** Lower-case hex of an INTEGER, "-" prefixed when negative. */
    public static function intHex(string $twos): string
    {
        $c = self::intCanon($twos);
        if (!self::isNegative($c)) {
            return self::magHex(bin2hex($c));
        }
        $inv = ~$c;
        for ($i = strlen($inv) - 1; $i >= 0; $i--) {
            $v = ord($inv[$i]) + 1;
            $inv[$i] = chr($v & 0xff);
            if ($v <= 0xff) {
                break;
            }
        }
        return '-' . self::magHex(bin2hex($inv));
    }

    /** Canonical INTEGER bytes of a non-negative hex magnitude. */
    public static function uintFromHex(string $hex): string
    {
        $h = self::magHex($hex);
        if (strlen($h) % 2 === 1) {
            $h = '0' . $h;
        }
        $b = (string) hex2bin($h);
        return self::intCanon(ord($b[0]) >= 0x80 ? "\0" . $b : $b);
    }

    public static function intEq(string $a, string $b): bool
    {
        return self::intCanon($a) === self::intCanon($b);
    }

    public static function toLong(string $twos): int
    {
        $c = self::intCanon($twos);
        $neg = self::isNegative($c);
        if (strlen($c) > 8) {
            return $neg ? PHP_INT_MIN : PHP_INT_MAX;
        }
        return unpack('J', str_pad($c, 8, $neg ? "\xff" : "\0", STR_PAD_LEFT))[1];
    }

    // ── Writer ──────────────────────────────────────────────────────────────

    public static function tlv(int $tag, string ...$parts): string
    {
        $body = implode('', $parts);
        $n = strlen($body);
        if ($n < 0x80) {
            return chr($tag) . chr($n) . $body;
        }
        $lb = ltrim(pack('N', $n), "\0");
        return chr($tag) . chr(0x80 | strlen($lb)) . $lb . $body;
    }

    public static function seq(string ...$parts): string
    {
        return self::tlv(0x30, ...$parts);
    }

    public static function uint(string $canon): string
    {
        return self::tlv(0x02, self::intCanon($canon));
    }

    /** DER OBJECT IDENTIFIER from dotted notation, validating the arcs. */
    public static function encodeOid(string $dotted): string
    {
        $parts = explode('.', $dotted);
        if (count($parts) < 2) {
            throw new \InvalidArgumentException('too few arcs');
        }
        foreach ($parts as $p) {
            if (preg_match('/^(0|[1-9][0-9]*)$/D', $p) !== 1) {
                throw new \InvalidArgumentException("invalid arc '{$p}'");
            }
        }
        if (self::decCmp($parts[0], '2') > 0 || (self::decCmp($parts[0], '2') < 0 && self::decCmp($parts[1], '39') > 0)) {
            throw new \InvalidArgumentException('invalid first arcs');
        }
        $first = self::decMulAdd($parts[1], 1, (int) $parts[0] * 40);
        $body = '';
        foreach (array_merge([$first], array_slice($parts, 2)) as $v) {
            [$v, $r] = self::decDivMod($v, 128);
            $chunk = chr($r);
            while ($v !== '0') {
                [$v, $r] = self::decDivMod($v, 128);
                $chunk = chr(0x80 | $r) . $chunk;
            }
            $body .= $chunk;
        }
        return self::tlv(0x06, $body);
    }

    // ── Times ───────────────────────────────────────────────────────────────

    private static function fromParts(int $y, int $mo, int $d, int $h, int $mi, int $s, int $us = 0): ?DateTimeImmutable
    {
        if ($y < 1 || $mo < 1 || $mo > 12 || $d < 1 || !checkdate($mo, $d, $y) || $h > 23 || $mi > 59 || $s > 59) {
            return null;
        }
        return (new DateTimeImmutable('@0'))->setDate($y, $mo, $d)->setTime($h, $mi, $s, $us);
    }

    private static function micros(string $f): int
    {
        return (int) str_pad(substr($f, 0, 6), 6, '0');
    }

    /** UTCTime / GeneralizedTime as used in certificates, CRLs and OCSP (UTC "Z" only). */
    public static function parseTime(Node $n, string $what): DateTimeImmutable
    {
        $s = $n->body;
        if ($n->constructed || !str_ends_with($s, 'Z')) {
            throw self::fail("{$what}: invalid time");
        }
        $core = substr($s, 0, -1);
        if ($n->isUniv(Node::UTC_TIME)) {
            if (preg_match('/^[0-9]{12}$/D', $core) !== 1) {
                throw self::fail("{$what}: invalid time");
            }
            $yy = (int) substr($core, 0, 2);
            return self::fromParts($yy < 50 ? 2000 + $yy : 1900 + $yy, (int) substr($core, 2, 2), (int) substr($core, 4, 2),
                (int) substr($core, 6, 2), (int) substr($core, 8, 2), (int) substr($core, 10, 2)) ?? throw self::fail("{$what}: invalid time");
        }
        if ($n->isUniv(Node::GENERALIZED_TIME)) {
            if (preg_match('/^([0-9]{14})(?:\.([0-9]+))?$/D', $core, $m) !== 1) {
                throw self::fail("{$what}: invalid time");
            }
            $d = $m[1];
            return self::fromParts((int) substr($d, 0, 4), (int) substr($d, 4, 2), (int) substr($d, 6, 2), (int) substr($d, 8, 2),
                (int) substr($d, 10, 2), (int) substr($d, 12, 2), self::micros($m[2] ?? '')) ?? throw self::fail("{$what}: invalid time");
        }
        throw self::fail("{$what}: invalid time");
    }

    private static function latin1ToUtf8(string $s): string
    {
        $out = '';
        for ($i = 0, $n = strlen($s); $i < $n; $i++) {
            $c = ord($s[$i]);
            $out .= $c < 0x80 ? $s[$i] : chr(0xc0 | ($c >> 6)) . chr(0x80 | ($c & 0x3f));
        }
        return $out;
    }

    /** TSTInfo.genTime: ^\d{14}(\.\d*[1-9])?Z$ with a valid calendar date. */
    public static function parseGenTime(Node $n): DateTimeImmutable
    {
        if (!$n->isUniv(Node::GENERALIZED_TIME) || $n->constructed) {
            throw self::fail('TSTInfo.genTime: expected GeneralizedTime');
        }
        $s = $n->body;
        if (preg_match('/^([0-9]{14})(?:\.([0-9]*[1-9]))?Z$/D', $s, $m) !== 1) {
            throw self::fail('Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): "' . self::latin1ToUtf8($s) . '"');
        }
        $d = $m[1];
        return self::fromParts((int) substr($d, 0, 4), (int) substr($d, 4, 2), (int) substr($d, 6, 2), (int) substr($d, 8, 2),
            (int) substr($d, 10, 2), (int) substr($d, 12, 2), self::micros($m[2] ?? ''))
            ?? throw self::fail("Invalid calendar date in genTime \"{$s}\"");
    }

    public static function fmtMillis(DateTimeImmutable $t): string
    {
        return $t->format('Y-m-d\TH:i:s.v\Z');
    }

    public static function fmtSeconds(DateTimeImmutable $t): string
    {
        return $t->format('Y-m-d\TH:i:s\Z');
    }

    public static function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public static function skew(DateTimeImmutable $t, int $sign): DateTimeImmutable
    {
        $i = new DateInterval('PT' . Config::CLOCK_SKEW . 'S');
        return $sign > 0 ? $t->add($i) : $t->sub($i);
    }

    // ── PEM ─────────────────────────────────────────────────────────────────

    /** @return list<string> */
    public static function pemBlocks(string $data, string $label): array
    {
        $begin = "-----BEGIN {$label}-----";
        $end = "-----END {$label}-----";
        $out = [];
        $pos = 0;
        while (($pos = strpos($data, $begin, $pos)) !== false) {
            $bodyStart = $pos + strlen($begin);
            $stop = strpos($data, $end, $bodyStart);
            if ($stop === false) {
                throw self::fail('unterminated PEM block');
            }
            $b64 = preg_replace('/\s+/', '', substr($data, $bodyStart, $stop - $bodyStart));
            $der = base64_decode((string) $b64, true);
            if ($der === false) {
                throw self::fail('invalid PEM base64');
            }
            $out[] = $der;
            $pos = $stop + strlen($end);
        }
        return $out;
    }

    // ── RFC 4514 (§10) ──────────────────────────────────────────────────────

    private const SHORT_NAMES = [
        '2.5.4.3' => 'CN', '2.5.4.7' => 'L', '2.5.4.8' => 'ST', '2.5.4.10' => 'O', '2.5.4.11' => 'OU', '2.5.4.6' => 'C',
        '2.5.4.9' => 'STREET', '0.9.2342.19200300.100.1.25' => 'DC', '0.9.2342.19200300.100.1.1' => 'UID',
    ];

    private static function cpToUtf8(int $cp): ?string
    {
        if ($cp < 0 || $cp > 0x10ffff || ($cp >= 0xd800 && $cp <= 0xdfff)) {
            return null;
        }
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xc0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3f));
        }
        if ($cp < 0x10000) {
            return chr(0xe0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3f)) . chr(0x80 | ($cp & 0x3f));
        }
        return chr(0xf0 | ($cp >> 18)) . chr(0x80 | (($cp >> 12) & 0x3f)) . chr(0x80 | (($cp >> 6) & 0x3f)) . chr(0x80 | ($cp & 0x3f));
    }

    private static function utf16beToUtf8(string $s): ?string
    {
        $out = '';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i += 2) {
            $u = (ord($s[$i]) << 8) | ord($s[$i + 1]);
            if ($u >= 0xd800 && $u <= 0xdbff) {
                if ($i + 3 >= $n) {
                    return null;
                }
                $lo = (ord($s[$i + 2]) << 8) | ord($s[$i + 3]);
                if ($lo < 0xdc00 || $lo > 0xdfff) {
                    return null;
                }
                $u = 0x10000 + (($u - 0xd800) << 10) + ($lo - 0xdc00);
                $i += 2;
            }
            $c = self::cpToUtf8($u);
            if ($c === null) {
                return null;
            }
            $out .= $c;
        }
        return $out;
    }

    private static function utf32beToUtf8(string $s): ?string
    {
        $out = '';
        foreach (str_split($s, 4) as $q) {
            $c = self::cpToUtf8(unpack('N', $q)[1]);
            if ($c === null) {
                return null;
            }
            $out .= $c;
        }
        return $out;
    }

    private static function directoryString(Node $v): ?string
    {
        if ($v->cls !== Node::UNIVERSAL || $v->constructed) {
            return null;
        }
        return match ($v->tag) {
            12 => preg_match('//u', $v->body) === 1 ? $v->body : null,
            18, 19, 20, 22, 26 => self::latin1ToUtf8($v->body),
            30 => strlen($v->body) % 2 === 0 ? self::utf16beToUtf8($v->body) : null,
            28 => strlen($v->body) % 4 === 0 ? self::utf32beToUtf8($v->body) : null,
            default => null,
        };
    }

    private static function escapeDn(string $s): string
    {
        $o = '';
        for ($i = 0, $n = strlen($s); $i < $n; $i++) {
            $c = $s[$i];
            if (str_contains('\\"+,;<>', $c)) {
                $o .= '\\' . $c;
            } elseif ($c === "\0") {
                $o .= '\\00';
            } else {
                $o .= $c;
            }
        }
        if (str_starts_with($o, ' ') || str_starts_with($o, '#')) {
            $o = '\\' . $o;
        }
        if (str_ends_with($o, ' ') && !str_ends_with($o, '\\ ')) {
            $o = substr($o, 0, -1) . '\\ ';
        }
        return $o;
    }

    public static function rfc4514(string $nameDer): string
    {
        $rdns = self::readOne($nameDer, 'Name')->seq('Name');
        $out = [];
        for ($i = count($rdns) - 1; $i >= 0; $i--) {
            $parts = [];
            foreach ($rdns[$i]->set('RelativeDistinguishedName') as $atv) {
                $k = $atv->seq('AttributeTypeAndValue');
                if (count($k) !== 2) {
                    throw self::fail('AttributeTypeAndValue: malformed');
                }
                $oid = $k[0]->oid('AttributeType');
                $key = self::SHORT_NAMES[$oid] ?? $oid;
                $s = self::directoryString($k[1]);
                $parts[] = $s !== null ? $key . '=' . self::escapeDn($s) : $key . '=#' . bin2hex($k[1]->full);
            }
            $out[] = implode('+', $parts);
        }
        return implode(',', $out);
    }
}

/** @internal Allowed digest algorithms. */
final class HashSpec
{
    private function __construct(
        public readonly string $name,
        public readonly string $label,
        public readonly string $oid,
        public readonly int $size,
    ) {}

    /** @return array<string, HashSpec> */
    private static function all(): array
    {
        static $all = null;
        return $all ??= [
            'sha256' => new self('sha256', 'SHA-256', Oid::SHA256, 32),
            'sha384' => new self('sha384', 'SHA-384', Oid::SHA384, 48),
            'sha512' => new self('sha512', 'SHA-512', Oid::SHA512, 64),
        ];
    }

    public static function byName(string $name): ?self
    {
        return self::all()[strtolower($name)] ?? null;
    }

    public static function byOid(string $oid): ?self
    {
        foreach (self::all() as $h) {
            if ($h->oid === $oid) {
                return $h;
            }
        }
        return null;
    }

    public function digest(string $data): string
    {
        return hash($this->name, $data, true);
    }

    /**
     * Exactly one of data / stream / digest; the stream is read to EOF and never closed.
     * @param resource|null $stream
     */
    public function hashInput(?string $data, $stream, ?string $digest): string
    {
        if ($digest !== null) {
            return $digest;
        }
        if ($data !== null) {
            return $this->digest($data);
        }
        $ctx = hash_init($this->name);
        while (true) {
            error_clear_last();
            $chunk = @fread($stream, 65536);
            if ($chunk === false) {
                throw new InputReadException('Cannot read input stream: ' . (error_get_last()['message'] ?? 'read failed'));
            }
            if ($chunk === '') {
                if (feof($stream)) {
                    break;
                }
                $meta = stream_get_meta_data($stream);
                throw new InputReadException('Cannot read input stream: ' . ($meta['timed_out'] ? 'timed out' : 'no data available'));
            }
            hash_update($ctx, $chunk);
        }
        return hash_final($ctx, true);
    }
}
