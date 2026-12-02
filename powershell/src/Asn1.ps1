# Strict DER walker, DER reader/writer, times, PEM, RFC 4514 names and digests (docs/sdk-contract.md §6, §10).

# A cryptographic / structural / policy failure.
class VerificationException : System.Exception {
    VerificationException([string]$Message) : base($Message) {}
}

# A failure reading the caller's input stream.
class InputReadException : System.Exception {
    InputReadException([string]$Message) : base($Message) {}
}

# One DER element: full encoding, content octets, class, constructed bit, tag number and end offset in its source.
class Node {
    static [int] $TBoolean = 1
    static [int] $TInteger = 2
    static [int] $TBitString = 3
    static [int] $TOctetString = 4
    static [int] $TOid = 6
    static [int] $TEnumerated = 10
    static [int] $TSequence = 16
    static [int] $TSet = 17
    static [int] $TUtcTime = 23
    static [int] $TGeneralizedTime = 24

    [byte[]] $Full
    [byte[]] $Body
    [int] $Class
    [bool] $Constructed
    [int] $Tag
    [int] $End

    [bool] IsUniv([int]$t) { return $this.Class -eq 0 -and $this.Tag -eq $t }
    [bool] IsCtx([int]$t) { return $this.Class -eq 2 -and $this.Tag -eq $t }

    [System.Collections.Generic.List[Node]] Children([string]$what) {
        if (-not $this.Constructed) { throw [Der]::Fail("${what}: expected a constructed element") }
        $out = [System.Collections.Generic.List[Node]]::new()
        $p = 0
        while ($p -lt $this.Body.Length) {
            $n = [Der]::ReadTlv($this.Body, $p, $what)
            $out.Add($n)
            $p = $n.End
        }
        return $out
    }

    [System.Collections.Generic.List[Node]] Seq([string]$what) {
        if (-not $this.IsUniv([Node]::TSequence) -or -not $this.Constructed) { throw [Der]::Fail("${what}: unexpected ASN.1 element") }
        return $this.Children($what)
    }

    [System.Collections.Generic.List[Node]] Set([string]$what) {
        if (-not $this.IsUniv([Node]::TSet) -or -not $this.Constructed) { throw [Der]::Fail("${what}: unexpected ASN.1 element") }
        return $this.Children($what)
    }

    [string] Oid([string]$what) {
        if (-not $this.IsUniv([Node]::TOid) -or $this.Constructed) { throw [Der]::Fail("${what}: expected OBJECT IDENTIFIER") }
        $s = [Der]::DecodeOid($this.Body)
        if ($null -eq $s) { throw [Der]::Fail("${what}: invalid OBJECT IDENTIFIER") }
        return $s
    }

    [byte[]] Int([string]$what) {
        if (-not $this.IsUniv([Node]::TInteger) -or $this.Constructed -or $this.Body.Length -eq 0) { throw [Der]::Fail("${what}: expected INTEGER") }
        return $this.Body
    }

    [byte[]] Octets([string]$what) {
        if (-not $this.IsUniv([Node]::TOctetString) -or $this.Constructed) { throw [Der]::Fail("${what}: expected OCTET STRING") }
        return $this.Body
    }

    [byte[]] Bits([string]$what) {
        if (-not $this.IsUniv([Node]::TBitString) -or $this.Constructed -or $this.Body.Length -eq 0 -or $this.Body[0] -ne 0) {
            throw [Der]::Fail("${what}: expected BIT STRING")
        }
        return [Der]::Slice($this.Body, 1, $this.Body.Length - 1)
    }

    [bool] Boolean([string]$what) {
        if ($this.Constructed -or $this.Body.Length -ne 1) { throw [Der]::Fail("${what}: expected BOOLEAN") }
        return $this.Body[0] -ne 0
    }

    [string] AlgOid([string]$what) {
        $kids = $this.Seq($what)
        if ($kids.Count -lt 1 -or $kids.Count -gt 2) { throw [Der]::Fail("${what}: malformed AlgorithmIdentifier") }
        return $kids[0].Oid($what)
    }

    [Node] Explicit([string]$what) {
        $kids = $this.Children($what)
        if ($kids.Count -ne 1) { throw [Der]::Fail("${what}: malformed explicit tag") }
        return $kids[0]
    }
}

class Der {
    hidden static [System.Collections.Generic.HashSet[int]] $UniversalPrimitive = [System.Collections.Generic.HashSet[int]]::new(
        [int[]](1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30))

    static [VerificationException] Fail([string]$message) { return [VerificationException]::new($message) }

    # Innermost message of a .NET exception surfaced through PowerShell method invocation.
    static [string] Msg([System.Exception]$e) { return [Der]::Unwrap($e).Message }

    static [System.Exception] Unwrap([System.Exception]$e) {
        while ($null -ne $e.InnerException -and (
                $e -is [System.Management.Automation.MethodInvocationException] -or
                $e -is [System.Reflection.TargetInvocationException] -or
                $e -is [System.AggregateException])) {
            $e = $e.InnerException
        }
        return $e
    }

    static [byte[]] Slice([byte[]]$b, [int]$start, [int]$len) {
        $o = [byte[]]::new($len)
        [Array]::Copy($b, $start, $o, 0, $len)
        return $o
    }

    static [bool] BytesEq([byte[]]$a, [byte[]]$b) {
        if ($null -eq $a -or $null -eq $b -or $a.Length -ne $b.Length) { return $false }
        $acc = 0
        for ($i = 0; $i -lt $a.Length; $i++) { $acc = $acc -bor ($a[$i] -bxor $b[$i]) }
        return $acc -eq 0
    }

    static [string] Hex([byte[]]$b) { return [Convert]::ToHexString($b).ToLowerInvariant() }

    # ── Strict DER ──────────────────────────────────────────────────────────

    hidden static [VerificationException] DerFail([string]$reason, [int]$off) {
        return [VerificationException]::new("Non-DER encoding: $reason at offset $off")
    }

    hidden static [int] ElementEnd([byte[]]$b, [int]$off) {
        $p = $off + 1
        if (($b[$off] -band 0x1f) -eq 0x1f) {
            while (($b[$p] -band 0x80) -ne 0) { $p++ }
            $p++
        }
        [int]$l = $b[$p]
        $p++
        if (($l -band 0x80) -ne 0) {
            $n = $l -band 0x7f
            $l = 0
            for ($i = 0; $i -lt $n; $i++) { $l = ($l -shl 8) -bor $b[$p + $i] }
            $p += $n
        }
        return $p + $l
    }

    hidden static [int] CompareRange([byte[]]$b, [int]$s1, [int]$e1, [int]$s2, [int]$e2) {
        $l1 = $e1 - $s1
        $l2 = $e2 - $s2
        $m = [Math]::Min($l1, $l2)
        for ($i = 0; $i -lt $m; $i++) {
            $d = [int]$b[$s1 + $i] - [int]$b[$s2 + $i]
            if ($d -ne 0) { return $d }
        }
        return $l1 - $l2
    }

    hidden static [void] Walk([byte[]]$b, [int]$off, [int]$end, [int]$depth) {
        while ($off -lt $end) {
            $start = $off
            [int]$tag = $b[$off]
            $off++
            if (($tag -band 0x1f) -eq 0x1f) {
                $first = $true
                [long]$num = 0
                while ($true) {
                    if ($off -ge $end) { throw ([Der]::DerFail('truncated', $start)) }
                    [int]$c = $b[$off]
                    $off++
                    if ($first -and $c -eq 0x80) { throw ([Der]::DerFail('non-minimal tag', $start)) }
                    $first = $false
                    $num = ($num -shl 7) -bor ($c -band 0x7f)
                    if ($num -gt (1 -shl 28)) { throw ([Der]::DerFail('truncated', $start)) }
                    if (($c -band 0x80) -eq 0) { break }
                }
                if ($num -lt 31) { throw ([Der]::DerFail('non-minimal tag', $start)) }
            }
            if ($off -ge $end) { throw ([Der]::DerFail('truncated', $start)) }
            [long]$l = $b[$off]
            $off++
            if ($l -eq 0x80) { throw ([Der]::DerFail('indefinite length', $start)) }
            if (($l -band 0x80) -ne 0) {
                [int]$n = $l -band 0x7f
                if ($n -gt 4 -or $off + $n -gt $end) { throw ([Der]::DerFail('truncated', $start)) }
                if ($b[$off] -eq 0) { throw ([Der]::DerFail('non-minimal length', $start)) }
                $l = 0
                for ($i = 0; $i -lt $n; $i++) { $l = ($l -shl 8) -bor $b[$off + $i] }
                $off += $n
                if ($l -lt 0x80) { throw ([Der]::DerFail('non-minimal length', $start)) }
            }
            if ($l -gt $end - $off) { throw ([Der]::DerFail('truncated', $start)) }
            [int]$len = $l
            $constructed = ($tag -band 0x20) -ne 0
            $universal = ($tag -band 0xc0) -eq 0
            $number = $tag -band 0x1f
            if ($universal -and $constructed -and [Der]::UniversalPrimitive.Contains($number)) {
                throw ([Der]::DerFail('constructed primitive type', $start))
            }
            if ($universal -and -not $constructed) {
                if ($number -eq 1 -and ($len -ne 1 -or ($b[$off] -ne 0x00 -and $b[$off] -ne 0xff))) {
                    throw ([Der]::DerFail('invalid BOOLEAN', $start))
                }
                if ($number -eq 2 -or $number -eq 10) {
                    if ($len -eq 0) { throw ([Der]::DerFail('invalid INTEGER', $start)) }
                    if ($len -gt 1 -and (($b[$off] -eq 0x00 -and $b[$off + 1] -lt 0x80) -or ($b[$off] -eq 0xff -and $b[$off + 1] -ge 0x80))) {
                        throw ([Der]::DerFail('non-minimal INTEGER', $start))
                    }
                }
            }
            if ($constructed) {
                if ($depth + 1 -gt [FidelirConfig]::MaxDerDepth) { throw ([Der]::DerFail('nesting too deep', $start)) }
                [Der]::Walk($b, $off, $off + $len, $depth + 1)
                if ($tag -eq 0x31) {
                    $prevStart = -1
                    $prevEnd = -1
                    $p = $off
                    while ($p -lt $off + $len) {
                        $nxt = [Der]::ElementEnd($b, $p)
                        if ($prevStart -ge 0 -and [Der]::CompareRange($b, $prevStart, $prevEnd, $p, $nxt) -gt 0) {
                            throw ([Der]::DerFail('SET OF not sorted', $start))
                        }
                        $prevStart = $p
                        $prevEnd = $nxt
                        $p = $nxt
                    }
                }
            }
            $off += $len
        }
    }

    static [void] AssertStrict([byte[]]$b) {
        if ($b.Length -eq 0) { throw ([Der]::DerFail('truncated', 0)) }
        [Der]::Walk($b, 0, $b.Length, 0)
        $end = [Der]::ElementEnd($b, 0)
        if ($end -ne $b.Length) { throw ([Der]::DerFail('trailing bytes', $end)) }
    }

    # ── Reader ──────────────────────────────────────────────────────────────

    static [Node] ReadTlv([byte[]]$b, [int]$start, [string]$what) {
        $bad = "${what}: malformed DER"
        $p = $start
        if ($p -ge $b.Length) { throw [VerificationException]::new($bad) }
        [int]$first = $b[$p]
        $p++
        $tag = $first -band 0x1f
        if ($tag -eq 0x1f) {
            $tag = 0
            while ($true) {
                if ($p -ge $b.Length -or $tag -gt (1 -shl 24)) { throw [VerificationException]::new($bad) }
                [int]$c = $b[$p]
                $p++
                $tag = ($tag -shl 7) -bor ($c -band 0x7f)
                if (($c -band 0x80) -eq 0) { break }
            }
        }
        if ($p -ge $b.Length) { throw [VerificationException]::new($bad) }
        [long]$len = $b[$p]
        $p++
        if (($len -band 0x80) -ne 0) {
            [int]$n = $len -band 0x7f
            if ($n -eq 0 -or $n -gt 4 -or $p + $n -gt $b.Length) { throw [VerificationException]::new($bad) }
            $len = 0
            for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor $b[$p + $i] }
            $p += $n
        }
        if ($len -gt $b.Length - $p) { throw [VerificationException]::new($bad) }
        [int]$end = $p + $len
        $node = [Node]::new()
        $node.Full = [Der]::Slice($b, $start, $end - $start)
        $node.Body = [Der]::Slice($b, $p, $end - $p)
        $node.Class = $first -shr 6
        $node.Constructed = ($first -band 0x20) -ne 0
        $node.Tag = $tag
        $node.End = $end
        return $node
    }

    static [Node] ReadOne([byte[]]$b, [string]$what) {
        $n = [Der]::ReadTlv($b, 0, $what)
        if ($n.End -ne $b.Length) { throw [Der]::Fail("${what}: trailing data after DER element") }
        return $n
    }

    static [bool] BitAt([byte[]]$payload, [int]$i) {
        return ($i -shr 3) -lt $payload.Length -and ($payload[$i -shr 3] -band (0x80 -shr ($i -band 7))) -ne 0
    }

    static [object] DecodeOid([byte[]]$b) {
        if ($b.Length -eq 0 -or ($b[$b.Length - 1] -band 0x80) -ne 0) { return $null }
        $arcs = [System.Collections.Generic.List[System.Numerics.BigInteger]]::new()
        $v = [System.Numerics.BigInteger]::Zero
        $started = $false
        foreach ($c in $b) {
            if (-not $started -and $c -eq 0x80) { return $null }
            $started = $true
            $v = $v * 128 + ($c -band 0x7f)
            if (($c -band 0x80) -eq 0) {
                $arcs.Add($v)
                $v = [System.Numerics.BigInteger]::Zero
                $started = $false
            }
        }
        $f = $arcs[0]
        $sb = [System.Text.StringBuilder]::new()
        if ($f -lt 40) { [void]$sb.Append('0.').Append($f.ToString()) }
        elseif ($f -lt 80) { [void]$sb.Append('1.').Append(($f - 40).ToString()) }
        else { [void]$sb.Append('2.').Append(($f - 80).ToString()) }
        for ($i = 1; $i -lt $arcs.Count; $i++) { [void]$sb.Append('.').Append($arcs[$i].ToString()) }
        return $sb.ToString()
    }

    # ── Integers ────────────────────────────────────────────────────────────

    static [System.Numerics.BigInteger] ToBig([byte[]]$twos) {
        $le = [byte[]]$twos.Clone()
        [Array]::Reverse($le)
        return [System.Numerics.BigInteger]::new($le)
    }

    static [string] MagHex([System.Numerics.BigInteger]$abs) {
        if ($abs.IsZero) { return '0' }
        $h = [Der]::Hex($abs.ToByteArray($true, $true)).TrimStart('0')
        if ($h.Length -eq 0) { return '0' }
        return $h
    }

    # Lower-case hex of an INTEGER, "-" prefixed when negative.
    static [string] IntHex([System.Numerics.BigInteger]$v) {
        if ($v.Sign -lt 0) { return '-' + [Der]::MagHex([System.Numerics.BigInteger]::Negate($v)) }
        return [Der]::MagHex($v)
    }

    static [string] IntHexBytes([byte[]]$twos) { return [Der]::IntHex([Der]::ToBig($twos)) }

    static [long] ToLong([byte[]]$b) {
        $v = [Der]::ToBig($b)
        if ($v -gt [long]::MaxValue) { return [long]::MaxValue }
        if ($v -lt [long]::MinValue) { return [long]::MinValue }
        return [long]$v
    }

    # ── Writer ──────────────────────────────────────────────────────────────

    static [byte[]] Tlv([int]$tag, [byte[][]]$parts) {
        $n = 0
        foreach ($p in $parts) { $n += $p.Length }
        $ms = [System.IO.MemoryStream]::new()
        $ms.WriteByte([byte]$tag)
        if ($n -lt 0x80) {
            $ms.WriteByte([byte]$n)
        } else {
            $lb = [System.Collections.Generic.List[byte]]::new()
            for ($x = $n; $x -gt 0; $x = $x -shr 8) { $lb.Insert(0, [byte]($x -band 0xff)) }
            $ms.WriteByte([byte](0x80 -bor $lb.Count))
            $arr = $lb.ToArray()
            $ms.Write($arr, 0, $arr.Length)
        }
        foreach ($p in $parts) { $ms.Write($p, 0, $p.Length) }
        return $ms.ToArray()
    }

    static [byte[]] Seq([byte[][]]$parts) { return [Der]::Tlv(0x30, $parts) }

    static [byte[]] UInt([System.Numerics.BigInteger]$v) { return [Der]::Tlv(0x02, [byte[][]](, $v.ToByteArray($false, $true))) }

    # DER OBJECT IDENTIFIER from dotted notation, validating the arcs.
    static [byte[]] EncodeOid([string]$dotted) {
        $parts = $dotted.Split('.')
        if ($parts.Length -lt 2) { throw [System.FormatException]::new('too few arcs') }
        $arcs = [System.Collections.Generic.List[System.Numerics.BigInteger]]::new()
        foreach ($p in $parts) {
            if ($p -cnotmatch '^[0-9]+\z' -or ($p.Length -gt 1 -and $p[0] -eq [char]'0')) {
                throw [System.FormatException]::new("invalid arc '$p'")
            }
            $arcs.Add([System.Numerics.BigInteger]::Parse($p, [System.Globalization.CultureInfo]::InvariantCulture))
        }
        if ($arcs[0] -gt 2 -or ($arcs[0] -lt 2 -and $arcs[1] -gt 39)) { throw [System.FormatException]::new('invalid first arcs') }
        $body = [System.Collections.Generic.List[byte]]::new()
        $all = [System.Collections.Generic.List[System.Numerics.BigInteger]]::new()
        $all.Add($arcs[0] * 40 + $arcs[1])
        for ($i = 2; $i -lt $arcs.Count; $i++) { $all.Add($arcs[$i]) }
        foreach ($a in $all) {
            $v = $a
            $tmp = [System.Collections.Generic.List[byte]]::new()
            $tmp.Add([byte][int]($v % 128))
            $v = [System.Numerics.BigInteger]::Divide($v, 128)
            while ($v -gt 0) {
                $tmp.Insert(0, [byte](0x80 -bor [int]($v % 128)))
                $v = [System.Numerics.BigInteger]::Divide($v, 128)
            }
            $body.AddRange($tmp)
        }
        return [Der]::Tlv(0x06, [byte[][]](, $body.ToArray()))
    }

    # ── Times ───────────────────────────────────────────────────────────────

    hidden static [bool] AllDigits([string]$s) { return $s -cmatch '^[0-9]+\z' }

    hidden static [object] FromParts([int]$y, [int]$mo, [int]$d, [int]$h, [int]$mi, [int]$s) {
        if ($mo -lt 1 -or $mo -gt 12 -or $y -lt 1 -or $d -lt 1 -or $d -gt [DateTime]::DaysInMonth($y, $mo) -or $h -gt 23 -or $mi -gt 59 -or $s -gt 59) {
            return $null
        }
        return [DateTime]::new($y, $mo, $d, $h, $mi, $s, [DateTimeKind]::Utc)
    }

    hidden static [long] FractionTicks([string]$f) {
        $t = $f
        if ($t.Length -gt 7) { $t = $t.Substring(0, 7) }
        return [long]::Parse($t.PadRight(7, '0'), [System.Globalization.CultureInfo]::InvariantCulture)
    }

    hidden static [int] Num([string]$s, [int]$start, [int]$len) {
        return [int]::Parse($s.Substring($start, $len), [System.Globalization.CultureInfo]::InvariantCulture)
    }

    # UTCTime / GeneralizedTime as used in certificates, CRLs and OCSP (UTC "Z" only).
    static [DateTime] ParseTime([Node]$n, [string]$what) {
        $bad = "${what}: invalid time"
        $s = [System.Text.Encoding]::ASCII.GetString($n.Body)
        if ($n.Constructed -or -not $s.EndsWith('Z')) { throw [VerificationException]::new($bad) }
        $core = $s.Substring(0, $s.Length - 1)
        if ($n.IsUniv([Node]::TUtcTime)) {
            if ($core.Length -ne 12 -or -not [Der]::AllDigits($core)) { throw [VerificationException]::new($bad) }
            $yy = [Der]::Num($core, 0, 2)
            $year = if ($yy -lt 50) { 2000 + $yy } else { 1900 + $yy }
            $t = [Der]::FromParts($year, [Der]::Num($core, 2, 2), [Der]::Num($core, 4, 2), [Der]::Num($core, 6, 2), [Der]::Num($core, 8, 2), [Der]::Num($core, 10, 2))
            if ($null -eq $t) { throw [VerificationException]::new($bad) }
            return $t
        }
        if ($n.IsUniv([Node]::TGeneralizedTime)) {
            if ($core.Length -lt 14 -or -not [Der]::AllDigits($core.Substring(0, 14))) { throw [VerificationException]::new($bad) }
            $t = [Der]::FromParts([Der]::Num($core, 0, 4), [Der]::Num($core, 4, 2), [Der]::Num($core, 6, 2), [Der]::Num($core, 8, 2), [Der]::Num($core, 10, 2), [Der]::Num($core, 12, 2))
            if ($null -eq $t) { throw [VerificationException]::new($bad) }
            if ($core.Length -gt 14) {
                if ($core[14] -ne [char]'.' -or -not [Der]::AllDigits($core.Substring(15))) { throw [VerificationException]::new($bad) }
                $t = $t.AddTicks([Der]::FractionTicks($core.Substring(15)))
            }
            return $t
        }
        throw [VerificationException]::new($bad)
    }

    # TSTInfo.genTime: ^\d{14}(\.\d*[1-9])?Z$ with a valid calendar date.
    static [DateTime] ParseGenTime([Node]$n) {
        if (-not $n.IsUniv([Node]::TGeneralizedTime) -or $n.Constructed) { throw [Der]::Fail('TSTInfo.genTime: expected GeneralizedTime') }
        $s = [System.Text.Encoding]::Latin1.GetString($n.Body)
        if ($s -cnotmatch '^[0-9]{14}(\.[0-9]*[1-9])?Z\z') {
            throw [Der]::Fail("Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): `"$s`"")
        }
        $t = [Der]::FromParts([Der]::Num($s, 0, 4), [Der]::Num($s, 4, 2), [Der]::Num($s, 6, 2), [Der]::Num($s, 8, 2), [Der]::Num($s, 10, 2), [Der]::Num($s, 12, 2))
        if ($null -eq $t) { throw [Der]::Fail("Invalid calendar date in genTime `"$s`"") }
        if ($s.Length -gt 15) { $t = $t.AddTicks([Der]::FractionTicks($s.Substring(15, $s.Length - 16))) }
        return $t
    }

    static [string] FmtMillis([DateTime]$t) { return $t.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [System.Globalization.CultureInfo]::InvariantCulture) }
    static [string] FmtSeconds([DateTime]$t) { return $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture) }

    # ── PEM ─────────────────────────────────────────────────────────────────

    static [bool] Contains([byte[]]$hay, [string]$needle) {
        return [System.Text.Encoding]::Latin1.GetString($hay).Contains($needle, [StringComparison]::Ordinal)
    }

    static [System.Collections.Generic.List[byte[]]] PemBlocks([byte[]]$data, [string]$label) {
        $text = [System.Text.Encoding]::Latin1.GetString($data)
        $begin = "-----BEGIN $label-----"
        $endMark = "-----END $label-----"
        $out = [System.Collections.Generic.List[byte[]]]::new()
        $pos = 0
        while (($pos = $text.IndexOf($begin, $pos, [StringComparison]::Ordinal)) -ge 0) {
            $bodyStart = $pos + $begin.Length
            $stop = $text.IndexOf($endMark, $bodyStart, [StringComparison]::Ordinal)
            if ($stop -lt 0) { throw [System.FormatException]::new('unterminated PEM block') }
            $sb = [System.Text.StringBuilder]::new()
            foreach ($ch in $text.Substring($bodyStart, $stop - $bodyStart).ToCharArray()) {
                if (-not [char]::IsWhiteSpace($ch)) { [void]$sb.Append($ch) }
            }
            $out.Add([Convert]::FromBase64String($sb.ToString()))
            $pos = $stop + $endMark.Length
        }
        return $out
    }

    # ── RFC 4514 ────────────────────────────────────────────────────────────

    hidden static [hashtable] $ShortNames = @{
        '2.5.4.3' = 'CN'; '2.5.4.7' = 'L'; '2.5.4.8' = 'ST'; '2.5.4.10' = 'O'; '2.5.4.11' = 'OU'; '2.5.4.6' = 'C'
        '2.5.4.9' = 'STREET'; '0.9.2342.19200300.100.1.25' = 'DC'; '0.9.2342.19200300.100.1.1' = 'UID'
    }

    hidden static [object] DirectoryString([Node]$v) {
        if ($v.Class -ne 0 -or $v.Constructed) { return $null }
        try {
            switch ($v.Tag) {
                12 { return [System.Text.UTF8Encoding]::new($false, $true).GetString($v.Body) }
                { $_ -in 18, 19, 20, 22, 26 } { return [System.Text.Encoding]::Latin1.GetString($v.Body) }
                30 { if ($v.Body.Length % 2 -eq 0) { return [System.Text.UnicodeEncoding]::new($true, $false, $true).GetString($v.Body) } }
                28 { if ($v.Body.Length % 4 -eq 0) { return [System.Text.UTF32Encoding]::new($true, $false, $true).GetString($v.Body) } }
            }
        } catch {
            return $null
        }
        return $null
    }

    hidden static [string] EscapeDn([string]$s) {
        $sb = [System.Text.StringBuilder]::new()
        foreach ($c in $s.ToCharArray()) {
            if ('\"+,;<>'.IndexOf($c) -ge 0) { [void]$sb.Append('\').Append($c) }
            elseif ($c -eq [char]0) { [void]$sb.Append('\00') }
            else { [void]$sb.Append($c) }
        }
        $o = $sb.ToString()
        if ($o.StartsWith(' ') -or $o.StartsWith('#')) { $o = '\' + $o }
        if ($o.EndsWith(' ') -and -not $o.EndsWith('\ ', [StringComparison]::Ordinal)) { $o = $o.Substring(0, $o.Length - 1) + '\ ' }
        return $o
    }

    static [string] Rfc4514([byte[]]$nameDer) {
        $rdns = [Der]::ReadOne($nameDer, 'Name').Seq('Name')
        $out = [System.Collections.Generic.List[string]]::new()
        for ($i = $rdns.Count - 1; $i -ge 0; $i--) {
            $parts = [System.Collections.Generic.List[string]]::new()
            foreach ($atv in $rdns[$i].Set('RelativeDistinguishedName')) {
                $k = $atv.Seq('AttributeTypeAndValue')
                if ($k.Count -ne 2) { throw [Der]::Fail('AttributeTypeAndValue: malformed') }
                $oidStr = $k[0].Oid('AttributeType')
                $key = if ([Der]::ShortNames.ContainsKey($oidStr)) { [Der]::ShortNames[$oidStr] } else { $oidStr }
                $s = [Der]::DirectoryString($k[1])
                if ($null -ne $s) { $parts.Add("$key=$([Der]::EscapeDn($s))") }
                else { $parts.Add("$key=#$([Der]::Hex($k[1].Full))") }
            }
            $out.Add([string]::Join('+', $parts))
        }
        return [string]::Join(',', $out)
    }
}

# Allowed digest algorithms.
class HashSpec {
    [string] $Name
    [string] $Label
    [string] $OidValue
    [int] $Size
    [System.Security.Cryptography.HashAlgorithmName] $Algorithm

    HashSpec([string]$n, [string]$l, [string]$o, [int]$s, [System.Security.Cryptography.HashAlgorithmName]$a) {
        $this.Name = $n; $this.Label = $l; $this.OidValue = $o; $this.Size = $s; $this.Algorithm = $a
    }

    static [HashSpec[]] $All = @(
        [HashSpec]::new('sha256', 'SHA-256', [Oid]::Sha256, 32, [System.Security.Cryptography.HashAlgorithmName]::SHA256),
        [HashSpec]::new('sha384', 'SHA-384', [Oid]::Sha384, 48, [System.Security.Cryptography.HashAlgorithmName]::SHA384),
        [HashSpec]::new('sha512', 'SHA-512', [Oid]::Sha512, 64, [System.Security.Cryptography.HashAlgorithmName]::SHA512))

    static [HashSpec] ByName([string]$name) {
        if ($null -eq $name) { return $null }
        $lower = $name.ToLowerInvariant()
        foreach ($h in [HashSpec]::All) { if ($h.Name -ceq $lower) { return $h } }
        return $null
    }

    static [HashSpec] ByOid([string]$o) {
        foreach ($h in [HashSpec]::All) { if ($h.OidValue -ceq $o) { return $h } }
        return $null
    }

    [byte[]] Digest([byte[]]$data) {
        switch ($this.Name) {
            'sha384' { return [System.Security.Cryptography.SHA384]::HashData($data) }
            'sha512' { return [System.Security.Cryptography.SHA512]::HashData($data) }
        }
        return [System.Security.Cryptography.SHA256]::HashData($data)
    }

    # Exactly one of data / stream / digest; the stream is read to EOF and never disposed.
    [byte[]] HashInput([byte[]]$data, [System.IO.Stream]$stream, [byte[]]$digest) {
        if ($null -ne $digest) { return [byte[]]$digest.Clone() }
        if ($null -ne $data) { return $this.Digest($data) }
        $h = [System.Security.Cryptography.IncrementalHash]::CreateHash($this.Algorithm)
        try {
            $buf = [byte[]]::new(64 * 1024)
            try {
                while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) { $h.AppendData($buf, 0, $n) }
            } catch {
                throw [InputReadException]::new("Cannot read input stream: $([Der]::Msg($_.Exception))")
            }
            return $h.GetHashAndReset()
        } finally {
            $h.Dispose()
        }
    }
}
