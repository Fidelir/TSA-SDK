# DER over lower-case hex (docs/sdk-contract.md §6): strict walker, navigation, RFC 4514 names, CRL scan.
# Small structures (tokens, certificates, OCSP responses) are navigated in pure Bash; CRLs, which may be
# several MiB, are scanned in a single awk pass.

DER_FUNCS='
function hb(i) { return HX[substr(X, 2 * i + 1, 2)] }
function fail(reason, off) { printf "Non-DER encoding: %s at offset %d\n", reason, off; exit 1 }
function elem_end(off,   p, l, n, i) {
    p = off + 1
    if (hb(off) % 32 == 31) { while (hb(p) >= 128) p++; p++ }
    l = hb(p); p++
    if (l >= 128) { n = l - 128; l = 0; for (i = 0; i < n; i++) l = l * 256 + hb(p + i); p += n }
    return p + l
}
function walk(off, end, depth,   start, tag, first, num, c, l, n, i, len, cons, number, ps, pe, p, nx, b0, b1) {
    while (off < end) {
        start = off; tag = hb(off); off++
        if (tag % 32 == 31) {
            first = 1; num = 0
            while (1) {
                if (off >= end) fail("truncated", start)
                c = hb(off); off++
                if (first && c == 128) fail("non-minimal tag", start)
                first = 0
                num = num * 128 + c % 128
                if (num > 268435456) fail("truncated", start)
                if (c < 128) break
            }
            if (num < 31) fail("non-minimal tag", start)
        }
        if (off >= end) fail("truncated", start)
        l = hb(off); off++
        if (l == 128) fail("indefinite length", start)
        if (l > 128) {
            n = l - 128
            if (n > 4 || off + n > end) fail("truncated", start)
            if (hb(off) == 0) fail("non-minimal length", start)
            l = 0; for (i = 0; i < n; i++) l = l * 256 + hb(off + i)
            off += n
            if (l < 128) fail("non-minimal length", start)
        }
        if (l > end - off) fail("truncated", start)
        len = l
        cons = int(tag / 32) % 2
        number = tag % 32
        if (tag < 64 && cons && (number in PRIM)) fail("constructed primitive type", start)
        if (tag < 64 && !cons) {
            if (number == 1 && (len != 1 || (hb(off) != 0 && hb(off) != 255))) fail("invalid BOOLEAN", start)
            if (number == 2 || number == 10) {
                if (len == 0) fail("invalid INTEGER", start)
                if (len > 1) {
                    b0 = hb(off); b1 = hb(off + 1)
                    if ((b0 == 0 && b1 < 128) || (b0 == 255 && b1 >= 128)) fail("non-minimal INTEGER", start)
                }
            }
        }
        if (cons) {
            if (depth + 1 > maxdepth) fail("nesting too deep", start)
            walk(off, off + len, depth + 1)
            if (tag == 49) {
                ps = -1
                for (p = off; p < off + len; p = nx) {
                    nx = elem_end(p)
                    if (ps >= 0 && (substr(X, 2 * ps + 1, 2 * (pe - ps)) "") > (substr(X, 2 * p + 1, 2 * (nx - p)) "")) fail("SET OF not sorted", start)
                    ps = p; pe = nx
                }
            }
        }
        off += len
    }
}
# Header of the element at byte offset off: sets TAG, HL (header bytes) and CL (content bytes); 0 when malformed.
function hdr(off,   p, l, n, i) {
    if (off >= N) return 0
    TAG = hb(off); p = off + 1
    if (TAG % 32 == 31) { while (p < N && hb(p) >= 128) p++; p++ }
    if (p >= N) return 0
    l = hb(p); p++
    if (l == 128) return 0
    if (l > 128) { n = l - 128; if (n > 4 || p + n > N) return 0; l = 0; for (i = 0; i < n; i++) l = l * 256 + hb(p + i); p += n }
    HL = p - off; CL = l
    return (off + HL + CL <= N)
}
function hexat(off, len) { return substr(X, 2 * off + 1, 2 * len) }
function oid_text(h,   n, i, b, v, out, first) {
    n = length(h) / 2; v = 0; out = ""; first = 1
    for (i = 0; i < n; i++) {
        b = HX[substr(h, 2 * i + 1, 2)]
        v = v * 128 + b % 128
        if (b < 128) {
            if (first) { out = (v < 40 ? "0." v : v < 80 ? "1." (v - 40) : "2." (v - 80)); first = 0 }
            else out = out "." v
            v = 0
        }
    }
    return out
}
function init_tables(   i, pl) {
    for (i = 0; i < 256; i++) HX[sprintf("%02x", i)] = i
    split("1 2 3 4 5 6 9 10 12 13 18 19 20 21 22 23 24 25 26 27 28 30", pl, " ")
    for (i in pl) PRIM[pl[i]] = 1
}
'

DER_MAIN='
BEGIN {
    init_tables()
    getline X
    N = length(X) / 2
    if (mode == "walk") {
        if (N == 0) fail("truncated", 0)
        walk(0, N, 0)
        e = elem_end(0)
        if (e != N) fail("trailing bytes", e)
        exit 0
    }
    if (mode == "oid") { print oid_text(X); exit 0 }
}'

# RFC 4514 rendering of a DER Name (docs/sdk-contract.md §10).
RFC4514_AWK='
function utf8(cp) {
    if (cp < 128) return sprintf("%c", cp)
    if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + cp % 64)
    if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + int(cp / 64) % 64, 128 + cp % 64)
    return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + int(cp / 4096) % 64, 128 + int(cp / 64) % 64, 128 + cp % 64)
}
function esc(c) {
    if (c == "\\" || c == "\"" || c == "+" || c == "," || c == ";" || c == "<" || c == ">") return "\\" c
    return c
}
# Decoded, escaped text of a string value, or "" with OK=0 when the tag is not a character string.
function strval(tag, off, len,   out, i, cp, b, n, s) {
    OK = 1; out = ""
    if (tag == 12 || tag == 19 || tag == 22 || tag == 18 || tag == 26 || tag == 20) {
        for (i = 0; i < len; i++) {
            b = hb(off + i)
            if (b == 0) out = out "\\00"
            else if (tag == 20 && b >= 128) out = out utf8(b)
            else out = out esc(sprintf("%c", b))
        }
    } else if (tag == 30 || tag == 28) {
        n = (tag == 30) ? 2 : 4
        if (len % n) { OK = 0; return "" }
        for (i = 0; i < len; i += n) {
            cp = (n == 2) ? hb(off + i) * 256 + hb(off + i + 1) : ((hb(off + i) * 256 + hb(off + i + 1)) * 256 + hb(off + i + 2)) * 256 + hb(off + i + 3)
            if (n == 2 && cp >= 55296 && cp < 56320 && i + 2 < len) {
                cp = 65536 + (cp - 55296) * 1024 + (hb(off + i + 2) * 256 + hb(off + i + 3) - 56320); i += 2
            }
            if (cp == 0) out = out "\\00"
            else if (cp < 128) out = out esc(sprintf("%c", cp))
            else out = out utf8(cp)
        }
    } else { OK = 0; return "" }
    if (substr(out, 1, 1) == " " || substr(out, 1, 1) == "#") out = "\\" out
    if (substr(out, length(out)) == " " && substr(out, length(out) - 1) != "\\ ") out = substr(out, 1, length(out) - 1) "\\ "
    return out
}
BEGIN {
    init_tables()
    split("2.5.4.3 CN 2.5.4.7 L 2.5.4.8 ST 2.5.4.10 O 2.5.4.11 OU 2.5.4.6 C 2.5.4.9 STREET 0.9.2342.19200300.100.1.25 DC 0.9.2342.19200300.100.1.1 UID", sn, " ")
    for (i = 1; i < 18; i += 2) SHORT[sn[i]] = sn[i + 1]
    getline X
    N = length(X) / 2
    if (!hdr(0) || TAG != 48) exit 1
    out = ""
    for (r = HL; r < N; r = re) {
        if (!hdr(r) || TAG != 49) exit 1
        re = r + HL + CL; rdn = ""
        for (a = r + HL; a < re; a = ae) {
            if (!hdr(a) || TAG != 48) exit 1
            ae = a + HL + CL
            o = a + HL
            if (!hdr(o) || TAG != 6) exit 1
            oid = oid_text(hexat(o + HL, CL))
            v = o + HL + CL
            if (!hdr(v)) exit 1
            key = (oid in SHORT) ? SHORT[oid] : oid
            s = strval(TAG, v + HL, CL)
            part = OK ? key "=" s : key "=#" hexat(v, HL + CL)
            rdn = (rdn == "") ? part : rdn "+" part
        }
        out = (out == "") ? rdn : rdn "," out
    }
    print out
}'

# Single-pass CRL scan. Prints "key value..." lines: tbs <offset> <length>, sigalg, sig, issuer, this,
# next, ext <oid> <critical> <value>, revoked <time-tag> <time-hex>; or "malformed <reason>" with status 1.
CRL_AWK='
function bad(r) { print "malformed " r; exit 1 }
BEGIN {
    init_tables()
    getline X
    N = length(X) / 2
    if (!hdr(0) || TAG != 48 || HL + CL != N) bad("not a CertificateList")
    p = HL
    if (!hdr(p) || TAG != 48) bad("missing tbsCertList")
    printf "tbs %d %d\n", p, HL + CL
    ts = p + HL; te = ts + CL; q = p + HL + CL
    if (!hdr(q) || TAG != 48) bad("missing signatureAlgorithm")
    qe = q + HL + CL; a = q + HL
    if (!hdr(a) || TAG != 6) bad("bad signatureAlgorithm")
    print "sigalg " hexat(a + HL, CL)
    q = qe
    if (!hdr(q) || TAG != 3 || CL < 1 || q + HL + CL != N) bad("missing signature")
    print "sig " hexat(q + HL + 1, CL - 1)
    p = ts
    if (!hdr(p)) bad("truncated tbsCertList")
    if (TAG == 2) { p += HL + CL; if (!hdr(p)) bad("truncated tbsCertList") }
    if (TAG != 48) bad("missing tbs signature")
    p += HL + CL
    if (!hdr(p) || TAG != 48) bad("missing issuer")
    print "issuer " hexat(p, HL + CL)
    p += HL + CL
    if (!hdr(p) || (TAG != 23 && TAG != 24)) bad("missing thisUpdate")
    printf "this %02x %s\n", TAG, hexat(p + HL, CL)
    p += HL + CL
    if (p < te && hdr(p) && (TAG == 23 || TAG == 24)) { printf "next %02x %s\n", TAG, hexat(p + HL, CL); p += HL + CL }
    if (p < te && hdr(p) && TAG == 48) {
        rs = p + HL; rend = rs + CL
        for (e = rs; e < rend; e = ee) {
            if (!hdr(e) || TAG != 48) bad("bad revokedCertificates entry")
            ee = e + HL + CL; s = e + HL
            if (!hdr(s) || TAG != 2) bad("bad revoked serial")
            ser = hexat(s + HL, CL); t = s + HL + CL
            if (!hdr(t) || (TAG != 23 && TAG != 24)) bad("bad revocationDate")
            if (ser == serial && !found) { printf "revoked %02x %s\n", TAG, hexat(t + HL, CL); found = 1 }
        }
        p = rend
    }
    if (p < te && hdr(p) && TAG == 160) {
        x = p + HL
        if (!hdr(x) || TAG != 48) bad("bad crlExtensions")
        xe = x + HL + CL
        for (e = x + HL; e < xe; e = ee) {
            if (!hdr(e) || TAG != 48) bad("bad extension")
            ee = e + HL + CL; o = e + HL
            if (!hdr(o) || TAG != 6) bad("bad extension OID")
            oid = hexat(o + HL, CL); c = o + HL + CL; crit = 0
            if (!hdr(c)) bad("bad extension")
            if (TAG == 1) { crit = (hb(c + HL) == 255); c += HL + CL; if (!hdr(c)) bad("bad extension") }
            if (TAG != 4) bad("bad extension value")
            if ((oid) in SEEN) bad("duplicate extension")
            SEEN[oid] = 1
            print "ext " oid " " crit " " hexat(c + HL, CL)
        }
        p = xe
    }
    if (p != te) bad("unexpected tbsCertList field")
}'

# ── pure-Bash navigation (lower-case hex strings, offsets in hex characters) ─────────────────────────

# Header at hex offset $2 of $1: H_TAG (first tag byte), H_HL / H_CL (header / content length in hex chars).
der_hdr() {
    local h="$1" o="$2" p l n len=${#1}
    (( o + 4 <= len )) || return 1
    H_TAG=$(( 16#${h:o:2} ))
    p=$(( o + 2 ))
    if (( (H_TAG & 31) == 31 )); then
        while (( p < len && 16#${h:p:2} >= 128 )); do p=$(( p + 2 )); done
        p=$(( p + 2 ))
        (( p + 2 <= len )) || return 1
    fi
    l=$(( 16#${h:p:2} ))
    p=$(( p + 2 ))
    if (( l == 128 )); then return 1; fi
    if (( l > 128 )); then
        n=$(( l - 128 ))
        (( n <= 4 && p + 2 * n <= len )) || return 1
        l=$(( 16#${h:p:2*n} ))
        p=$(( p + 2 * n ))
    fi
    H_HL=$(( p - o ))
    H_CL=$(( l * 2 ))
    (( o + H_HL + H_CL <= len ))
}

# Tag and content of the single element $1: D_TAG, D_BODY.
der_body() {
    der_hdr "$1" 0 || return 1
    (( H_HL + H_CL == ${#1} )) || return 1
    D_TAG=$H_TAG
    D_BODY="${1:H_HL:H_CL}"
}

# Children of the constructed element $1: K_TAG[] and K_HEX[] (full TLVs), K_N.
der_kids() {
    local h="$1" o e
    K_TAG=() K_HEX=() K_N=0
    der_hdr "$h" 0 || return 1
    (( H_TAG & 32 )) || return 1
    o=$H_HL
    e=$(( H_HL + H_CL ))
    (( e == ${#h} )) || return 1
    while (( o < e )); do
        der_hdr "$h" "$o" || return 1
        K_TAG[K_N]=$H_TAG
        K_HEX[K_N]="${h:o:H_HL+H_CL}"
        K_N=$(( K_N + 1 ))
        o=$(( o + H_HL + H_CL ))
    done
    (( o == e ))
}

# Lower-case hex of a file.
hex_of_file() { od -An -v -tx1 -- "$1" | tr -d ' \n'; }

# Writes the bytes of hex string $1 to file $2.
hex_to_file() {
    local h="$1" out="$2" chunk
    : > "$out"
    while [[ -n "$h" ]]; do
        chunk="${h:0:4096}"
        h="${h:4096}"
        # shellcheck disable=SC2059
        printf "$(printf '%s' "$chunk" | sed 's/../\\x&/g')" >> "$out"
    done
}

# Text of the bytes in hex $1 (caller guarantees no NUL bytes); trailing newlines are preserved.
hex_str() {
    local s
    s=$(printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"; printf x)
    printf '%s' "${s%x}"
}

# Lower-case hex digest of the bytes in hex $2 with algorithm $1 (sha1|sha256|sha384|sha512).
hex_digest() {
    hex_to_file "$2" "$WORK/dg.bin"
    openssl dgst "-$1" -r "$WORK/dg.bin" | awk '{print tolower($1)}'
}

# Prints the strict-DER failure message for hex $1 (empty when canonical).
der_walk() { printf '%s\n' "$1" | awk -v mode=walk -v maxdepth="$MAX_DER_DEPTH" "$DER_FUNCS$DER_MAIN"; }

# Dotted text of OBJECT IDENTIFIER content hex.
der_oid_text() { printf '%s\n' "$1" | awk -v mode=oid "$DER_FUNCS$DER_MAIN"; }

# RFC 4514 text of a DER Name.
der_rfc4514() { printf '%s\n' "$1" | awk "$DER_FUNCS$RFC4514_AWK"; }

# CRL scan of hex on stdin for serial content hex $1.
der_crl_scan() { awk -v serial="$1" "$DER_FUNCS$CRL_AWK"; }

# Lower-case hex of an INTEGER's content octets, "-" prefixed when negative, without leading zeros.
der_int_hex() {
    local h="$1" out="" i b carry=1 neg=""
    if (( 16#${h:0:2} >= 128 )); then
        neg="-"
        for (( i = ${#h} - 2; i >= 0; i -= 2 )); do
            b=$(( 255 - 16#${h:i:2} + carry ))
            carry=$(( b > 255 ? 1 : 0 ))
            out="$(printf '%02x' $(( b & 255 )))$out"
        done
        h="$out"
    fi
    while [[ "${h:0:1}" == "0" && ${#h} -gt 1 ]]; do h="${h:1}"; done
    printf '%s%s' "$neg" "$h"
}

# TLV hex for tag hex $1 and content hex $2.
der_tlv() {
    local n=$(( ${#2} / 2 )) l
    if (( n < 128 )); then l=$(printf '%02x' "$n")
    elif (( n < 256 )); then l=$(printf '81%02x' "$n")
    elif (( n < 65536 )); then l=$(printf '82%04x' "$n")
    else l=$(printf '83%06x' "$n"); fi
    printf '%s%s%s' "$1" "$l" "$2"
}

# ── time ─────────────────────────────────────────────────────────────────────

# Epoch of UTC civil time Y M D h m s (decimal strings, leading zeros allowed).
civil_epoch() {
    local y=$((10#$1)) m=$((10#$2)) d=$((10#$3)) era yoe mp doy doe
    (( m <= 2 )) && y=$(( y - 1 ))
    era=$(( (y >= 0 ? y : y - 399) / 400 ))
    yoe=$(( y - era * 400 ))
    mp=$(( m > 2 ? m - 3 : m + 9 ))
    doy=$(( (153 * mp + 2) / 5 + d - 1 ))
    doe=$(( yoe * 365 + yoe / 4 - yoe / 100 + doy ))
    printf '%d' $(( (era * 146097 + doe - 719468) * 86400 + 10#$4 * 3600 + 10#$5 * 60 + 10#$6 ))
}

# Decodes a UTCTime / GeneralizedTime value (tag as hex "17"/"18" or decimal 23/24):
# T_EPOCH, T_ISO (seconds), T_FRAC (digits).
der_time() {
    local tag="$1" s
    s=$(hex_str "$2")
    T_FRAC=""
    case "$tag" in 17|23) tag=17 ;; 18|24) tag=18 ;; *) return 1 ;; esac
    if [[ "$tag" == "17" ]]; then
        [[ "$s" =~ ^([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]] || return 1
        local yy=$((10#${BASH_REMATCH[1]}))
        T_Y=$(( yy < 50 ? 2000 + yy : 1900 + yy ))
    else
        [[ "$s" =~ ^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(\.([0-9]+))?Z$ ]] || return 1
        T_Y=$((10#${BASH_REMATCH[1]}))
        T_FRAC="${BASH_REMATCH[8]}"
    fi
    T_MO=$((10#${BASH_REMATCH[2]})) T_D=$((10#${BASH_REMATCH[3]})) T_H=$((10#${BASH_REMATCH[4]}))
    T_MI=$((10#${BASH_REMATCH[5]})) T_S=$((10#${BASH_REMATCH[6]}))
    valid_civil "$T_Y" "$T_MO" "$T_D" "$T_H" "$T_MI" "$T_S" || return 1
    T_EPOCH=$(civil_epoch "$T_Y" "$T_MO" "$T_D" "$T_H" "$T_MI" "$T_S")
    T_ISO=$(printf '%04d-%02d-%02dT%02d:%02d:%02dZ' "$T_Y" "$T_MO" "$T_D" "$T_H" "$T_MI" "$T_S")
}

valid_civil() {
    local y="$1" m="$2" d="$3" dim
    (( y >= 1 && m >= 1 && m <= 12 && d >= 1 && $4 < 24 && $5 < 60 && $6 < 60 )) || return 1
    case "$m" in
        4|6|9|11) dim=30 ;;
        2) if (( (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 )); then dim=29; else dim=28; fi ;;
        *) dim=31 ;;
    esac
    (( d <= dim ))
}

# ISO-8601 of an epoch (seconds precision).
epoch_iso() {
    local z=$(( $1 / 86400 )) s=$(( $1 % 86400 )) era doe yoe y doy mp d m
    z=$(( z + 719468 ))
    era=$(( (z >= 0 ? z : z - 146096) / 146097 ))
    doe=$(( z - era * 146097 ))
    yoe=$(( (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365 ))
    y=$(( yoe + era * 400 ))
    doy=$(( doe - (365 * yoe + yoe / 4 - yoe / 100) ))
    mp=$(( (5 * doy + 2) / 153 ))
    d=$(( doy - (153 * mp + 2) / 5 + 1 ))
    m=$(( mp < 10 ? mp + 3 : mp - 9 ))
    (( m <= 2 )) && y=$(( y + 1 ))
    printf '%04d-%02d-%02dT%02d:%02d:%02dZ' "$y" "$m" "$d" $(( s / 3600 )) $(( s % 3600 / 60 )) $(( s % 60 ))
}
