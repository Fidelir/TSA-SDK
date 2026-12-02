# HTTP transport (hardened curl) and certificate-URL network policy (docs/sdk-contract.md §4, §5).
#
# Functions report failures through TRANSPORT_ERR and a non-zero status; callers must not run them in a
# subshell when they need the globals.

TRANSPORT_ERR=""
POLICY_REASON=""
POLICY_RESOLVE=""

# Splits $1 into U_SCHEME (lower-case), U_HOST (lower-case, no brackets), U_PORT ("" when absent, "bad" when invalid).
url_split() {
    local url="$1" rest auth
    U_SCHEME="" U_HOST="" U_PORT=""
    case "$url" in
        *://*) ;;
        *) return 1 ;;
    esac
    U_SCHEME=$(printf '%s' "${url%%://*}" | tr 'A-Z' 'a-z')
    rest="${url#*://}"
    auth="${rest%%[/?#]*}"
    auth="${auth##*@}"
    if [[ "${auth:0:1}" == "[" ]]; then
        [[ "$auth" == *"]"* ]] || return 1
        U_HOST="${auth#[}"
        U_HOST="${U_HOST%%]*}"
        rest="${auth#*]}"
        if [[ -n "$rest" ]]; then
            [[ "${rest:0:1}" == ":" ]] || { U_PORT="bad"; rest=""; }
            rest="${rest#:}"
            [[ -z "$U_PORT" ]] && U_PORT="$rest"
        fi
    else
        U_HOST="${auth%%:*}"
        [[ "$auth" == *:* ]] && U_PORT="${auth#*:}"
    fi
    U_HOST=$(printf '%s' "$U_HOST" | tr 'A-Z' 'a-z')
    if [[ -n "$U_PORT" ]]; then
        if [[ ! "$U_PORT" =~ ^[0-9]+$ ]] || (( 10#$U_PORT > 65535 )); then U_PORT="bad"; fi
    fi
    return 0
}

is_http_url() {
    url_split "$1" || return 1
    [[ ( "$U_SCHEME" == "http" || "$U_SCHEME" == "https" ) && -n "$U_HOST" ]]
}

# Classifies an IP literal: prints "<blocked 0|1> <RFC 5952 text>", or nothing when $1 is not an IP literal.
IP_AWK='
function v4(s, o,   p, n, i) {
    n = split(s, p, ".")
    if (n != 4) return 0
    for (i = 1; i <= 4; i++) {
        if (p[i] !~ /^(0|[1-9][0-9]*)$/ || length(p[i]) > 3 || p[i] + 0 > 255) return 0
        o[i] = p[i] + 0
    }
    return 1
}
function hex16(s) { return s ~ /^[0-9A-Fa-f]+$/ && length(s) <= 4 }
function blocked4(o,   a, b) {
    a = o[1]; b = o[2]
    return a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && b >= 64 && b < 128) || (a == 169 && b == 254) \
        || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 0 && o[3] == 0) || (a == 192 && b == 168) || (a == 198 && (b == 18 || b == 19))
}
function hexval(h,   i, v) { v = 0; h = tolower(h); for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
function v6(s, g,   head, tail, hp, tp, nh, nt, i, k, o, last, dbl) {
    if (s !~ /^[0-9A-Fa-f:.]+$/) return 0
    dbl = index(s, "::")
    if (dbl && index(substr(s, dbl + 1), "::")) return 0
    if (dbl) { head = substr(s, 1, dbl - 1); tail = substr(s, dbl + 2) } else { head = s; tail = "" }
    nh = (head == "") ? 0 : split(head, hp, ":")
    nt = (tail == "") ? 0 : split(tail, tp, ":")
    k = 0
    for (i = 1; i <= nh; i++) {
        if (i == nh && !dbl && index(hp[i], ".")) { if (!v4(hp[i], o)) return 0; g[k++] = o[1] * 256 + o[2]; g[k++] = o[3] * 256 + o[4]; continue }
        if (!hex16(hp[i])) return 0
        g[k++] = hexval(hp[i])
    }
    if (!dbl) return k == 8
    last = 0
    for (i = 1; i <= nt; i++) {
        if (i == nt && index(tp[i], ".")) { if (!v4(tp[i], o)) return 0; T[last++] = o[1] * 256 + o[2]; T[last++] = o[3] * 256 + o[4]; continue }
        if (!hex16(tp[i])) return 0
        T[last++] = hexval(tp[i])
    }
    if (k + last > 7) return 0
    while (k < 8 - last) g[k++] = 0
    for (i = 0; i < last; i++) g[k++] = T[i]
    return 1
}
function fmt6(g,   i, bs, bl, cs, cl, out) {
    bs = -1; bl = 0; cs = -1; cl = 0
    for (i = 0; i < 8; i++) {
        if (g[i] == 0) { if (cs < 0) cs = i; cl++; if (cl > bl) { bs = cs; bl = cl } }
        else { cs = -1; cl = 0 }
    }
    if (bl < 2) bs = -1
    out = ""
    for (i = 0; i < 8; i++) {
        if (i == bs) { out = out "::"; i += bl - 1; continue }
        if (out != "" && substr(out, length(out)) != ":") out = out ":"
        out = out sprintf("%x", g[i])
    }
    return out
}
BEGIN {
    s = ARGV[1]; ARGV[1] = ""
    sub(/%.*$/, "", s)
    if (v4(s, o)) { printf "%d %d.%d.%d.%d\n", blocked4(o), o[1], o[2], o[3], o[4]; exit }
    if (!v6(s, g)) exit
    if (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 65535) {
        o[1] = int(g[6] / 256); o[2] = g[6] % 256; o[3] = int(g[7] / 256); o[4] = g[7] % 256
        printf "%d ::ffff:%d.%d.%d.%d\n", blocked4(o), o[1], o[2], o[3], o[4]; exit
    }
    z = 1; for (i = 0; i < 7; i++) if (g[i] != 0) z = 0
    b = (z && (g[7] == 0 || g[7] == 1)) || int(g[0] / 512) == 126 || int(g[0] / 64) == 1018 || int(g[0] / 64) == 1019 || int(g[0] / 256) == 255
    printf "%d %s\n", b, fmt6(g)
}'

ip_classify() { awk "$IP_AWK" "$1"; }

# Resolves $1 to one address per line (getent, then dscacheutil on macOS).
resolve_host() {
    local host="$1" out
    if command -v getent >/dev/null 2>&1; then
        out=$(getent ahosts -- "$host" 2>/dev/null | awk '{print $1}' | awk '!seen[$0]++') || true
    elif command -v dscacheutil >/dev/null 2>&1; then
        out=$(dscacheutil -q host -a name "$host" 2>/dev/null | awk '/^ip(v6)?_address:/{print $2}' | awk '!seen[$0]++') || true
    else
        out=""
    fi
    [[ -n "$out" ]] || return 1
    printf '%s\n' "$out"
}

# Network policy for a certificate-embedded URL.
# Status 0: blocked (POLICY_REASON set); 1: allowed (POLICY_RESOLVE holds a curl --resolve pin or "");
# 2: DNS failure (TRANSPORT_ERR set).
url_policy_violation() {
    local url="$1" allow_http="$2" allow_private="$3" port cls addrs ip first=""
    POLICY_REASON="" POLICY_RESOLVE=""
    if ! url_split "$url" || [[ "$U_SCHEME" != "http" && "$U_SCHEME" != "https" ]] || [[ -z "$U_HOST" || "$U_PORT" == "bad" ]]; then
        POLICY_REASON="unsupported URL scheme"; return 0
    fi
    if [[ "$U_SCHEME" == "http" && "$allow_http" != "1" ]]; then
        POLICY_REASON="plain HTTP not allowed"; return 0
    fi
    [[ "$allow_private" == "1" ]] && return 1
    port="$U_PORT"
    [[ -z "$port" ]] && { if [[ "$U_SCHEME" == "https" ]]; then port=443; else port=80; fi; }
    cls=$(ip_classify "$U_HOST")
    if [[ -n "$cls" ]]; then
        if [[ "${cls%% *}" == "1" ]]; then POLICY_REASON="non-public address ${cls#* }"; return 0; fi
        return 1
    fi
    if ! addrs=$(resolve_host "$U_HOST"); then
        TRANSPORT_ERR="cannot resolve host $U_HOST: name resolution failed"; return 2
    fi
    while IFS= read -r ip; do
        [[ -z "$ip" ]] && continue
        cls=$(ip_classify "$ip")
        [[ -z "$cls" ]] && continue
        if [[ "${cls%% *}" == "1" ]]; then POLICY_REASON="non-public address ${cls#* }"; return 0; fi
        [[ -z "$first" ]] && first="${cls#* }"
    done <<< "$addrs"
    if [[ -z "$first" ]]; then
        TRANSPORT_ERR="cannot resolve host $U_HOST: no usable address"; return 2
    fi
    if [[ "$first" == *:* ]]; then POLICY_RESOLVE="$U_HOST:$port:[$first]"; else POLICY_RESOLVE="$U_HOST:$port:$first"; fi
    return 1
}

# http_fetch METHOD URL MAX_BYTES TIMEOUT_SECS OUT_FILE [BODY_FILE CONTENT_TYPE [RESOLVE_PIN]]
# No redirects, no proxies, no .curlrc, http/https only, bounded body and time.
http_fetch() {
    local method="$1" url="$2" max="$3" timeout="$4" out="$5" body="${6:-}" ctype="${7:-}" pin="${8:-}"
    local err="$WORK/curl.err" code rc size
    local -a args
    TRANSPORT_ERR=""
    args=(-q -sS -g --proto '=http,https' --proto-redir '=http,https' --max-redirs 0 --noproxy '*'
          --connect-timeout "$timeout" --max-time "$timeout" --max-filesize "$max"
          -A "$USER_AGENT" -H 'Expect:' -o "$out" -w '%{http_code}')
    [[ -n "$pin" ]] && args+=(--resolve "$pin")
    if [[ "$method" == "POST" ]]; then
        args+=(-X POST -H "Content-Type: $ctype" --data-binary "@$body")
    fi
    : > "$out"
    rc=0
    code=$(curl "${args[@]}" --url "$url" 2>"$err") || rc=$?
    if (( rc != 0 )); then
        case "$rc" in
            28) TRANSPORT_ERR="$method $url failed: timed out after ${timeout}s" ;;
            63) TRANSPORT_ERR="$method $url response exceeded $max byte limit" ;;
            *)  TRANSPORT_ERR="$method $url failed: $(sed -e 's/^curl: ([0-9]*) //' "$err" | tr '\n' ' ' | sed -e 's/ *$//')" ;;
        esac
        return 1
    fi
    if [[ "$code" != "200" ]]; then
        TRANSPORT_ERR="$method $url returned HTTP $code"; return 1
    fi
    size=$(wc -c < "$out" | tr -d ' ')
    if (( size > max )); then
        TRANSPORT_ERR="$method $url response exceeded $max byte limit"; return 1
    fi
    return 0
}
