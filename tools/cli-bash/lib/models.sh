# JSON result documents (docs/json-schema.md) and date helpers. Bash 3.2+, POSIX awk.

# JSON string literal for $1 (escapes quotes, backslashes and all control characters).
json_str() {
    awk 'BEGIN {
        s = ARGV[1]; ARGV[1] = ""
        for (i = 1; i < 32; i++) ord[sprintf("%c", i)] = i
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\\") out = out "\\\\"
            else if (c == "\"") out = out "\\\""
            else if (c == "\n") out = out "\\n"
            else if (c == "\r") out = out "\\r"
            else if (c == "\t") out = out "\\t"
            else if (c in ord) out = out sprintf("\\u%04x", ord[c])
            else out = out c
        }
        printf "\"%s\"", out
    }' "$1"
}

# JSON string, or null when $1 is empty.
json_opt() {
    if [[ -n "$1" ]]; then json_str "$1"; else printf 'null'; fi
}

# ── verify result ────────────────────────────────────────────────────────────

R_SERIAL="" R_GENTIME="" R_POLICY="" R_HASHALG="" R_IMPRINT="" R_NONCE="" R_CHAINLEN="" R_ROOTSUBJ=""
R_REV_SET=0 R_REV_METHOD="" R_REV_SOURCE="" R_REV_TU="" R_REV_NU="" R_REV_FALLBACK="false"
CHK_KEYS=() CHK_PASSED=() CHK_DETAIL=() WARNINGS=()

record_check() { CHK_KEYS+=("$1"); CHK_PASSED+=("$2"); CHK_DETAIL+=("$3"); }
add_warning() { WARNINGS+=("$1"); }

emit_verify() {
    local valid="$1" code="$2" cat="${3:-}" step="${4:-}" msg="${5:-}" i n
    printf '{\n  "valid": %s,\n  "exitCode": %d,\n' "$valid" "$code"
    printf '  "serial": %s,\n  "genTime": %s,\n  "policy": %s,\n' "$(json_opt "$R_SERIAL")" "$(json_opt "$R_GENTIME")" "$(json_opt "$R_POLICY")"
    printf '  "hashAlgorithm": %s,\n  "imprint": %s,\n  "nonce": %s,\n' "$(json_opt "$R_HASHALG")" "$(json_opt "$R_IMPRINT")" "$(json_opt "$R_NONCE")"
    if [[ -n "$R_CHAINLEN" ]]; then printf '  "chainLength": %d,\n' "$R_CHAINLEN"; else printf '  "chainLength": null,\n'; fi
    printf '  "rootSubject": %s,\n' "$(json_opt "$R_ROOTSUBJ")"
    if [[ "$R_REV_SET" -eq 1 ]]; then
        printf '  "revocation": {\n    "method": %s,\n    "status": "good",\n    "source": %s,\n' "$(json_str "$R_REV_METHOD")" "$(json_str "$R_REV_SOURCE")"
        printf '    "thisUpdate": %s,\n    "nextUpdate": %s,\n    "fallbackUsed": %s\n  },\n' "$(json_opt "$R_REV_TU")" "$(json_opt "$R_REV_NU")" "$R_REV_FALLBACK"
    else
        printf '  "revocation": null,\n'
    fi
    n=${#CHK_KEYS[@]}
    if (( n == 0 )); then
        printf '  "checks": {},\n'
    else
        printf '  "checks": {\n'
        for (( i = 0; i < n; i++ )); do
            printf '    %s: {\n      "passed": %s,\n      "detail": %s\n    }' "$(json_str "${CHK_KEYS[$i]}")" "${CHK_PASSED[$i]}" "$(json_str "${CHK_DETAIL[$i]}")"
            if (( i + 1 < n )); then printf ',\n'; else printf '\n'; fi
        done
        printf '  },\n'
    fi
    n=${#WARNINGS[@]}
    if (( n == 0 )); then
        printf '  "warnings": [],\n'
    else
        printf '  "warnings": [\n'
        for (( i = 0; i < n; i++ )); do
            printf '    %s' "$(json_str "${WARNINGS[$i]}")"
            if (( i + 1 < n )); then printf ',\n'; else printf '\n'; fi
        done
        printf '  ],\n'
    fi
    if [[ -n "$msg" ]]; then
        printf '  "error": {\n    "category": %s,\n    "step": %s,\n    "message": %s\n  }\n}\n' "$(json_str "$cat")" "$(json_str "$step")" "$(json_str "$msg")"
    else
        printf '  "error": null\n}\n'
    fi
}

# ── stamp result ─────────────────────────────────────────────────────────────

S_STATUS="" S_POLICY="" S_HASHALG="" S_IMPRINT="" S_NONCE="" S_SERIAL="" S_GENTIME="" S_ACCURACY="" S_TOKEN_SIZE=0 S_TOKEN_B64=""

emit_stamp() {
    local ok="$1" code="$2" cat="${3:-}" step="${4:-}" msg="${5:-}"
    printf '{\n  "ok": %s,\n  "exitCode": %d,\n  "status": %s,\n  "policy": %s,\n' "$ok" "$code" "$(json_opt "$S_STATUS")" "$(json_opt "$S_POLICY")"
    printf '  "hashAlgorithm": %s,\n  "imprint": %s,\n  "nonce": %s,\n' "$(json_opt "$S_HASHALG")" "$(json_opt "$S_IMPRINT")" "$(json_opt "$S_NONCE")"
    printf '  "serial": %s,\n  "genTime": %s,\n  "accuracy": %s,\n  "tokenSize": %d,\n' "$(json_opt "$S_SERIAL")" "$(json_opt "$S_GENTIME")" "$(json_opt "$S_ACCURACY")" "$S_TOKEN_SIZE"
    if [[ -n "$msg" ]]; then
        printf '  "error": {\n    "category": %s,\n    "step": %s,\n    "message": %s\n  }\n}\n' "$(json_str "$cat")" "$(json_str "$step")" "$(json_str "$msg")"
    elif [[ -n "$S_TOKEN_B64" ]]; then
        printf '  "error": null,\n  "tokenBase64": %s\n}\n' "$(json_str "$S_TOKEN_B64")"
    else
        printf '  "error": null\n}\n'
    fi
}
