# RFC 3161 timestamp request (docs/sdk-contract.md §3). Reuses the verifier's token checks for the response.

STATUS_LABELS=(granted grantedWithMods rejection waiting revocationWarning revocationNotification)

# Digest of the selected input with algorithm $1 -> INPUT_HEX; INPUT_ERR on failure.
input_digest() {
    local err
    INPUT_HEX="" INPUT_ERR=""
    case "$OPT_INPUT_KIND" in
        digest) INPUT_HEX="$OPT_DIGEST_HEX" ;;
        text) INPUT_HEX=$(printf '%s' "$OPT_TEXT" | openssl dgst "-$1" -r | awk '{print tolower($1)}') ;;
        file)
            if ! INPUT_HEX=$(openssl dgst "-$1" -r < "$OPT_FILE" 2>"$WORK/dgst.err" | awk '{print tolower($1)}') || [[ -z "$INPUT_HEX" ]]; then
                err=$(tr '\n' ' ' < "$WORK/dgst.err")
                INPUT_ERR="${err:-read failed}"
                return 1
            fi
            ;;
    esac
    [[ -n "$INPUT_HEX" ]]
}

stamp_fail() {
    emit_stamp false "$1" "$2" "$3" "$4"
    exit "$1"
}

# Encodes a dotted OID (validated) as OBJECT IDENTIFIER TLV hex -> OID_TLV.
encode_oid() {
    local p="$1"
    OID_TLV=""
    [[ "$p" =~ ^[0-2]\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$ ]] || return 1
    openssl asn1parse -genstr "OID:$p" -noout -out "$WORK/oid.der" >/dev/null 2>&1 || return 1
    OID_TLV=$(hex_of_file "$WORK/oid.der")
    [[ "${OID_TLV:0:2}" == "06" ]]
}

format_accuracy() {
    local -a th tt
    local k v out=""
    S_ACCURACY="unspecified"
    [[ -n "$P_ACC" ]] || return 0
    der_kids "$P_ACC" || return 0
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}")
    for (( k = 0; k < ${#tt[@]}; k++ )); do
        der_body "${th[k]}"
        (( ${#D_BODY} <= 15 )) || continue
        v=$(( 16#$D_BODY ))
        (( v > 0 )) || continue
        case "${tt[k]}" in
            2) out+="${v}s " ;;
            128) out+="${v}ms " ;;
            129) out+="${v}us " ;;
        esac
    done
    out="${out% }"
    [[ -n "$out" ]] && S_ACCURACY="$out"
    return 0
}

rejection_message() {
    local names="" bit fail="none" text="none"
    if [[ -n "$RS_FAIL" ]]; then
        KU_BITS="$RS_FAIL"
        for bit in 0:badAlg 2:badRequest 5:badDataFormat 14:timeNotAvailable 15:unacceptedPolicy 16:unacceptedExtension 17:addInfoNotAvailable 25:systemFailure; do
            if ku_bit "${bit%%:*}"; then names+="${names:+,}${bit#*:}"; fi
        done
        [[ -n "$names" ]] && fail="$names"
    fi
    (( RS_HAS_TEXT )) && [[ -n "$RS_TEXT" ]] && text="$RS_TEXT"
    printf 'TSA rejected request: status=%s, failInfo=%s, statusString=%s' "$1" "$fail" "$text"
}

# Inputs: OPT_* (see fidelir-tsa). Prints the JSON result and exits.
tsa_stamp() {
    local alg label oid len nonce nonce_hex req resp m status_name=""
    if [[ "$OPT_INPUT_COUNT" != 1 ]]; then stamp_fail 1 usage input "Specify exactly one of data, stream, or digest"; fi
    alg=$(printf '%s' "$OPT_HASH" | tr 'A-Z' 'a-z')
    case "$alg" in
        sha256) label="SHA-256" oid="$OID_SHA256" len=32 ;;
        sha384) label="SHA-384" oid="$OID_SHA384" len=48 ;;
        sha512) label="SHA-512" oid="$OID_SHA512" len=64 ;;
        *) stamp_fail 1 usage input "Unsupported hash algorithm: $OPT_HASH (use sha256, sha384, or sha512)" ;;
    esac
    if [[ "$OPT_INPUT_KIND" == "digest" ]] && (( ${#OPT_DIGEST_HEX} / 2 != len )); then
        stamp_fail 1 usage input "Digest length $(( ${#OPT_DIGEST_HEX} / 2 )) does not match $label ($len bytes)"
    fi
    is_http_url "$OPT_TSA_URL" || stamp_fail 1 usage input "Invalid tsaUrl: unsupported URL scheme"
    input_digest "$alg" || stamp_fail 1 io input "Cannot read input stream: $INPUT_ERR"
    local digest="$INPUT_HEX"

    nonce=$(openssl rand -hex 8) || stamp_fail 1 io input "Cannot generate nonce"
    nonce_hex=$(printf '%02x' $(( (16#${nonce:0:2} & 0x3f) | 0x40 )))"${nonce:2}"
    encode_oid "$OPT_POLICY" || stamp_fail 1 usage input "Invalid request parameters (policy OID '$OPT_POLICY'?): invalid dotted OBJECT IDENTIFIER"
    req=$(der_tlv 30 "020101$(der_tlv 30 "$(der_tlv 30 "$(der_tlv 06 "$oid")")$(der_tlv 04 "$digest")")${OID_TLV}$(der_tlv 02 "$nonce_hex")0101ff")
    hex_to_file "$req" "$WORK/req.tsq"

    http_fetch POST "$OPT_TSA_URL" "$MAX_HTTP_BYTES" "$OPT_TIMEOUT" "$WORK/resp.tsr" "$WORK/req.tsq" "application/timestamp-query" \
        || stamp_fail 1 transport http "TSA HTTP request failed: $TRANSPORT_ERR"
    resp=$(hex_of_file "$WORK/resp.tsr")
    m=$(der_walk "$resp")
    [[ -z "$m" ]] || stamp_fail 2 verification response "Invalid TSA response: $m"
    if ! der_kids "$resp" || (( K_N < 1 || K_N > 2 || K_TAG[0] != 48 )) || ! resp_status "${K_HEX[0]}"; then
        stamp_fail 2 verification response "Malformed TimeStampResp: invalid TimeStampResp structure"
    fi
    if (( RS_STATUS >= 0 && RS_STATUS < 6 )); then status_name="${STATUS_LABELS[RS_STATUS]}"; else status_name="$RS_STATUS"; fi
    S_STATUS="$status_name"
    if (( RS_STATUS != 0 && RS_STATUS != 1 )); then
        stamp_fail 2 verification response "$(rejection_message "$status_name")"
    fi

    parse_token "$resp" || stamp_fail 2 verification response "Invalid TSA response: $ERR_MSG"
    find_signer || stamp_fail 2 verification response "Invalid TSA response: $ERR_MSG"
    verify_cms_signature || stamp_fail 2 verification response "Invalid TSA response: $ERR_MSG"

    local got=""
    [[ -n "$P_NONCE" ]] && got=$(der_int_hex "$P_NONCE")
    [[ "$got" == "$nonce_hex" ]] || stamp_fail 2 verification response "Invalid TSA response: Nonce mismatch: expected=$nonce_hex got=${got:-none}"
    local resp_policy
    resp_policy=$(der_oid_text "$P_POLICY")
    [[ "$resp_policy" == "$OPT_POLICY" ]] || stamp_fail 2 verification response "Invalid TSA response: Policy mismatch: expected=$OPT_POLICY got=$resp_policy"
    [[ "$P_IMP_ALG" == "$oid" && "$P_IMP_HASH" == "$digest" ]] || stamp_fail 2 verification response "Invalid TSA response: messageImprint mismatch in TSA response"

    format_accuracy
    S_POLICY="$resp_policy" S_HASHALG="$label" S_IMPRINT="$digest" S_NONCE="$nonce_hex"
    S_SERIAL=$(der_int_hex "$P_SERIAL") S_GENTIME="$P_GEN_ISO" S_TOKEN_SIZE=$(( ${#P_TOKEN} / 2 ))
    hex_to_file "$P_TOKEN" "$WORK/token.tst"
    write_token_out "$WORK/token.tst" || stamp_fail 1 io output "Cannot write token file: $OUT_ERR"
    if [[ "$OPT_INCLUDE_B64" == 1 ]]; then
        S_TOKEN_B64=$(openssl base64 -A -in "$WORK/token.tst")
    fi
    emit_stamp true 0
    exit 0
}

# Atomic replace of OPT_OUT with file $1 (temporary sibling created exclusively, then renamed).
write_token_out() {
    local src="$1" dir tmp err
    OUT_ERR=""
    dir=$(dirname -- "$OPT_OUT")
    if ! err=$(mkdir -p -- "$dir" 2>&1); then OUT_ERR="$err"; return 1; fi
    tmp="$OPT_OUT.$$.tmp"
    if ! err=$( { umask "$ORIG_UMASK"; set -C; cat -- "$src" > "$tmp"; } 2>&1 ); then OUT_ERR="${err##*: }"; rm -f -- "$tmp" 2>/dev/null; return 1; fi
    if ! err=$(mv -f -- "$tmp" "$OPT_OUT" 2>&1); then OUT_ERR="$err"; rm -f -- "$tmp" 2>/dev/null; return 1; fi
    return 0
}
