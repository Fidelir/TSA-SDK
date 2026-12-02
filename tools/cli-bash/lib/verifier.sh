# RFC 3161 token verification (docs/sdk-contract.md §6–§10, docs/token-validation.md).
#
# Every step mirrors the reference SDKs: DER structures are decoded by lib/der.sh and OpenSSL is used only
# for raw signature verification and digests, so chain building, ESS, OCSP and CRL semantics are ours.
# Failing functions set ERR_CAT / ERR_MSG and return non-zero.

ERR_CAT="" ERR_MSG=""
vfail() { ERR_CAT="verification"; ERR_MSG="$1"; return 1; }
tfail() { ERR_CAT="transport"; ERR_MSG="$1"; return 1; }

hash_by_oid() {
    case "$1" in
        "$OID_SHA256") HASH_NAME=sha256 HASH_LEN=32 HASH_LABEL="SHA-256" ;;
        "$OID_SHA384") HASH_NAME=sha384 HASH_LEN=48 HASH_LABEL="SHA-384" ;;
        "$OID_SHA512") HASH_NAME=sha512 HASH_LEN=64 HASH_LABEL="SHA-512" ;;
        *) HASH_NAME="" HASH_LEN=0 HASH_LABEL=""; return 1 ;;
    esac
}

# Signature algorithm OID -> SIG_FAMILY (rsa|ec) and SIG_HASH ("" when taken from digestAlgorithm).
sig_alg_by_oid() {
    case "$1" in
        "$OID_RSA_ENCRYPTION") SIG_FAMILY=rsa SIG_HASH="" ;;
        "$OID_RSA_SHA256") SIG_FAMILY=rsa SIG_HASH=sha256 ;;
        "$OID_RSA_SHA384") SIG_FAMILY=rsa SIG_HASH=sha384 ;;
        "$OID_RSA_SHA512") SIG_FAMILY=rsa SIG_HASH=sha512 ;;
        "$OID_ECDSA_SHA256") SIG_FAMILY=ec SIG_HASH=sha256 ;;
        "$OID_ECDSA_SHA384") SIG_FAMILY=ec SIG_HASH=sha384 ;;
        "$OID_ECDSA_SHA512") SIG_FAMILY=ec SIG_HASH=sha512 ;;
        *) SIG_FAMILY="" SIG_HASH=""; return 1 ;;
    esac
}

curve_name() {
    case "$1" in
        "$OID_P256") printf 'secp256r1' ;;
        "$OID_P384") printf 'secp384r1' ;;
        "$OID_P521") printf 'secp521r1' ;;
        2b8104000a) printf 'secp256k1' ;;
        2b81040021) printf 'secp224r1' ;;
        *) der_oid_text "$1" ;;
    esac
}

# sig_verify SPKI_HEX HASH SIG_HEX DATA_FILE
sig_verify_file() {
    hex_to_file "$1" "$WORK/key.der"
    hex_to_file "$3" "$WORK/sig.bin"
    openssl dgst "-$2" -verify "$WORK/key.der" -keyform DER -signature "$WORK/sig.bin" "$4" >/dev/null 2>&1
}

sig_verify() {
    hex_to_file "$4" "$WORK/signed.bin"
    sig_verify_file "$1" "$2" "$3" "$WORK/signed.bin"
}

# ── certificates ─────────────────────────────────────────────────────────────

C_COUNT=0
C_HEX=() C_TBS=() C_SIGALG=() C_SIG=() C_SERIAL=() C_ISSUER=() C_SUBJECT=() C_SPKI=() C_EXTS=()
C_NB=() C_NA=() C_NB_ISO=() C_NA_ISO=()

# Decodes certificate hex $1 into slot LOADED. ERR_MSG holds the reason on failure.
cert_load() {
    local h="$1" i=$C_COUNT p e n vt0 vh0 vt1 vh1 ext="" ex oid crit val
    local -a tt th xh
    der_kids "$h" && (( K_N == 3 && K_TAG[0] == 48 && K_TAG[1] == 48 && K_TAG[2] == 3 )) || { ERR_MSG="invalid Certificate structure"; return 1; }
    th=("${K_HEX[@]}")
    der_kids "${th[1]}" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) && der_body "${K_HEX[0]}" || { ERR_MSG="invalid signatureAlgorithm"; return 1; }
    C_SIGALG[i]="$D_BODY"
    der_body "${th[2]}" && [[ "${D_BODY:0:2}" == "00" ]] || { ERR_MSG="invalid signature BIT STRING"; return 1; }
    C_SIG[i]="${D_BODY:2}"
    C_TBS[i]="${th[0]}"
    der_kids "${th[0]}" || { ERR_MSG="invalid TBSCertificate"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    p=0
    (( tt[0] == 160 )) && p=1
    (( n >= p + 6 && tt[p] == 2 && tt[p+1] == 48 && tt[p+2] == 48 && tt[p+3] == 48 && tt[p+4] == 48 && tt[p+5] == 48 )) \
        || { ERR_MSG="invalid TBSCertificate fields"; return 1; }
    der_body "${th[p]}"
    C_SERIAL[i]="$D_BODY"
    C_ISSUER[i]="${th[p+2]}" C_SUBJECT[i]="${th[p+4]}" C_SPKI[i]="${th[p+5]}"
    der_kids "${th[p+3]}" && (( K_N == 2 )) || { ERR_MSG="invalid Validity"; return 1; }
    vt0=${K_TAG[0]} vh0=${K_HEX[0]} vt1=${K_TAG[1]} vh1=${K_HEX[1]}
    der_body "$vh0" && der_time "$vt0" "$D_BODY" || { ERR_MSG="invalid notBefore"; return 1; }
    C_NB[i]=$T_EPOCH C_NB_ISO[i]=$T_ISO
    der_body "$vh1" && der_time "$vt1" "$D_BODY" || { ERR_MSG="invalid notAfter"; return 1; }
    C_NA[i]=$T_EPOCH C_NA_ISO[i]=$T_ISO
    for (( e = p + 6; e < n; e++ )); do
        case "${tt[e]}" in
            129|130) ;;
            163) ext="${th[e]}" ;;
            *) ERR_MSG="unexpected TBSCertificate field"; return 1 ;;
        esac
    done
    C_EXTS[i]=" "
    if [[ -n "$ext" ]]; then
        der_body "$ext" && der_kids "$D_BODY" || { ERR_MSG="invalid extensions"; return 1; }
        xh=("${K_HEX[@]}")
        for ex in "${xh[@]}"; do
            der_kids "$ex" && (( K_N >= 2 && K_N <= 3 && K_TAG[0] == 6 && K_TAG[K_N-1] == 4 )) || { ERR_MSG="invalid extension"; return 1; }
            crit=0
            if (( K_N == 3 )); then
                (( K_TAG[1] == 1 )) || { ERR_MSG="invalid extension"; return 1; }
                [[ "${K_HEX[1]}" == "0101ff" ]] && crit=1
            fi
            val="${K_HEX[K_N-1]}"
            der_body "${K_HEX[0]}"; oid="$D_BODY"
            der_body "$val"; val="$D_BODY"
            [[ "${C_EXTS[i]}" == *" $oid:"* ]] && { ERR_MSG="duplicate extension $(der_oid_text "$oid")"; return 1; }
            C_EXTS[i]+="$oid:$crit:${val:-_} "
        done
    fi
    C_HEX[i]="$h"
    LOADED=$i
    C_COUNT=$(( C_COUNT + 1 ))
    return 0
}

# Strict DER + decode; LOADED on success.
cert_try() {
    local m
    m=$(der_walk "$1")
    [[ -z "$m" ]] || { ERR_MSG="$m"; return 1; }
    cert_load "$1"
}

# cert_ext IDX OID_HEX -> E_CRIT, E_VAL (content of extnValue). Status 1 when absent.
cert_ext() {
    local w
    E_CRIT=0 E_VAL=""
    for w in ${C_EXTS[$1]}; do
        if [[ "${w%%:*}" == "$2" ]]; then
            w="${w#*:}"
            E_CRIT="${w%%:*}"
            E_VAL="${w#*:}"
            [[ "$E_VAL" == "_" ]] && E_VAL=""
            return 0
        fi
    done
    return 1
}

# BasicConstraints -> BC_CA (0|1), BC_PATHLEN; status 2 when absent, 1 when malformed.
cert_bc() {
    BC_CA=0 BC_PATHLEN=""
    cert_ext "$1" "$OID_EXT_BASIC_CONSTRAINTS" || return 2
    der_kids "$E_VAL" || return 1
    local -a tt=("${K_TAG[@]}") th=("${K_HEX[@]}")
    local k
    for (( k = 0; k < K_N; k++ )); do
        if (( tt[k] == 1 )); then [[ "${th[k]}" == "0101ff" ]] && BC_CA=1
        elif (( tt[k] == 2 )); then der_body "${th[k]}"; BC_PATHLEN=$(( 16#$D_BODY ))
        else return 1; fi
    done
    return 0
}

# KeyUsage -> KU_BITS hex; status 2 when absent, 1 when malformed.
cert_ku() {
    KU_BITS=""
    cert_ext "$1" "$OID_EXT_KEY_USAGE" || return 2
    der_body "$E_VAL" && (( D_TAG == 3 )) || return 1
    KU_BITS="${D_BODY:2}"
    return 0
}

ku_bit() {
    local byte=$(( $1 / 8 ))
    (( byte * 2 < ${#KU_BITS} )) || return 1
    (( (16#${KU_BITS:byte*2:2} & (128 >> ($1 % 8))) != 0 ))
}

# ExtendedKeyUsage OIDs (space separated) -> EKU_LIST; status 2 when absent.
cert_eku() {
    EKU_LIST=""
    cert_ext "$1" "$OID_EXT_EKU" || return 2
    der_kids "$E_VAL" || return 1
    local -a th=("${K_HEX[@]}")
    local x
    for x in "${th[@]}"; do der_body "$x"; EKU_LIST+="$D_BODY "; done
    return 0
}

cert_ski() {
    CERT_SKI=""
    cert_ext "$1" "$OID_EXT_SKI" || return 1
    der_body "$E_VAL" && (( D_TAG == 4 )) || return 1
    CERT_SKI="$D_BODY"
}

# URIs (one per line) from AIA for access method $2, or from CRL distribution points when $2 is "cdp".
cert_uris() {
    local idx="$1" method="$2" ad dp gn
    local -a ads gns
    if [[ "$method" == "cdp" ]]; then
        cert_ext "$idx" "$OID_EXT_CRL_DP" || return 0
        der_kids "$E_VAL" || return 0
        ads=("${K_HEX[@]}")
        for ad in "${ads[@]}"; do
            der_kids "$ad" || continue
            (( K_N > 0 && K_TAG[0] == 160 )) || continue
            der_body "${K_HEX[0]}" || continue
            [[ "${D_BODY:0:2}" == "a0" ]] || continue
            der_kids "$D_BODY" || continue
            gns=("${K_HEX[@]}")
            for gn in "${gns[@]}"; do
                [[ "${gn:0:2}" == "86" ]] && der_body "$gn" && uri_text "$D_BODY"
            done
        done
    else
        cert_ext "$idx" "$OID_EXT_AIA" || return 0
        der_kids "$E_VAL" || return 0
        ads=("${K_HEX[@]}")
        for ad in "${ads[@]}"; do
            der_kids "$ad" && (( K_N == 2 )) || continue
            dp="${K_HEX[1]}"
            der_body "${K_HEX[0]}"
            [[ "$D_BODY" == "$method" && "${dp:0:2}" == "86" ]] || continue
            der_body "$dp" && uri_text "$D_BODY"
        done
    fi
    return 0
}

# Prints an IA5 URI followed by a newline; bytes outside printable ASCII are dropped with the URI.
uri_text() {
    [[ "$1" =~ ^(2[1-9a-f]|[3-6][0-9a-f]|7[0-9a-e])*$ ]] || return 0
    hex_str "$1"
    printf '\n'
}

# SPKI public-key bits (BIT STRING content without the unused-bits octet).
spki_key_bits() {
    der_kids "${C_SPKI[$1]}" && (( K_N == 2 )) && der_body "${K_HEX[1]}" || return 1
    KEY_BITS_HEX="${D_BODY:2}"
}

# KEY_FAMILY (rsa|ec|other), KEY_BITS, KEY_CURVE of SPKI hex $1.
key_info() {
    local alg bits aoid param="" m top b
    KEY_FAMILY="" KEY_BITS=0 KEY_CURVE=""
    der_kids "$1" && (( K_N == 2 && K_TAG[0] == 48 && K_TAG[1] == 3 )) || return 1
    alg="${K_HEX[0]}" bits="${K_HEX[1]}"
    der_kids "$alg" && (( K_N >= 1 && K_TAG[0] == 6 )) || return 1
    (( K_N >= 2 )) && param="${K_HEX[1]}"
    der_body "${K_HEX[0]}"; aoid="$D_BODY"
    if [[ "$aoid" == "$OID_RSA_ENCRYPTION" ]]; then
        der_body "$bits" && [[ "${D_BODY:0:2}" == "00" ]] || return 1
        der_kids "${D_BODY:2}" && (( K_N == 2 && K_TAG[0] == 2 )) || return 1
        der_body "${K_HEX[0]}"; m="$D_BODY"
        while [[ "${m:0:2}" == "00" ]]; do m="${m:2}"; done
        b=$(( ${#m} * 4 ))
        if (( b > 0 )); then
            top=$(( 16#${m:0:2} ))
            while (( top < 128 )); do top=$(( top * 2 )); b=$(( b - 1 )); done
        fi
        KEY_FAMILY=rsa KEY_BITS=$b
    elif [[ "$aoid" == "$OID_EC_PUBLIC_KEY" ]]; then
        der_body "$param" && (( D_TAG == 6 )) || return 1
        KEY_FAMILY=ec KEY_CURVE="$D_BODY"
    else
        KEY_FAMILY=other
    fi
    return 0
}

ISSUED_CACHE=" "
issued_by() {
    local c="$1" p="$2" key=" $1>$2:" r=1
    case "$ISSUED_CACHE" in
        *"${key}1 "*) return 0 ;;
        *"${key}0 "*) return 1 ;;
    esac
    if [[ "${C_ISSUER[c]}" == "${C_SUBJECT[p]}" ]] && sig_alg_by_oid "${C_SIGALG[c]}" && [[ -n "$SIG_HASH" ]] \
        && sig_verify "${C_SPKI[p]}" "$SIG_HASH" "${C_SIG[c]}" "${C_TBS[c]}"; then
        r=0
    fi
    ISSUED_CACHE+="$key$(( r == 0 ? 1 : 0 )) "
    return $r
}

# valid_at IDX EPOCH [FRACTION_DIGITS]
valid_at() {
    (( $2 >= C_NB[$1] )) || return 1
    (( $2 < C_NA[$1] )) && return 0
    (( $2 == C_NA[$1] )) && [[ -z "${3:-}" ]]
}

# ── token structure ──────────────────────────────────────────────────────────

status_snake() {
    case "$1" in
        0) printf 'granted' ;; 1) printf 'granted_with_mods' ;; 2) printf 'rejection' ;; 3) printf 'waiting' ;;
        4) printf 'revocation_warning' ;; 5) printf 'revocation_notification' ;; *) printf '%s' "$1" ;;
    esac
}

# PKIStatusInfo hex -> RS_STATUS, RS_TEXT ("; " joined statusString or ""), RS_FAIL (failInfo bit hex).
resp_status() {
    local -a tt th
    local k s
    RS_STATUS="" RS_TEXT="" RS_FAIL="" RS_HAS_TEXT=0
    der_kids "$1" && (( K_N >= 1 && K_N <= 3 && K_TAG[0] == 2 )) || return 1
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}")
    der_body "${th[0]}"
    (( ${#D_BODY} <= 8 )) || return 1
    RS_STATUS=$(( 16#$D_BODY ))
    for (( k = 1; k < ${#tt[@]}; k++ )); do
        if (( tt[k] == 48 && k == 1 )); then
            der_kids "${th[k]}" || return 1
            local -a ss=("${K_HEX[@]}")
            for s in "${ss[@]}"; do
                der_body "$s" && (( D_TAG == 12 )) || return 1
                [[ "$D_BODY" =~ ^(..)*$ && ! "$D_BODY" =~ ^(..)*00 ]] || return 1
                RS_HAS_TEXT=1
                if [[ -z "$RS_TEXT" ]]; then RS_TEXT="$(hex_str "$D_BODY")"; else RS_TEXT+="; $(hex_str "$D_BODY")"; fi
            done
        elif (( tt[k] == 3 )); then
            der_body "${th[k]}"; RS_FAIL="${D_BODY:2}"
        else
            return 1
        fi
    done
    return 0
}

# Python-style repr of the ASCII bytes in hex $1 (for genTime diagnostics).
py_repr_hex() {
    awk -v h="$1" 'BEGIN {
        for (i = 0; i < 256; i++) HX[sprintf("%02x", i)] = i
        out = ""
        for (i = 1; i < length(h); i += 2) {
            b = HX[substr(h, i, 2)]
            if (b == 92) out = out "\\\\"
            else if (b == 39) out = out "\\'"'"'"
            else if (b == 10) out = out "\\n"
            else if (b == 13) out = out "\\r"
            else if (b == 9) out = out "\\t"
            else if (b < 32 || b == 127) out = out sprintf("\\x%02x", b)
            else out = out sprintf("%c", b)
        }
        printf "'"'"'%s'"'"'", out
    }'
}

malformed() { vfail "Malformed TimeStampToken: $1"; }

# Structure step for token hex $1. Sets P_* globals and loads embedded certificates (P_CERTS).
parse_token() {
    local raw="$1" m n k ct ect gt
    local -a tt th
    m=$(der_walk "$raw")
    [[ -z "$m" ]] || { vfail "$m"; return 1; }
    [[ "${raw:0:2}" == "30" ]] || { vfail "Token is not a DER SEQUENCE"; return 1; }
    der_kids "$raw" || { malformed "invalid outer SEQUENCE"; return 1; }
    if (( K_N > 0 && K_TAG[0] == 48 )); then
        n=$K_N
        local tok="${K_HEX[1]:-}"
        (( n <= 2 )) || { malformed "unexpected TimeStampResp field"; return 1; }
        resp_status "${K_HEX[0]}" || { malformed "invalid PKIStatusInfo"; return 1; }
        if (( RS_STATUS != 0 && RS_STATUS != 1 )); then
            vfail "TimeStampResp status is not granted ($(status_snake "$RS_STATUS"))"; return 1
        fi
        (( n >= 2 )) || { vfail "TimeStampResp contains no timeStampToken"; return 1; }
        P_TOKEN="$tok"
    else
        P_TOKEN="$raw"
    fi

    der_kids "$P_TOKEN" && (( K_N == 2 && K_TAG[0] == 6 && K_TAG[1] == 160 )) || { malformed "invalid ContentInfo"; return 1; }
    local sdx="${K_HEX[1]}"
    der_body "${K_HEX[0]}"; ct="$D_BODY"
    [[ "$ct" == "$OID_SIGNED_DATA" ]] || { vfail "Token content is not CMS SignedData ($(der_oid_text "$ct"))"; return 1; }
    der_body "$sdx" && [[ "${D_BODY:0:2}" == "30" ]] && der_kids "$D_BODY" || { malformed "invalid SignedData"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    (( n >= 4 && n <= 6 && tt[0] == 2 && tt[1] == 49 && tt[2] == 48 && tt[n-1] == 49 )) || { malformed "invalid SignedData fields"; return 1; }
    local certs_hex="" last=0
    for (( k = 3; k < n - 1; k++ )); do
        if (( tt[k] == 160 && last < 1 )); then certs_hex="${th[k]}"; last=1
        elif (( tt[k] == 161 && last < 2 )); then last=2
        else malformed "invalid SignedData fields"; return 1; fi
    done
    local sis="${th[n-1]}"

    der_kids "${th[2]}" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) || { malformed "invalid encapContentInfo"; return 1; }
    local ec_hex="${K_HEX[1]:-}" ec_n=$K_N
    der_body "${K_HEX[0]}"; ect="$D_BODY"
    [[ "$ect" == "$OID_TST_INFO" ]] || { vfail "encapContentInfo is not id-ct-TSTInfo ($(der_oid_text "$ect"))"; return 1; }
    (( ec_n == 2 )) || { vfail "encapContentInfo has no eContent"; return 1; }
    [[ "${ec_hex:0:2}" == "a0" ]] && der_body "$ec_hex" && der_body "$D_BODY" && (( D_TAG == 4 )) || { malformed "invalid eContent"; return 1; }
    P_TST="$D_BODY"
    m=$(der_walk "$P_TST")
    [[ -z "$m" ]] || { vfail "$m"; return 1; }

    der_kids "$P_TST" || { malformed "invalid TSTInfo"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    (( n >= 5 && tt[0] == 2 && tt[1] == 6 && tt[2] == 48 && tt[3] == 2 && tt[4] == 24 )) || { malformed "invalid TSTInfo fields"; return 1; }
    k=5 P_ACC="" P_NONCE=""
    if (( k < n && tt[k] == 48 )); then P_ACC="${th[k]}"; k=$(( k + 1 )); fi
    if (( k < n && tt[k] == 1 )); then k=$(( k + 1 )); fi
    if (( k < n && tt[k] == 2 )); then der_body "${th[k]}"; P_NONCE="$D_BODY"; k=$(( k + 1 )); fi
    if (( k < n && tt[k] == 160 )); then k=$(( k + 1 )); fi
    if (( k < n && tt[k] == 161 )); then k=$(( k + 1 )); fi
    (( k == n )) || { malformed "invalid TSTInfo optional fields"; return 1; }
    der_body "${th[0]}"
    if [[ "$D_BODY" != "01" ]]; then
        local ver
        ver=$(der_int_hex "$D_BODY")
        [[ "$ver" =~ ^[0-5]$ ]] && ver="v$ver" || ver=$(( ${#D_BODY} <= 14 ? 16#$D_BODY : 0 ))
        vfail "TSTInfo.version must be v1, got $ver"; return 1
    fi
    der_body "${th[1]}"; P_POLICY="$D_BODY"
    der_body "${th[3]}"; P_SERIAL="$D_BODY"
    local imp="${th[2]}" gth="${th[4]}"
    der_kids "$imp" && (( K_N == 2 && K_TAG[0] == 48 && K_TAG[1] == 4 )) || { malformed "invalid MessageImprint"; return 1; }
    local imp_alg="${K_HEX[0]}"
    der_body "${K_HEX[1]}"; P_IMP_HASH="$D_BODY"
    der_kids "$imp_alg" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) || { malformed "invalid MessageImprint algorithm"; return 1; }
    der_body "${K_HEX[0]}"; P_IMP_ALG="$D_BODY"
    if [[ -n "$P_ACC" ]]; then
        der_kids "$P_ACC" || { malformed "invalid Accuracy"; return 1; }
    fi

    der_body "$gth"; gt="$D_BODY"
    [[ "$gt" =~ ^([0-7][0-9a-f])*$ ]] || { vfail "genTime is not valid ASCII"; return 1; }
    if [[ ! "$gt" =~ ^(3[0-9]){14}(2e(3[0-9])*3[1-9])?5a$ ]]; then
        vfail "Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): $(py_repr_hex "$gt")"; return 1
    fi
    local gs
    gs=$(hex_str "$gt")
    if ! valid_civil "$((10#${gs:0:4}))" "$((10#${gs:4:2}))" "$((10#${gs:6:2}))" "$((10#${gs:8:2}))" "$((10#${gs:10:2}))" "$((10#${gs:12:2}))"; then
        vfail "Invalid calendar date in genTime '$gs'"; return 1
    fi
    P_GEN_EPOCH=$(civil_epoch "${gs:0:4}" "${gs:4:2}" "${gs:6:2}" "${gs:8:2}" "${gs:10:2}" "${gs:12:2}")
    P_GEN_FRAC=""
    [[ "$gs" == *.* ]] && { P_GEN_FRAC="${gs#*.}"; P_GEN_FRAC="${P_GEN_FRAC%Z}"; }
    local ms="${P_GEN_FRAC}000"
    P_GEN_ISO="${gs:0:4}-${gs:4:2}-${gs:6:2}T${gs:8:2}:${gs:10:2}:${gs:12:2}.${ms:0:3}Z"

    der_kids "$sis" || { malformed "invalid signerInfos"; return 1; }
    (( K_N == 1 )) || { vfail "Expected 1 SignerInfo, got $K_N"; return 1; }
    der_kids "${K_HEX[0]}" || { malformed "invalid SignerInfo"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    (( n >= 5 && tt[0] == 2 && (tt[1] == 48 || tt[1] == 128) && tt[2] == 48 )) || { malformed "invalid SignerInfo fields"; return 1; }
    P_SID_TAG=${tt[1]} P_SID="${th[1]}" P_SA="" k=3
    if (( tt[3] == 160 )); then P_SA="${th[3]}"; k=4; fi
    (( n >= k + 2 && tt[k] == 48 && tt[k+1] == 4 )) || { malformed "invalid SignerInfo fields"; return 1; }
    (( n == k + 2 || (n == k + 3 && tt[k+2] == 161) )) || { malformed "invalid SignerInfo fields"; return 1; }
    der_body "${th[k+1]}"; P_SI_SIG="$D_BODY"
    local sa_alg="${th[k]}"
    der_kids "${th[2]}" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) || { malformed "invalid digestAlgorithm"; return 1; }
    der_body "${K_HEX[0]}"; P_SI_DIGALG="$D_BODY"
    der_kids "$sa_alg" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) || { malformed "invalid signatureAlgorithm"; return 1; }
    der_body "${K_HEX[0]}"; P_SI_SIGALG="$D_BODY"
    if [[ -n "$P_SA" ]]; then
        m=$(der_walk "31${P_SA:2}")
        [[ -z "$m" ]] || { vfail "$m"; return 1; }
    fi

    P_CERTS=""
    if [[ -n "$certs_hex" ]]; then
        der_kids "$certs_hex" || { malformed "invalid certificates"; return 1; }
        local -a ct_tags=("${K_TAG[@]}") ct_hex=("${K_HEX[@]}")
        for (( k = 0; k < ${#ct_hex[@]}; k++ )); do
            (( ct_tags[k] == 48 )) || continue
            cert_load "${ct_hex[k]}" || { malformed "$ERR_MSG"; return 1; }
            P_CERTS+=" $LOADED"
        done
    fi
    return 0
}

find_signer() {
    local c want_issuer want_serial
    [[ -n "$P_CERTS" ]] || { vfail "SignedData contains no embedded certificates"; return 1; }
    if (( P_SID_TAG == 48 )); then
        der_kids "$P_SID" && (( K_N == 2 && K_TAG[0] == 48 && K_TAG[1] == 2 )) || { malformed "invalid IssuerAndSerialNumber"; return 1; }
        want_issuer="${K_HEX[0]}"
        der_body "${K_HEX[1]}"; want_serial="$D_BODY"
        for c in $P_CERTS; do
            if [[ "${C_SERIAL[c]}" == "$want_serial" && "${C_ISSUER[c]}" == "$want_issuer" ]]; then SIGNER=$c; return 0; fi
        done
        vfail "TSU signer certificate (serial=$(der_int_hex "$want_serial")) not found in token"; return 1
    fi
    der_body "$P_SID"
    local target="$D_BODY"
    for c in $P_CERTS; do
        cert_ski "$c" || continue
        if [[ "$CERT_SKI" == "$target" ]]; then SIGNER=$c; return 0; fi
    done
    vfail "TSU signer certificate matching SKI not found in token"
}

check_key() {
    key_info "${C_SPKI[$1]}" || { vfail "Malformed signer public key"; return 1; }
    if [[ "$2" == "rsa" ]]; then
        [[ "$KEY_FAMILY" == "rsa" ]] || { vfail "signatureAlgorithm requires an RSA key but the signer key is not RSA"; return 1; }
        (( KEY_BITS >= MIN_RSA_BITS && KEY_BITS <= MAX_RSA_BITS )) || { vfail "RSA key size $KEY_BITS outside $MIN_RSA_BITS-$MAX_RSA_BITS"; return 1; }
    else
        [[ "$KEY_FAMILY" == "ec" ]] || { vfail "signatureAlgorithm requires an EC key but the signer key is not EC"; return 1; }
        case "$KEY_CURVE" in
            "$OID_P256"|"$OID_P384"|"$OID_P521") ;;
            *) vfail "Unsupported EC curve $(curve_name "$KEY_CURVE")"; return 1 ;;
        esac
    fi
}

verify_ess() {
    local value="$1" i alg hash hl kids_n issuer_serial="" ok c d
    local -a ent
    der_kids "$value" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 48 )) && der_kids "${K_HEX[0]}" \
        || { vfail "Malformed SigningCertificateV2: invalid structure"; return 1; }
    ent=("${K_HEX[@]}")
    (( ${#ent[@]} > 0 )) || { vfail "SigningCertificateV2 contains no ESSCertIDv2 entries"; return 1; }
    for (( i = 0; i < ${#ent[@]}; i++ )); do
        der_kids "${ent[i]}" && (( K_N >= 1 && K_N <= 3 )) || { vfail "Malformed SigningCertificateV2: invalid ESSCertIDv2"; return 1; }
        local -a et=("${K_TAG[@]}") eh=("${K_HEX[@]}")
        kids_n=$K_N
        local p=0
        alg="$OID_SHA256"
        if (( et[0] == 48 )); then
            der_kids "${eh[0]}" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 6 )) || { vfail "Malformed SigningCertificateV2: invalid hashAlgorithm"; return 1; }
            der_body "${K_HEX[0]}"; alg="$D_BODY"
            p=1
        fi
        (( p < kids_n && et[p] == 4 )) || { vfail "Malformed SigningCertificateV2: missing certHash"; return 1; }
        der_body "${eh[p]}"; hash="$D_BODY"
        issuer_serial=""
        if (( p + 1 < kids_n )); then
            (( et[p+1] == 48 && p + 2 == kids_n )) || { vfail "Malformed SigningCertificateV2: invalid issuerSerial"; return 1; }
            issuer_serial="${eh[p+1]}"
        fi
        hash_by_oid "$alg" || { vfail "Disallowed ESSCertIDv2 hash algorithm OID: $(der_oid_text "$alg")"; return 1; }
        hl=$HASH_LEN
        (( ${#hash} == hl * 2 )) || { vfail "ESSCertIDv2 certHash length does not match its hash algorithm"; return 1; }
        if (( i == 0 )); then
            d=$(hex_digest "$HASH_NAME" "${C_HEX[SIGNER]}")
            [[ "$d" == "$hash" ]] || { vfail "ESSCertIDv2 certificate hash does not match TSU certificate"; return 1; }
            if [[ -n "$issuer_serial" ]]; then
                ok=0
                if der_kids "$issuer_serial" && (( K_N == 2 && K_TAG[0] == 48 && K_TAG[1] == 2 )); then
                    local gnames="${K_HEX[0]}" ser="${K_HEX[1]}"
                    der_body "$ser"; ser="$D_BODY"
                    if der_kids "$gnames" && (( K_N == 1 && K_TAG[0] == 164 )) && der_body "${K_HEX[0]}" \
                        && [[ "$D_BODY" == "${C_ISSUER[SIGNER]}" && "$ser" == "${C_SERIAL[SIGNER]}" ]]; then
                        ok=1
                    fi
                fi
                (( ok )) || { vfail "ESSCertIDv2 issuerSerial does not match TSU certificate"; return 1; }
            fi
        else
            ok=0
            for c in $P_CERTS; do
                d=$(hex_digest "$HASH_NAME" "${C_HEX[c]}")
                [[ "$d" == "$hash" ]] && { ok=1; break; }
            done
            (( ok )) || { vfail "ESSCertIDv2 entry does not match any embedded certificate"; return 1; }
        fi
    done
    return 0
}

verify_cms_signature() {
    local hash_name family bound k attr oid vals
    local ct_n=0 md_n=0 ess_n=0 ct_v="" md_v="" ess_v="" ct_c=0 md_c=0 ess_c=0
    hash_by_oid "$P_SI_DIGALG" || { vfail "Disallowed CMS digest algorithm OID: $(der_oid_text "$P_SI_DIGALG")"; return 1; }
    hash_name="$HASH_NAME"
    sig_alg_by_oid "$P_SI_SIGALG" || { vfail "Disallowed CMS signature algorithm OID: $(der_oid_text "$P_SI_SIGALG")"; return 1; }
    family="$SIG_FAMILY" bound="$SIG_HASH"
    if [[ -n "$bound" && "$bound" != "$hash_name" ]]; then
        vfail "CMS digestAlgorithm ($hash_name) mismatches signatureAlgorithm ($bound)"; return 1
    fi
    check_key "$SIGNER" "$family" || return 1

    [[ -n "$P_SA" ]] && der_kids "$P_SA" && (( K_N > 0 )) || { vfail "CMS SignerInfo missing required signedAttrs"; return 1; }
    local -a attrs=("${K_HEX[@]}")
    for attr in "${attrs[@]}"; do
        der_kids "$attr" && (( K_N == 2 && K_TAG[0] == 6 && K_TAG[1] == 49 )) || { vfail "Malformed signed attribute"; return 1; }
        vals="${K_HEX[1]}"
        der_body "${K_HEX[0]}"; oid="$D_BODY"
        der_kids "$vals" || { vfail "Malformed signed attribute"; return 1; }
        case "$oid" in
            "$OID_CONTENT_TYPE") ct_n=$(( ct_n + 1 )); ct_c=$K_N; ct_v="${K_HEX[0]:-}" ;;
            "$OID_MESSAGE_DIGEST") md_n=$(( md_n + 1 )); md_c=$K_N; md_v="${K_HEX[0]:-}" ;;
            "$OID_SIGNING_CERT_V2") ess_n=$(( ess_n + 1 )); ess_c=$K_N; ess_v="${K_HEX[0]:-}" ;;
        esac
    done
    (( ct_n == 1 && ct_c == 1 )) || { vfail "CMS signedAttrs must contain exactly one single-valued content-type attribute"; return 1; }
    (( md_n == 1 && md_c == 1 )) || { vfail "CMS signedAttrs must contain exactly one single-valued message-digest attribute"; return 1; }
    (( ess_n == 1 && ess_c == 1 )) || { vfail "CMS signedAttrs must contain exactly one single-valued SigningCertificateV2 attribute"; return 1; }
    der_body "$ct_v" && (( D_TAG == 6 )) && [[ "$D_BODY" == "$OID_TST_INFO" ]] || { vfail "Signed content-type attribute is not id-ct-TSTInfo"; return 1; }
    local expected_md
    expected_md=$(hex_digest "$hash_name" "$P_TST")
    der_body "$md_v" && (( D_TAG == 4 )) && [[ "$D_BODY" == "$expected_md" ]] || { vfail "CMS message-digest does not match TSTInfo DER"; return 1; }
    verify_ess "$ess_v" || return 1
    sig_verify "${C_SPKI[SIGNER]}" "$hash_name" "$P_SI_SIG" "31${P_SA:2}" || { vfail "Cryptographic signature verification failed"; return 1; }
    return 0
}

# ── TSU profile and chain ────────────────────────────────────────────────────

check_tsu_profile() {
    local s=$SIGNER rc x
    cert_bc "$s"; rc=$?
    (( rc == 1 )) && { vfail "Malformed BasicConstraints in TSU certificate"; return 1; }
    (( rc == 0 && BC_CA == 1 )) && { vfail "TSU certificate has BasicConstraints CA=TRUE"; return 1; }
    cert_ku "$s"; rc=$?
    (( rc == 1 )) && { vfail "Malformed KeyUsage in TSU certificate"; return 1; }
    if (( rc == 0 )) && ! ku_bit 0 && ! ku_bit 1; then vfail "TSU KeyUsage lacks digitalSignature/contentCommitment"; return 1; fi
    cert_eku "$s"; rc=$?
    (( rc == 2 )) && { vfail "TSU certificate missing ExtendedKeyUsage"; return 1; }
    (( rc == 1 )) && { vfail "Malformed ExtendedKeyUsage in TSU certificate"; return 1; }
    cert_ext "$s" "$OID_EXT_EKU"
    (( E_CRIT == 1 )) || { vfail "TSU ExtendedKeyUsage is not marked critical"; return 1; }
    [[ "$EKU_LIST" == "$OID_KP_TIME_STAMPING " ]] || { vfail "TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping"; return 1; }
    valid_at "$s" "$P_GEN_EPOCH" "$P_GEN_FRAC" \
        || { vfail "genTime $P_GEN_ISO outside TSU validity [${C_NB_ISO[s]}, ${C_NA_ISO[s]}]"; return 1; }
    return 0
}

pool_has() {
    local c
    [[ "$1" == "${C_HEX[SIGNER]}" || "$1" == "${C_HEX[ROOT]}" ]] && return 0
    for c in $POOL; do [[ "${C_HEX[c]}" == "$1" ]] && return 0; done
    return 1
}

# First PEM block with label $2 in file $1, decoded to file $3; status 1 when absent or undecodable.
pem_block() {
    awk -v label="$2" -v want="${4:-1}" '
        $0 == "-----BEGIN " label "-----" { n++; if (n == want) { on = 1; next } }
        on && $0 == "-----END " label "-----" { found = 1; exit }
        on { print }
        END { exit found ? 0 : 1 }' "$1" > "$WORK/pem.b64" || return 1
    openssl base64 -d -in "$WORK/pem.b64" -out "$3" 2>/dev/null || return 1
    [[ -s "$3" ]]
}

# Certificates from an AIA caIssuers payload (PEM bundle, DER certificate, or PKCS#7 SignedData) -> BUNDLE.
parse_bundle() {
    local f="$1" h k=1 ct
    BUNDLE=""
    if grep -q -- '-----BEGIN CERTIFICATE-----' "$f"; then
        while pem_block "$f" CERTIFICATE "$WORK/pem.der" "$k"; do
            cert_try "$(hex_of_file "$WORK/pem.der")" || return 1
            BUNDLE+=" $LOADED"
            k=$(( k + 1 ))
        done
        [[ -n "$BUNDLE" ]] || { ERR_MSG="no PEM certificates could be decoded"; return 1; }
        return 0
    fi
    h=$(hex_of_file "$f")
    if [[ "${h:0:2}" == "30" ]] && cert_try "$h"; then BUNDLE=" $LOADED"; return 0; fi
    local m
    m=$(der_walk "$h")
    [[ -z "$m" ]] || { ERR_MSG="$m"; return 1; }
    der_kids "$h" && (( K_N == 2 && K_TAG[0] == 6 && K_TAG[1] == 160 )) || { ERR_MSG="payload is neither an X.509 certificate nor PKCS#7 SignedData"; return 1; }
    local sdx="${K_HEX[1]}"
    der_body "${K_HEX[0]}"
    [[ "$D_BODY" == "$OID_SIGNED_DATA" ]] || { ERR_MSG="payload is neither an X.509 certificate nor PKCS#7 SignedData"; return 1; }
    der_body "$sdx" && der_kids "$D_BODY" || { ERR_MSG="invalid PKCS#7 SignedData"; return 1; }
    local -a st=("${K_TAG[@]}") sh=("${K_HEX[@]}")
    for (( k = 0; k < ${#st[@]}; k++ )); do
        if (( st[k] == 160 )); then
            der_kids "${sh[k]}" || { ERR_MSG="invalid PKCS#7 certificates"; return 1; }
            local -a cs=("${K_TAG[@]}") ch=("${K_HEX[@]}")
            local j
            for (( j = 0; j < ${#cs[@]}; j++ )); do
                (( cs[j] == 48 )) || continue
                cert_load "${ch[j]}" || return 1
                BUNDLE+=" $LOADED"
            done
        fi
    done
    return 0
}

fetch_aia() {
    local cur="$1" url urls rc added=1 c new
    urls=$(cert_uris "$cur" "$OID_AD_CA_ISSUERS")
    while IFS= read -r url; do
        [[ -z "$url" ]] && continue
        case "$AIA_FETCHED" in *$'\n'"$url"$'\n'*) continue ;; esac
        AIA_FETCHED+="$url"$'\n'
        url_policy_violation "$url" "$OPT_ALLOW_HTTP" "$OPT_ALLOW_PRIVATE"; rc=$?
        if (( rc == 0 )); then add_warning "Skipped AIA caIssuers URL $url: $POLICY_REASON"; continue; fi
        if (( rc == 2 )); then AIA_TERR="$TRANSPORT_ERR"; continue; fi
        (( AIA_BUDGET > 0 )) || break
        AIA_BUDGET=$(( AIA_BUDGET - 1 ))
        if ! http_fetch GET "$url" "$MAX_HTTP_BYTES" "$OPT_TIMEOUT" "$WORK/aia.bin" "" "" "$POLICY_RESOLVE"; then
            AIA_TERR="$TRANSPORT_ERR"; continue
        fi
        if ! parse_bundle "$WORK/aia.bin"; then
            add_warning "Ignored unusable AIA caIssuers response ($url): $ERR_MSG"; continue
        fi
        new=0
        for c in $BUNDLE; do
            if ! pool_has "${C_HEX[c]}"; then POOL+=" $c"; new=1; fi
        done
        if (( new )); then
            add_warning "Fetched missing intermediate CA via AIA caIssuers ($url)"
            added=0
        fi
    done <<< "$urls"
    return $added
}

acceptable() {
    local child="$1" cand="$2" below="$3" rc
    issued_by "$child" "$cand" || return 1
    cert_bc "$cand"; rc=$?
    (( rc == 0 && BC_CA == 1 )) || return 1
    [[ -z "$BC_PATHLEN" ]] || (( below <= BC_PATHLEN )) || return 1
    cert_ku "$cand"; rc=$?
    (( rc == 1 )) && return 1
    (( rc == 0 )) && { ku_bit 5 || return 1; }
    valid_at "$cand" "$P_GEN_EPOCH" "$P_GEN_FRAC"
}

chain_dfs() {
    local cur="$1" chain="$2" inter cand tried=" "
    set -- $chain
    inter=$(( $# - 1 ))
    if issued_by "$cur" "$ROOT" && { [[ -z "$ROOT_PATHLEN" ]] || (( inter <= ROOT_PATHLEN )); }; then
        DFS_CHAIN="$chain $ROOT"; return 0
    fi
    (( inter >= MAX_CHAIN_INTERMEDIATES )) && return 1
    while :; do
        for cand in $POOL; do
            [[ "$tried" == *" $cand "* || " $chain " == *" $cand "* ]] && continue
            [[ "${C_SUBJECT[cand]}" == "${C_ISSUER[cur]}" ]] || continue
            tried+="$cand "
            acceptable "$cur" "$cand" "$inter" || continue
            chain_dfs "$cand" "$chain $cand" && return 0
        done
        (( ALLOW_AIA )) && fetch_aia "$cur" || return 1
    done
}

verify_chain() {
    local rc c
    cert_bc "$ROOT"; rc=$?
    (( rc == 2 )) && { vfail "Trust anchor missing BasicConstraints"; return 1; }
    (( rc == 1 )) && { vfail "Malformed BasicConstraints in trust anchor"; return 1; }
    (( BC_CA == 1 )) || { vfail "Trust anchor BasicConstraints CA is FALSE"; return 1; }
    ROOT_PATHLEN="$BC_PATHLEN"
    cert_ku "$ROOT"; rc=$?
    if (( rc == 1 )) || { (( rc == 0 )) && ! ku_bit 5; }; then vfail "Trust anchor KeyUsage missing keyCertSign"; return 1; fi
    valid_at "$ROOT" "$P_GEN_EPOCH" "$P_GEN_FRAC" || { vfail "genTime outside Root CA validity window"; return 1; }
    issued_by "$ROOT" "$ROOT" || { vfail "Root CA self-signature invalid"; return 1; }

    POOL=""
    for c in $P_CERTS; do pool_has "${C_HEX[c]}" || POOL+=" $c"; done
    AIA_BUDGET=$MAX_AIA_FETCHES AIA_FETCHED=$'\n' AIA_TERR=""
    if ! chain_dfs "$SIGNER" "$SIGNER"; then
        [[ -n "$AIA_TERR" ]] && { tfail "Cannot build X.509 chain: AIA caIssuers fetch failed: $AIA_TERR"; return 1; }
        vfail "Cannot build verified X.509 chain from TSU certificate to trust anchor"; return 1
    fi
    set -- $DFS_CHAIN
    ISSUER=$2 CHAIN_LEN=$#
    return 0
}

# ── revocation ───────────────────────────────────────────────────────────────

ocsp_status_name() {
    case "$1" in
        1) printf 'MALFORMED_REQUEST' ;; 2) printf 'INTERNAL_ERROR' ;; 3) printf 'TRY_LATER' ;;
        5) printf 'SIG_REQUIRED' ;; 6) printf 'UNAUTHORIZED' ;; *) printf '%s' "$1" ;;
    esac
}

ocsp_matches() {
    if [[ "$O_RID_KIND" == "name" ]]; then
        [[ "${C_SUBJECT[$1]}" == "$O_RID" ]]
    else
        spki_key_bits "$1" || return 1
        [[ "$(hex_digest sha1 "$KEY_BITS_HEX")" == "$O_RID" ]]
    fi
}

resolve_ocsp_signer() {
    local now="$1" c rc
    if ocsp_matches "$ISSUER"; then O_SIGNER=$ISSUER; return 0; fi
    for c in $O_CERTS; do
        ocsp_matches "$c" || continue
        issued_by "$c" "$ISSUER" || { vfail "OCSP responder certificate is not issued by the TSU issuer"; return 1; }
        valid_at "$c" "$now" || { vfail "OCSP responder certificate expired or not yet valid"; return 1; }
        cert_ku "$c"; rc=$?
        if (( rc == 1 )) || { (( rc == 0 )) && ! ku_bit 0; }; then vfail "OCSP responder certificate missing digitalSignature KeyUsage"; return 1; fi
        cert_eku "$c"; rc=$?
        (( rc == 0 )) || { vfail "OCSP responder certificate missing ExtendedKeyUsage"; return 1; }
        [[ " $EKU_LIST" == *" $OID_KP_OCSP_SIGNING "* ]] || { vfail "OCSP responder certificate missing id-kp-OCSPSigning EKU"; return 1; }
        cert_ext "$c" "$OID_OCSP_NOCHECK" || { vfail "OCSP responder certificate missing id-pkix-ocsp-nocheck extension"; return 1; }
        O_SIGNER=$c; return 0
    done
    vfail "No valid OCSP responder certificate matching ResponderID"
}

ocsp_malformed() { vfail "Malformed OCSPResponse DER: $1"; }

check_ocsp() {
    local url="$1" pin="$2" h m status k n now
    local -a tt th
    spki_key_bits "$ISSUER" || { vfail "Malformed issuer public key"; return 1; }
    local name_hash key_hash certid req
    name_hash=$(hex_digest sha1 "${C_SUBJECT[ISSUER]}")
    key_hash=$(hex_digest sha1 "$KEY_BITS_HEX")
    certid=$(der_tlv 30 "$(der_tlv 30 "06052b0e03021a0500")$(der_tlv 04 "$name_hash")$(der_tlv 04 "$key_hash")$(der_tlv 02 "${C_SERIAL[SIGNER]}")")
    req=$(der_tlv 30 "$(der_tlv 30 "$(der_tlv 30 "$(der_tlv 30 "$certid")")")")
    hex_to_file "$req" "$WORK/ocsp.req"
    http_fetch POST "$url" "$MAX_HTTP_BYTES" "$OPT_TIMEOUT" "$WORK/ocsp.resp" "$WORK/ocsp.req" "application/ocsp-request" "$pin" \
        || { tfail "$TRANSPORT_ERR"; return 1; }

    h=$(hex_of_file "$WORK/ocsp.resp")
    m=$(der_walk "$h")
    [[ -z "$m" ]] || { ocsp_malformed "$m"; return 1; }
    der_kids "$h" && (( K_N >= 1 && K_N <= 2 && K_TAG[0] == 10 )) || { ocsp_malformed "invalid OCSPResponse"; return 1; }
    local rb="${K_HEX[1]:-}"
    der_body "${K_HEX[0]}"
    (( ${#D_BODY} <= 4 )) || { ocsp_malformed "invalid responseStatus"; return 1; }
    status=$(( 16#$D_BODY ))
    (( status == 0 )) || { vfail "OCSP responder returned non-successful status: $(ocsp_status_name "$status")"; return 1; }
    [[ "${rb:0:2}" == "a0" ]] && der_body "$rb" && der_kids "$D_BODY" && (( K_N == 2 && K_TAG[0] == 6 && K_TAG[1] == 4 )) \
        || { ocsp_malformed "missing responseBytes"; return 1; }
    local basic="${K_HEX[1]}"
    der_body "${K_HEX[0]}"
    [[ "$D_BODY" == "$OID_OCSP_BASIC" ]] || { ocsp_malformed "unsupported responseType"; return 1; }
    der_body "$basic" && der_kids "$D_BODY" && (( K_N >= 3 && K_N <= 4 && K_TAG[0] == 48 && K_TAG[1] == 48 && K_TAG[2] == 3 )) \
        || { ocsp_malformed "invalid BasicOCSPResponse"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}")
    local tbs="${th[0]}" salg="${th[1]}" sig certs_hex=""
    der_body "${th[2]}"; sig="${D_BODY:2}"
    if (( ${#tt[@]} == 4 )); then
        (( tt[3] == 160 )) || { ocsp_malformed "invalid BasicOCSPResponse"; return 1; }
        certs_hex="${th[3]}"
    fi
    der_kids "$salg" && (( K_N >= 1 && K_TAG[0] == 6 )) || { ocsp_malformed "invalid signatureAlgorithm"; return 1; }
    der_body "${K_HEX[0]}"; local sig_oid="$D_BODY"
    O_CERTS=""
    if [[ -n "$certs_hex" ]]; then
        der_body "$certs_hex" && der_kids "$D_BODY" || { ocsp_malformed "invalid certs"; return 1; }
        local -a oc=("${K_HEX[@]}")
        for k in "${oc[@]}"; do
            cert_load "$k" || { ocsp_malformed "$ERR_MSG"; return 1; }
            O_CERTS+=" $LOADED"
        done
    fi
    der_kids "$tbs" || { ocsp_malformed "invalid ResponseData"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    k=0
    (( k < n && tt[k] == 160 )) && k=1
    (( n >= k + 3 && (tt[k] == 161 || tt[k] == 162) && tt[k+1] == 24 && tt[k+2] == 48 )) || { ocsp_malformed "invalid ResponseData fields"; return 1; }
    (( n == k + 3 || (n == k + 4 && tt[k+3] == 161) )) || { ocsp_malformed "invalid ResponseData fields"; return 1; }
    der_body "${th[k]}"
    if (( tt[k] == 161 )); then
        O_RID_KIND=name O_RID="$D_BODY"
    else
        O_RID_KIND=key
        der_body "$D_BODY" && (( D_TAG == 4 )) || { ocsp_malformed "invalid ResponderID"; return 1; }
        O_RID="$D_BODY"
    fi
    der_kids "${th[k+2]}" || { ocsp_malformed "invalid responses"; return 1; }
    (( K_N == 1 )) || { vfail "OCSP response must contain exactly one SingleResponse, got $K_N"; return 1; }
    der_kids "${K_HEX[0]}" && (( K_N >= 3 && K_N <= 5 && K_TAG[0] == 48 && K_TAG[2] == 24 )) || { ocsp_malformed "invalid SingleResponse"; return 1; }
    tt=("${K_TAG[@]}") th=("${K_HEX[@]}") n=$K_N
    local cid="${th[0]}" cst_tag=${tt[1]} cst="${th[1]}" this_hex="${th[2]}" next_hex=""
    for (( k = 3; k < n; k++ )); do
        if (( tt[k] == 160 && k == 3 )); then next_hex="${th[k]}"
        elif (( tt[k] != 161 )); then ocsp_malformed "invalid SingleResponse"; return 1; fi
    done

    now=$(date -u +%s)
    resolve_ocsp_signer "$now" || return 1
    sig_alg_by_oid "$sig_oid" && [[ -n "$SIG_HASH" ]] || { vfail "Disallowed OCSP signature hash algorithm: $(der_oid_text "$sig_oid")"; return 1; }
    sig_verify "${C_SPKI[O_SIGNER]}" "$SIG_HASH" "$sig" "$tbs" || { vfail "Cryptographic signature verification failed"; return 1; }

    local ok=0
    if der_kids "$cid" && (( K_N == 4 && K_TAG[0] == 48 && K_TAG[1] == 4 && K_TAG[2] == 4 && K_TAG[3] == 2 )); then
        local -a ch=("${K_HEX[@]}")
        if der_kids "${ch[0]}" && (( K_N >= 1 )) && der_body "${K_HEX[0]}" && [[ "$D_BODY" == "$OID_SHA1" ]]; then
            local nh kh sn
            der_body "${ch[1]}"; nh="$D_BODY"
            der_body "${ch[2]}"; kh="$D_BODY"
            der_body "${ch[3]}"; sn="$D_BODY"
            [[ "$nh" == "$name_hash" && "$kh" == "$key_hash" && "$sn" == "${C_SERIAL[SIGNER]}" ]] && ok=1
        fi
    fi
    (( ok )) || { vfail "OCSP response CertID does not match TSU certificate and issuer"; return 1; }

    der_body "$this_hex" && der_time 24 "$D_BODY" || { ocsp_malformed "invalid thisUpdate"; return 1; }
    local this_epoch=$T_EPOCH this_iso=$T_ISO
    (( this_epoch <= now + CLOCK_SKEW_SECS )) || { vfail "OCSP thisUpdate missing or in the future"; return 1; }
    [[ -n "$next_hex" ]] || { vfail "OCSP response missing mandatory nextUpdate"; return 1; }
    der_body "$next_hex" && der_body "$D_BODY" && (( D_TAG == 24 )) && der_time 24 "$D_BODY" || { ocsp_malformed "invalid nextUpdate"; return 1; }
    local next_epoch=$T_EPOCH next_iso=$T_ISO
    (( now - CLOCK_SKEW_SECS <= next_epoch )) || { vfail "OCSP response expired at $next_iso"; return 1; }
    if (( cst_tag == 161 )); then
        local rt="?"
        if der_kids "$cst" && (( K_N >= 1 && K_TAG[0] == 24 )) && der_body "${K_HEX[0]}" && der_time 24 "$D_BODY"; then rt="$T_ISO"; fi
        vfail "TSU certificate is REVOKED via OCSP (at $rt)"; return 1
    fi
    (( cst_tag == 128 )) || { vfail "OCSP responder returned UNKNOWN status for TSU certificate"; return 1; }
    R_REV_SET=1 R_REV_METHOD=ocsp R_REV_SOURCE="$url" R_REV_TU="$this_iso" R_REV_NU="$next_iso" R_REV_FALLBACK=false
    return 0
}

# check_crl FILE SOURCE FALLBACK(true|false)
check_crl() {
    local f="$1" source="$2" fallback="$3" der="$WORK/crl.der" scan m line key rest
    local tbs_off="" tbs_len="" sigalg="" sig="" issuer="" this_t="" this_h="" next_t="" next_h="" rev_t="" rev_h="" exts=" "
    if grep -q -- '-----BEGIN X509 CRL-----' "$f"; then
        pem_block "$f" "X509 CRL" "$der" || { vfail "Malformed CRL ($source): invalid PEM"; return 1; }
    else
        der="$f"
    fi
    m=$(hex_of_file "$der" | awk -v mode=walk -v maxdepth="$MAX_DER_DEPTH" "$DER_FUNCS$DER_MAIN")
    [[ -z "$m" ]] || { vfail "Malformed CRL ($source): $m"; return 1; }
    scan=$(hex_of_file "$der" | der_crl_scan "${C_SERIAL[SIGNER]}") || { vfail "Malformed CRL ($source): ${scan#malformed }"; return 1; }
    while IFS= read -r line; do
        key="${line%% *}" rest="${line#* }"
        case "$key" in
            tbs) tbs_off="${rest%% *}" tbs_len="${rest#* }" ;;
            sigalg) sigalg="$rest" ;;
            sig) sig="$rest" ;;
            issuer) issuer="$rest" ;;
            this) this_t="${rest%% *}" this_h="${rest#* }" ;;
            next) next_t="${rest%% *}" next_h="${rest#* }" ;;
            revoked) rev_t="${rest%% *}" rev_h="${rest#* }" ;;
            ext) exts+="${rest// /:} " ;;
        esac
    done <<< "$scan"
    [[ "$issuer" == "${C_SUBJECT[ISSUER]}" ]] || { vfail "CRL issuer does not match TSU issuer subject"; return 1; }
    local rc
    cert_ku "$ISSUER"; rc=$?
    if (( rc == 1 )) || { (( rc == 0 )) && ! ku_bit 6; }; then vfail "TSU issuer certificate missing cRLSign KeyUsage"; return 1; fi
    sig_alg_by_oid "$sigalg" && [[ -n "$SIG_HASH" ]] || { vfail "Disallowed CRL signature hash algorithm: $(der_oid_text "$sigalg")"; return 1; }
    tail -c +"$(( tbs_off + 1 ))" "$der" | head -c "$tbs_len" > "$WORK/crl.tbs"
    sig_verify_file "${C_SPKI[ISSUER]}" "$SIG_HASH" "$sig" "$WORK/crl.tbs" || { vfail "CRL signature is NOT valid under issuer CA"; return 1; }
    [[ "$exts" == *" $OID_EXT_DELTA_CRL:"* ]] && { vfail "Delta CRL is not accepted as a full revocation list"; return 1; }
    if [[ "$exts" == *" $OID_EXT_IDP:"* ]]; then
        local idp="${exts#*" $OID_EXT_IDP:"}"
        idp="${idp%% *}"; idp="${idp#*:}"
        der_kids "$idp" || { vfail "Malformed CRL ($source): invalid IssuingDistributionPoint"; return 1; }
        local k restricted=0
        for (( k = 0; k < K_N; k++ )); do
            case "${K_TAG[k]}" in
                160|131) restricted=1 ;;
                130|132|133) [[ "${K_HEX[k]:4}" == "ff" ]] && restricted=1 ;;
            esac
        done
        (( restricted )) && { vfail "CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)"; return 1; }
    fi
    local now
    now=$(date -u +%s)
    der_time "$this_t" "$this_h" || { vfail "Malformed CRL ($source): invalid thisUpdate"; return 1; }
    local this_iso=$T_ISO
    (( T_EPOCH <= now + CLOCK_SKEW_SECS )) || { vfail "CRL thisUpdate is in the future"; return 1; }
    [[ -n "$next_t" ]] || { vfail "CRL missing mandatory nextUpdate"; return 1; }
    der_time "$next_t" "$next_h" || { vfail "Malformed CRL ($source): invalid nextUpdate"; return 1; }
    local next_iso=$T_ISO
    (( now - CLOCK_SKEW_SECS <= T_EPOCH )) || { vfail "CRL expired at $next_iso"; return 1; }
    if [[ -n "$rev_t" ]]; then
        der_time "$rev_t" "$rev_h" || T_ISO="?"
        vfail "TSU certificate is REVOKED in CRL (at $T_ISO)"; return 1
    fi
    R_REV_SET=1 R_REV_METHOD=crl R_REV_SOURCE="$source" R_REV_TU="$this_iso" R_REV_NU="$next_iso" R_REV_FALLBACK="$fallback"
    return 0
}

# select_url OVERRIDE EMBEDDED KIND DEFAULT -> SEL_URL, SEL_PIN.
select_url() {
    local rc
    SEL_URL="" SEL_PIN=""
    if [[ -n "$1" ]]; then SEL_URL="$1"; return 0; fi
    if [[ -n "$2" ]]; then
        url_policy_violation "$2" "$OPT_ALLOW_HTTP" "$OPT_ALLOW_PRIVATE"; rc=$?
        (( rc == 2 )) && { tfail "$TRANSPORT_ERR"; return 1; }
        if (( rc == 1 )); then SEL_URL="$2" SEL_PIN="$POLICY_RESOLVE"; return 0; fi
        add_warning "Skipped $3 URL $2: $POLICY_REASON"
    fi
    SEL_URL="$4"
    return 0
}

# ── verify ───────────────────────────────────────────────────────────────────

# verify_fail EXIT CATEGORY STEP MESSAGE: prints the result document and exits.
verify_fail() {
    case "$3" in
        structure|cmsSignature|messageImprint|policyAndNonce|tsuProfile|certChain|revocation) record_check "$3" false "$4" ;;
    esac
    emit_verify false "$1" "$2" "$3" "$4"
    exit "$1"
}

step_fail() {
    if [[ "$ERR_CAT" == "transport" ]]; then verify_fail 1 transport "$1" "$ERR_MSG"; fi
    verify_fail 2 verification "$1" "$ERR_MSG"
}

# Inputs: TOKEN_HEX, OPT_* (see fidelir-tsa). Prints the JSON result and exits.
tsa_verify() {
    local expected_nonce="" n

    if [[ "$OPT_INPUT_COUNT" != 1 ]]; then verify_fail 1 usage input "Specify exactly one of data, stream, or digest"; fi
    if [[ "$OPT_NONCE_SET" == 1 ]]; then
        n="${OPT_NONCE#0[xX]}"
        if [[ ! "$OPT_NONCE" =~ ^(0[xX])?[0-9a-fA-F]+$ ]] || (( ${#n} > 256 )); then
            verify_fail 1 usage input "Invalid nonce hex: $(py_repr_text "$OPT_NONCE")"
        fi
        n="${OPT_NONCE#0[xX]}"
        n=$(printf '%s' "$n" | tr 'A-F' 'a-f')
        while [[ "${n:0:1}" == "0" && ${#n} -gt 1 ]]; do n="${n:1}"; done
        expected_nonce="$n"
    fi
    if [[ "$OPT_OCSP_SET" == 1 ]] && ! is_http_url "$OPT_OCSP_URL"; then verify_fail 1 usage input "Invalid ocspUrl: unsupported URL scheme"; fi
    if [[ "$OPT_CRL_SET" == 1 ]] && ! is_http_url "$OPT_CRL_URL"; then verify_fail 1 usage input "Invalid crlUrl: unsupported URL scheme"; fi
    if [[ "$OPT_OFFLINE" == 1 && ( -z "$OPT_CA_FILE" || -z "$OPT_CRL_FILE" ) ]]; then
        verify_fail 1 usage input "Offline mode requires ca and offlineCrl"
    fi

    if [[ -n "$OPT_CA_FILE" ]]; then
        if ! load_root "$OPT_CA_FILE"; then verify_fail 1 usage trustAnchor "Cannot parse Root CA certificate: $ERR_MSG"; fi
    else
        if ! http_fetch GET "$DEFAULT_CA_URL" "$MAX_HTTP_BYTES" "$OPT_TIMEOUT" "$WORK/root.fetched"; then
            verify_fail 1 transport trustAnchor "Cannot fetch Root CA: $TRANSPORT_ERR"
        fi
        if ! load_root "$WORK/root.fetched"; then verify_fail 2 verification trustAnchor "Cannot parse fetched Root CA certificate: $ERR_MSG"; fi
        local pin
        pin=$(hex_digest sha256 "${C_SPKI[ROOT]}")
        if [[ "$pin" != "$DEFAULT_ROOT_SPKI_PIN" ]]; then
            verify_fail 2 verification trustAnchor "Auto-fetched Root CA SPKI pin mismatch: got=$pin expected=$DEFAULT_ROOT_SPKI_PIN"
        fi
    fi

    parse_token "$TOKEN_HEX" || step_fail structure
    R_SERIAL=$(der_int_hex "$P_SERIAL")
    R_GENTIME="$P_GEN_ISO"
    record_check structure true "valid CMS SignedData / TSTInfo"

    find_signer || step_fail cmsSignature
    verify_cms_signature || step_fail cmsSignature
    record_check cmsSignature true "CMS signature & ESSCertIDv2 valid"

    hash_by_oid "$P_IMP_ALG" || { vfail "Unsupported messageImprint hash OID: $(der_oid_text "$P_IMP_ALG")"; step_fail messageImprint; }
    R_HASHALG="$HASH_LABEL" R_IMPRINT="$P_IMP_HASH"
    local expected
    if ! input_digest "$HASH_NAME"; then
        verify_fail 1 io messageImprint "Cannot read input stream: $INPUT_ERR"
    fi
    expected="$INPUT_HEX"
    [[ "$P_IMP_HASH" == "$expected" ]] || { vfail "messageImprint mismatch: token=$P_IMP_HASH input=$expected"; step_fail messageImprint; }
    record_check messageImprint true "$HASH_LABEL matches (${expected:0:16}...)"

    local policy token_nonce="" note
    policy=$(der_oid_text "$P_POLICY")
    R_POLICY="$policy"
    [[ -n "$P_NONCE" ]] && token_nonce=$(der_int_hex "$P_NONCE")
    R_NONCE="$token_nonce"
    [[ "$policy" == "$OPT_POLICY" ]] || { vfail "Policy OID mismatch: token=$policy expected=$OPT_POLICY"; step_fail policyAndNonce; }
    if [[ -n "$expected_nonce" ]]; then
        if [[ "$token_nonce" != "$expected_nonce" ]]; then
            vfail "Nonce mismatch: expected=$expected_nonce token=${token_nonce:-none}"; step_fail policyAndNonce
        fi
        note="nonce=$(printf '%016s' "$expected_nonce" | tr ' ' '0')"
    elif [[ -n "$token_nonce" ]]; then
        note="nonce=present (unchecked)"
    else
        note="nonce=none (unchecked)"
    fi
    record_check policyAndNonce true "policy=$policy, $note"

    check_tsu_profile || step_fail tsuProfile
    record_check tsuProfile true "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at $R_GENTIME"

    ALLOW_AIA=1
    [[ -n "$OPT_CRL_FILE" || "$OPT_OFFLINE" == 1 ]] && ALLOW_AIA=0
    verify_chain || step_fail certChain
    local root_subject
    root_subject=$(der_rfc4514 "${C_SUBJECT[ROOT]}") || root_subject=""
    R_CHAINLEN=$CHAIN_LEN R_ROOTSUBJ="$root_subject"
    record_check certChain true "$CHAIN_LEN-cert chain verified against $root_subject"

    if [[ -n "$OPT_CRL_FILE" ]]; then
        check_crl "$OPT_CRL_FILE" "offline-memory" false || step_fail revocation
    else
        local ocsp_embedded crl_embedded
        ocsp_embedded=$(cert_uris "$SIGNER" "$OID_AD_OCSP" | head -n 1)
        select_url "$OPT_OCSP_URL" "$ocsp_embedded" "AIA OCSP" "$DEFAULT_OCSP_URL" || step_fail revocation
        if ! check_ocsp "$SEL_URL" "$SEL_PIN"; then
            [[ "$ERR_CAT" == "transport" ]] || step_fail revocation
            local ocsp_err="$ERR_MSG"
            crl_embedded=$(cert_uris "$SIGNER" cdp | head -n 1)
            select_url "$OPT_CRL_URL" "$crl_embedded" "CRL distribution point" "$DEFAULT_CRL_URL" || step_fail revocation
            add_warning "OCSP transport unavailable ($ocsp_err); fell back to CRL $SEL_URL"
            if ! http_fetch GET "$SEL_URL" "$MAX_CRL_HTTP_BYTES" "$OPT_TIMEOUT" "$WORK/fetched.crl" "" "" "$SEL_PIN"; then
                tfail "$TRANSPORT_ERR"; step_fail revocation
            fi
            check_crl "$WORK/fetched.crl" "$SEL_URL" true || step_fail revocation
        fi
    fi
    if [[ "$R_REV_METHOD" == "ocsp" ]]; then
        record_check revocation true "OCSP good (thisUpdate=$R_REV_TU, nextUpdate=$R_REV_NU)"
    else
        record_check revocation true "CRL good ($R_REV_SOURCE, nextUpdate=$R_REV_NU)"
    fi
    emit_verify true 0
    exit 0
}

# Python-style repr of a string argument.
py_repr_text() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    s="${s//\'/\\\'}"
    printf "'%s'" "$s"
}

# Root CA from file $1 (PEM or DER) -> ROOT.
load_root() {
    local f="$1" h
    if grep -q -- '-----BEGIN CERTIFICATE-----' "$f"; then
        pem_block "$f" CERTIFICATE "$WORK/root.der" || { ERR_MSG="invalid PEM certificate"; return 1; }
        f="$WORK/root.der"
    fi
    h=$(hex_of_file "$f")
    [[ -n "$h" ]] || { ERR_MSG="empty certificate"; return 1; }
    cert_try "$h" || return 1
    ROOT=$LOADED
}
