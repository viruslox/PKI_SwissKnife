#!/usr/bin/env bash
# End-to-end test suite for PKI_SwissKnife.sh (pure Bash + util-linux script)

set -uo pipefail
export LC_ALL=C

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${REPO_DIR}/PKI_SwissKnife.sh"

PASSED=0

pass() {
    ((PASSED++))
    echo "[PASS] $1"
}

fail() {
    echo "[FAIL] $1" >&2
    if [[ -n "${2:-}" ]]; then
        echo "--- Detail ---" >&2
        echo "$2" >&2
    fi
    exit 1
}

assert_eq() {
    local actual="$1" expected="$2" msg="$3" detail="${4:-}"
    if [[ "$actual" == "$expected" ]]; then
        pass "$msg"
    else
        fail "$msg (got '$actual', expected '$expected')" "$detail"
    fi
}

assert_contains() {
    local hay="$1" needle="$2" msg="$3"
    if grep -Fq -- "$needle" <<< "$hay"; then
        pass "$msg"
    else
        fail "$msg (missing '$needle')" "$hay"
    fi
}

assert_not_contains() {
    local hay="$1" needle="$2" msg="$3"
    if ! grep -Fq -- "$needle" <<< "$hay"; then
        pass "$msg"
    else
        fail "$msg (unexpected '$needle')" "$hay"
    fi
}

assert_file() {
    local path="$1" msg="$2" detail="${3:-}"
    if [[ -f "$path" ]]; then
        pass "$msg"
    else
        fail "$msg (file '$path' missing)" "$detail"
    fi
}

file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

pub_crt() {
    openssl x509 -in "$1" -noout -pubkey 2>/dev/null
}

pub_key() {
    openssl pkey -in "$1" -pubout 2>/dev/null
}

# Run PKI_SwissKnife.sh inside a PTY (so OpenSSL /dev/tty prompts work)
# Usage: run_pty [KEY=VAL ...] -- line1 line2 ...
run_pty() {
    local env_vars=("LC_ALL=C")
    while (( $# > 0 )); do
        if [[ "$1" == "--" ]]; then
            shift
            break
        fi
        env_vars+=("$1")
        shift
    done

    local lines=("$@")
    local cmd_str="env"
    local kv
    for kv in "${env_vars[@]}"; do
        cmd_str+=" $(printf '%q' "$kv")"
    done
    cmd_str+=" $(printf '%q' "$SCRIPT")"

    local out_file
    out_file=$(mktemp)

    # Feed lines with short pacing so prompts are ready before each write
    (
        sleep 0.15
        local line
        for line in "${lines[@]}"; do
            printf '%s\n' "$line"
            sleep 0.12
        done
    ) | script -qec "$cmd_str" /dev/null >"$out_file" 2>&1 || true

    cat "$out_file"
    rm -f "$out_file"
}

# Find 1-based index of target in a sorted list of basenames
index_in_list() {
    local target="$1"
    shift
    local i=1 item
    for item in "$@"; do
        if [[ "$item" == "$target" ]]; then
            echo "$i"
            return 0
        fi
        ((i++))
    done
    return 1
}

# --- Start Suite ---

if bash -n "$SCRIPT"; then
    pass "bash -n syntax check"
else
    fail "bash -n syntax check"
fi

TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
cd "$TMPD" || exit 1

# 1. CLI help, invalid port, EOF exit
OUT=$("$SCRIPT" help)
assert_contains "$OUT" "KEY_TYPE" "CLI help shows KEY_TYPE"
assert_contains "$OUT" "https <port> [host]" "CLI help shows https syntax"

if "$SCRIPT" https 99999 >/dev/null 2>&1; then
    fail "Invalid port should be rejected"
else
    pass "Invalid port rejected"
fi

if "$SCRIPT" </dev/null >/dev/null 2>&1; then
    pass "Interactive EOF exits cleanly"
else
    fail "Interactive EOF should exit 0"
fi

# 2. Encrypted Root CA (default AES-256 [Y/n]) with space in CN
OUT=$(run_pty -- 1 "Corp Root CA" n "" rootpass rootpass rootpass q)
assert_file "certs/Corp Root CA.crt" "Encrypted Root CA created" "$OUT"
assert_eq "$(file_mode "private/Corp Root CA.key")" "600" "Root key mode 0600"
assert_contains "$(cat "private/Corp Root CA.key")" "ENCRYPTED PRIVATE KEY" "Root key encrypted by default"
TXT=$(openssl x509 -in "certs/Corp Root CA.crt" -noout -text)
assert_contains "$TXT" "ecdsa-with-SHA384" "Root CA uses SHA384"
assert_contains "$TXT" "CA:TRUE" "Root CA has CA:TRUE"

# 3. Intermediate CA with pathlen:0 signed by Corp Root CA
OUT=$(run_pty -- 2 InterZero 1 0 n n rootpass q)
assert_file "certs/InterZero.crt" "Intermediate CA (pathlen:0) created" "$OUT"
if [[ -f "config/Corp Root CA.srl" && ! -e "certs/Corp Root CA.srl" ]]; then
    pass "Serial file stored in config/"
else
    fail "Serial file location incorrect"
fi
TXT=$(openssl x509 -in certs/InterZero.crt -noout -text)
assert_contains "$TXT" "CA:TRUE, pathlen:0" "InterZero has pathlen:0"

# 4. pathlen:0 Intermediate excluded from signing sub-Intermediates
OUT=$(run_pty -- 2 c SubInter 1 0 n n rootpass q)
PARENT_SECTION="${OUT#*Select the Parent CA}"
assert_not_contains "$PARENT_SECTION" "InterZero.crt" "pathlen:0 CA excluded from signing sub-Intermediates"
assert_file "certs/SubInter.crt" "SubInter signed by eligible Corp Root CA" "$OUT"

# 5. Server cert (app.lan + wildcard + IP SAN 10.0.0.10) signed by InterZero
# CAs sorted (LC_ALL=C): 1=Corp Root CA.crt, 2=InterZero.crt, 3=SubInter.crt
OUT=$(run_pty -- 3 app.lan y a 2 10.0.0.10 d 2 n n q)
assert_file "certs/app.lan.crt" "Server cert app.lan created" "$OUT"
TXT=$(openssl x509 -in certs/app.lan.crt -noout -text)
assert_contains "$TXT" "DNS:app.lan" "Leaf DNS SAN present"
assert_contains "$TXT" "DNS:*.app.lan" "Leaf wildcard SAN present"
assert_contains "$TXT" "IP Address:10.0.0.10" "Leaf IP SAN present"
assert_not_contains "$TXT" "Key Encipherment" "ECDSA leaf omits Key Encipherment"
VOUT=$(openssl verify -CAfile "certs/Corp Root CA.crt" -untrusted certs/InterZero.crt certs/app.lan.crt 2>&1)
assert_contains "$VOUT" ": OK" "OpenSSL verify full chain"

# 6. Atomic failure on wrong CA passphrase leaves existing cert & key untouched
OUT=$(run_pty -- 3 c atomic.lan n d 1 n n rootpass q)
assert_file "certs/atomic.lan.crt" "atomic.lan created" "$OUT"
OLD_CRT_PUB=$(pub_crt certs/atomic.lan.crt)
OLD_KEY_PUB=$(pub_key private/atomic.lan.key)
OUT=$(run_pty -- 3 u 2 n d y n n n WRONGPASS q)
assert_file "certs/atomic.lan.crt" "atomic.lan cert still exists after failed update" "$OUT"
assert_eq "$(pub_crt certs/atomic.lan.crt)" "$OLD_CRT_PUB" "atomic.lan cert untouched after failed update"
assert_eq "$(pub_key private/atomic.lan.key)" "$OLD_KEY_PUB" "atomic.lan key untouched after failed update"

# 7. Leaf cannot overwrite existing CA
OUT=$(run_pty -- 3 c InterZero q)
assert_contains "$OUT" "Refusing to overwrite a CA" "Leaf blocked from overwriting CA"
assert_contains "$(openssl x509 -in certs/InterZero.crt -noout -text)" "CA:TRUE" "InterZero still CA"

# 8. Client cert updated from option 3 preserves clientAuth EKU
OUT=$(run_pty -- 4 1 c cli-user d 2 n n q)
assert_file "certs/cli-user.crt" "mTLS Client-only cert created" "$OUT"
OUT=$(run_pty -- 3 u 3 y d y k n q)
EKU=$(openssl x509 -in certs/cli-user.crt -noout -ext extendedKeyUsage)
assert_contains "$EKU" "TLS Web Client Authentication" "Client EKU preserved when updated from option 3"
assert_not_contains "$EKU" "TLS Web Server Authentication" "Client cert did not gain serverAuth"

# 9. Fallback metadata from cert when .cnf is missing + SAN removal
rm -f config/app.lan.cnf
OUT=$(run_pty -- 3 u 1 n r 10.0.0.10 d y k n q)
TXT=$(openssl x509 -in certs/app.lan.crt -noout -text)
assert_contains "$TXT" "DNS:app.lan" "Fallback update kept primary DNS SAN"
assert_not_contains "$TXT" "DNS:*.app.lan" "Fallback update respected declined wildcard"
assert_not_contains "$TXT" "10.0.0.10" "SAN removal removed 10.0.0.10"

# 10. Special characters ($ and #) in Organization escaped cleanly
OUT=$(run_pty "DEFAULT_O=Foo\$Bar #1" -- 5 1 esc.lan n d n n q)
SUBJ=$(openssl req -in csr/esc.lan.csr -noout -subject)
assert_contains "$SUBJ" 'Foo$Bar #1' "Special chars (\$ and #) in Organization preserved"

# 11. IPv6 CN supported (filename sanitized) + malformed IPv6 rejected
OUT=$(run_pty -- 3 c "2001:db8::1" d 2 n n q)
assert_file "certs/2001_db8__1.crt" "IPv6 cert created with sanitized filename" "$OUT"
TXT=$(openssl x509 -in certs/2001_db8__1.crt -noout -text)
assert_contains "$TXT" "IP Address:2001:DB8:0:0:0:0:0:1" "IPv6 cert has IP SAN"
assert_not_contains "$TXT" "DNS:" "IPv6 cert has no DNS SAN"
OUT=$(run_pty -- 3 c bad.lan n a 2 ":::bad" d 2 n n q)
assert_contains "$OUT" "not a valid IPv4 or IPv6" "Malformed IPv6 rejected in SAN prompt"

# 12. External CSR on existing leaf reuses key + Client CSR + Import signed cert
OUT=$(run_pty -- 5 2 atomic.lan y d n q)
assert_eq "$(pub_crt certs/atomic.lan.crt)" "$(pub_key private/atomic.lan.key)" "External CSR reused key, cert/key still match" "$OUT"
CSR_TXT=$(openssl req -in csr/atomic.lan.csr -noout -text)
assert_contains "$CSR_TXT" "TLS Web Client Authentication" "Client CSR embeds clientAuth"

EXT_SIGNED="${TMPD}/ext_signed.crt"
openssl x509 -req -sha384 -in csr/esc.lan.csr -CA certs/InterZero.crt -CAkey private/InterZero.key -CAcreateserial -days 30 -out "$EXT_SIGNED" >/dev/null 2>&1
CSR_LIST=()
for f in csr/*.csr; do
    CSR_LIST+=("$(basename "$f")")
done
ESC_IDX=$(index_in_list "esc.lan.csr" "${CSR_LIST[@]}")
OUT=$(run_pty -- 5 4 "$ESC_IDX" "$EXT_SIGNED" q)
assert_file "certs/esc.lan.crt" "External signed cert imported" "$OUT"
assert_contains "$OUT" "verified and imported" "External signed cert pubkey verified"

# 13. Keystore in keystores/ (0700) & consistent fullchain (no Root)
LEAF_LIST=()
for f in certs/*.crt; do
    bn=$(basename "$f")
    case "$bn" in
        *-fullchain.crt|"Corp Root CA.crt"|InterZero.crt|SubInter.crt) continue ;;
    esac
    LEAF_LIST+=("$bn")
done
APP_IDX=$(index_in_list "app.lan.crt" "${LEAF_LIST[@]}")
OUT=$(run_pty -- 6 "$APP_IDX" y myalias p12pass p12pass q)
assert_eq "$(file_mode keystores)" "700" "keystores/ mode 0700"
assert_file "keystores/app.lan.p12" "p12 created in keystores/" "$OUT"
assert_eq "$(file_mode keystores/app.lan.p12)" "600" "p12 mode 0600"
assert_eq "$(grep -c 'BEGIN CERTIFICATE' certs/app.lan-fullchain.crt)" "2" "Fullchain has 2 certs (Leaf + Inter, Root excluded)"
P12_OUT=$(openssl pkcs12 -in keystores/app.lan.p12 -nokeys -passin pass:p12pass 2>/dev/null)
assert_eq "$(grep -c 'BEGIN CERTIFICATE' <<< "$P12_OUT")" "3" "PKCS12 embeds full 3-cert chain"
assert_contains "$P12_OUT" "friendlyName: myalias" "PKCS12 has custom alias"

ATOMIC_IDX=$(index_in_list "atomic.lan.crt" "${LEAF_LIST[@]}")
OUT=$(run_pty -- 6 "$ATOMIC_IDX" y "" p12pass p12pass q)
assert_eq "$(grep -c 'BEGIN CERTIFICATE' certs/atomic.lan-fullchain.crt)" "1" "Direct-from-Root fullchain excludes Root (1 cert)"

# 14. Root CA Renew (keep key) preserves chain validity
OUT=$(run_pty -- 1 u 1 k n rootpass q)
VOUT=$(openssl verify -CAfile "certs/Corp Root CA.crt" -untrusted certs/InterZero.crt certs/app.lan.crt 2>&1)
assert_contains "$VOUT" ": OK" "Root CA Renew (keep key) keeps existing chain valid"

# 15. Inventory & Verify (option 7)
OUT=$(run_pty -- 7 q)
assert_contains "$OUT" "Corp Root CA.crt" "Inventory lists Root CA"
assert_contains "$OUT" "SELF-SIGNED" "Inventory marks Root as SELF-SIGNED"
assert_contains "$OUT" "app.lan.crt" "Inventory lists leaf"
assert_contains "$OUT" "OK" "Inventory verifies chain OK"

# 16. Revoke & CRL (option 8)
CANDIDATES=("${LEAF_LIST[@]}" "InterZero.crt" "SubInter.crt")
REV_IDX=$(index_in_list "app.lan.crt" "${CANDIDATES[@]}")
OUT=$(run_pty -- 8 "$REV_IDX" y q)
assert_file "certs/InterZero.crl" "CRL generated for InterZero" "$OUT"
SERIAL=$(openssl x509 -in certs/app.lan.crt -noout -serial | cut -d= -f2)
CRL_TXT=$(openssl crl -in certs/InterZero.crl -noout -text)
assert_contains "$CRL_TXT" "$SERIAL" "Revoked cert serial present in CRL"

# 17. After Root CA REKEY, strict resolve_ca_chain must NOT falsely match old certs
OUT=$(run_pty -- 1 u 1 n y n n q)
INV_OUT=$(run_pty -- 7 q)
assert_contains "$INV_OUT" "UNTRUSTED" "After Root rekey, old certs show UNTRUSTED"

# 18. RSA mode via env vars
OUT=$(run_pty "KEY_TYPE=rsa" "RSA_BITS=2048" -- 1 c RsaRoot n n q)
TXT=$(openssl x509 -in certs/RsaRoot.crt -noout -text)
assert_contains "$TXT" "rsaEncryption" "RSA mode generates RSA key"
assert_contains "$TXT" "sha256WithRSAEncryption" "RSA mode uses SHA-256"

echo ""
echo "ALL ${PASSED} ASSERTIONS PASSED!"
