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
    out_file=$(mktemp "${TMPD:-/tmp}/pty.XXXXXX")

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
export VLX_CONF_HOME="${TMPD}/vlx_conf"
export VLX_DATA_HOME="${TMPD}/vlx_data"
export PKI_DIR="$TMPD"
cd "$TMPD" || exit 1

# 1. CLI help, env validation, invalid port, EOF exit
OUT=$("$SCRIPT" help)
assert_contains "$OUT" "KEY_TYPE" "CLI help shows KEY_TYPE"
assert_contains "$OUT" "https <port> [host]" "CLI help shows https syntax"

if LEAF_DAYS=0 "$SCRIPT" help >/dev/null 2>&1; then
    fail "Invalid LEAF_DAYS=0 should be rejected"
else
    pass "Invalid LEAF_DAYS=0 rejected at startup"
fi

if DIGEST=notadigest "$SCRIPT" help >/dev/null 2>&1; then
    fail "Invalid DIGEST should be rejected"
else
    pass "Invalid DIGEST rejected at startup"
fi

if DIGEST=hex "$SCRIPT" help >/dev/null 2>&1; then
    fail "Non-digest openssl flag DIGEST=hex should be rejected"
else
    pass "Non-digest openssl flag DIGEST=hex rejected at startup"
fi

if "$SCRIPT" https 99999 >/dev/null 2>&1; then
    fail "Invalid port should be rejected"
else
    pass "Invalid port rejected"
fi

if "$SCRIPT" https :443 >/dev/null 2>&1; then
    fail "Empty host ':443' should be rejected"
else
    pass "Empty host ':443' rejected"
fi

if "$SCRIPT" https "[:::1]:443" >/dev/null 2>&1; then
    fail "Invalid bracketed IPv6 '[:::1]:443' should be rejected"
else
    pass "Invalid bracketed IPv6 '[:::1]:443' rejected"
fi

if "$SCRIPT" https "https://example.com:443" >/dev/null 2>&1; then
    fail "URL scheme in https host should be rejected"
else
    pass "URL scheme in https host rejected"
fi

if "$SCRIPT" </dev/null >/dev/null 2>&1; then
    pass "Interactive EOF exits cleanly"
else
    fail "Interactive EOF should exit 0"
fi

# Non-TTY EOF without PKI_DIR/PKI_CONF_FILE must NOT create default PKI dir on disk
FRESH_NOTTY_CONF="${TMPD}/notty_conf"
FRESH_NOTTY_DATA="${TMPD}/notty_data"
if PKI_DIR="" VLX_CONF_HOME="$FRESH_NOTTY_CONF" VLX_DATA_HOME="$FRESH_NOTTY_DATA" "$SCRIPT" </dev/null >/dev/null 2>&1; then
    if [[ ! -d "${FRESH_NOTTY_DATA}/PKI_SwissKnife" ]]; then
        pass "Non-TTY EOF without config does not pre-create default PKI_DIR"
    else
        fail "Non-TTY EOF erroneously created ${FRESH_NOTTY_DATA}/PKI_SwissKnife"
    fi
else
    fail "Non-TTY EOF without config should exit 0"
fi

# 2. Fail fast when creating leaf or intermediate with NO CA existing
OUT=$(run_pty -- 3 q)
assert_contains "$OUT" "No eligible Signing CAs found" "create_leaf_cert fails fast without CA"
assert_not_contains "$OUT" "Domain or IP" "create_leaf_cert does not prompt for domain before CA check"
OUT=$(run_pty -- 2 q)
assert_contains "$OUT" "No eligible Parent CAs found" "create_intermediate_ca fails fast without CA"
assert_not_contains "$OUT" "Common Name Intermediate" "create_intermediate_ca does not prompt for CN before CA check"

# 3. Encrypted Root CA (default AES-256 [Y/n]) with space in CN + DIGEST without leading '-'
OUT=$(run_pty "DIGEST=sha512" -- 1 "Corp Root CA" n "" rootpass rootpass rootpass q)
assert_file "certs/Corp Root CA.crt" "Encrypted Root CA created with DIGEST=sha512" "$OUT"
assert_eq "$(file_mode "private/Corp Root CA.key")" "600" "Root key mode 0600"
assert_contains "$(cat "private/Corp Root CA.key")" "ENCRYPTED PRIVATE KEY" "Root key encrypted by default"
TXT=$(openssl x509 -in "certs/Corp Root CA.crt" -noout -text)
assert_contains "$TXT" "ecdsa-with-SHA512" "DIGEST=sha512 normalized and applied"
assert_contains "$TXT" "CA:TRUE" "Root CA has CA:TRUE"

# 4. Intermediate CA with pathlen:0 signed by Corp Root CA
OUT=$(run_pty -- 2 InterZero 1 0 n n rootpass q)
assert_file "certs/InterZero.crt" "Intermediate CA (pathlen:0) created" "$OUT"
if [[ -f "config/Corp Root CA.srl" && ! -e "certs/Corp Root CA.srl" ]]; then
    pass "Serial file stored in config/"
else
    fail "Serial file location incorrect"
fi
TXT=$(openssl x509 -in certs/InterZero.crt -noout -text)
assert_contains "$TXT" "CA:TRUE, pathlen:0" "InterZero has pathlen:0"
assert_contains "$TXT" "ecdsa-with-SHA384" "Default digest is SHA-384 for EC"

# 5. pathlen:0 Intermediate excluded from signing sub-Intermediates; InterOne (pathlen:1) update auto-detects parent & excludes self
OUT=$(run_pty -- 2 c InterOne 1 1 n n rootpass q)
PARENT_SECTION="${OUT#*Select the Parent CA}"
assert_not_contains "$PARENT_SECTION" "InterZero.crt" "pathlen:0 CA excluded from signing sub-Intermediates"
assert_file "certs/InterOne.crt" "InterOne (pathlen:1) signed by eligible Corp Root CA" "$OUT"

# Update InterOne: must auto-detect Corp Root CA, keep pathlen:1 on Enter, and renew keeping key
OUT=$(run_pty -- 2 u 1 y "" k n rootpass q)
assert_contains "$OUT" "Previous Parent CA detected: Corp Root CA.crt" "Intermediate update auto-detects parent CA"
TXT=$(openssl x509 -in certs/InterOne.crt -noout -text)
assert_contains "$TXT" "CA:TRUE, pathlen:1" "Intermediate update preserves previous pathlen default"

# 6. Server cert (app.lan + wildcard + IP SAN 10.0.0.10) signed by InterZero
# CAs sorted (LC_ALL=C): 1=Corp Root CA.crt, 2=InterOne.crt, 3=InterZero.crt
OUT=$(run_pty -- 3 app.lan y a 2 10.0.0.10 d 3 n n q)
assert_file "certs/app.lan.crt" "Server cert app.lan created" "$OUT"
TXT=$(openssl x509 -in certs/app.lan.crt -noout -text)
assert_contains "$TXT" "DNS:app.lan" "Leaf DNS SAN present"
assert_contains "$TXT" "DNS:*.app.lan" "Leaf wildcard SAN present"
assert_contains "$TXT" "IP Address:10.0.0.10" "Leaf IP SAN present"
assert_not_contains "$TXT" "Key Encipherment" "ECDSA leaf omits Key Encipherment"
VOUT=$(openssl verify -CAfile "certs/Corp Root CA.crt" -untrusted certs/InterZero.crt certs/app.lan.crt 2>&1)
assert_contains "$VOUT" ": OK" "OpenSSL verify full chain"

# 7. Renewing EC leaf under KEY_TYPE=rsa still omits Key Encipherment (detects actual key type!)
OUT=$(run_pty "KEY_TYPE=rsa" -- 3 u 1 y d y k n q)
TXT=$(openssl x509 -in certs/app.lan.crt -noout -text)
assert_not_contains "$TXT" "Key Encipherment" "EC leaf renewed under KEY_TYPE=rsa keeps EC keyUsage (no Key Encipherment)"

# 8. Atomic failure on wrong CA passphrase leaves existing cert & key untouched
OUT=$(run_pty -- 3 c atomic.lan n d 1 n n rootpass q)
assert_file "certs/atomic.lan.crt" "atomic.lan created" "$OUT"
OLD_CRT_PUB=$(pub_crt certs/atomic.lan.crt)
OLD_KEY_PUB=$(pub_key private/atomic.lan.key)
OUT=$(run_pty -- 3 u 2 n d y n n n WRONGPASS q)
assert_file "certs/atomic.lan.crt" "atomic.lan cert still exists after failed update" "$OUT"
assert_eq "$(pub_crt certs/atomic.lan.crt)" "$OLD_CRT_PUB" "atomic.lan cert untouched after failed update"
assert_eq "$(pub_key private/atomic.lan.key)" "$OLD_KEY_PUB" "atomic.lan key untouched after failed update"

# 9. Leaf cannot overwrite existing CA
OUT=$(run_pty -- 3 c InterZero q)
assert_contains "$OUT" "Refusing to overwrite a CA" "Leaf blocked from overwriting CA"
assert_contains "$(openssl x509 -in certs/InterZero.crt -noout -text)" "CA:TRUE" "InterZero still CA"

# 10. Input validation: DNS SAN with $ / double wildcard, IPv4 leading zero, malformed numeric hostname
OUT=$(run_pty -- 3 c "127.0.0.01" q)
assert_contains "$OUT" "malformed IPv4" "IPv4 with leading zero rejected"
OUT=$(run_pty -- 3 c "999.999.999.999" q)
assert_contains "$OUT" "malformed IPv4" "Numeric-only invalid IPv4 rejected"
OUT=$(run_pty -- 3 c "app-fullchain" q)
assert_contains "$OUT" "reserved suffix" "Reserved -fullchain name suffix rejected"
OUT=$(run_pty -- 3 c "a.-b.lan" q)
assert_contains "$OUT" "not a valid hostname" "Per-label leading hyphen 'a.-b.lan' rejected"
OUT=$(run_pty -- 3 c "bad.lan" n a 1 'foo$bar.lan' a 1 '*.*.bad.lan' a 2 ':::bad' d 3 n n q)
assert_contains "$OUT" "not a valid DNS SAN" "Invalid DNS SANs (\$ and *.*) rejected"
assert_contains "$OUT" "not a valid IPv4 or IPv6" "Malformed IPv6 rejected in SAN prompt"
assert_file "certs/bad.lan.crt" "bad.lan still created cleanly after rejecting invalid SANs" "$OUT"

# 11. Client cert updated from option 3 preserves clientAuth EKU
OUT=$(run_pty -- 4 1 c cli-user d 3 n n q)
assert_file "certs/cli-user.crt" "mTLS Client-only cert created" "$OUT"
LEAF_LIST=()
for f in certs/*.crt; do
    bn=$(basename "$f")
    case "$bn" in
        *-fullchain.crt|"Corp Root CA.crt"|InterOne.crt|InterZero.crt) continue ;;
    esac
    LEAF_LIST+=("$bn")
done
CLI_IDX=$(index_in_list "cli-user.crt" "${LEAF_LIST[@]}")
OUT=$(run_pty -- 3 u "$CLI_IDX" y d y k n q)
EKU=$(openssl x509 -in certs/cli-user.crt -noout -ext extendedKeyUsage)
assert_contains "$EKU" "TLS Web Client Authentication" "Client EKU preserved when updated from option 3"
assert_not_contains "$EKU" "TLS Web Server Authentication" "Client cert did not gain serverAuth"

# 12. Fallback metadata from cert when .cnf is missing + SAN removal
rm -f config/app.lan.cnf
OUT=$(run_pty -- 3 u 1 n r 10.0.0.10 d y k n q)
TXT=$(openssl x509 -in certs/app.lan.crt -noout -text)
assert_contains "$TXT" "DNS:app.lan" "Fallback update kept primary DNS SAN"
assert_not_contains "$TXT" "DNS:*.app.lan" "Fallback update respected declined wildcard"
assert_not_contains "$TXT" "10.0.0.10" "SAN removal removed 10.0.0.10"

# 13. IPv6 CN supported + fallback update without .cnf does NOT duplicate IPv6 SAN!
OUT=$(run_pty -- 3 c "2001:db8::1" d 3 n n q)
assert_file "certs/2001_db8__1.crt" "IPv6 cert created with sanitized filename" "$OUT"
rm -f config/2001_db8__1.cnf
OUT=$(run_pty -- 3 u 1 d y k n q)
IP_COUNT=$(grep -c '^IP\.' config/2001_db8__1.cnf)
assert_eq "$IP_COUNT" "1" "IPv6 fallback update deduplicates expanded vs compressed IPv6 SAN" "$(cat config/2001_db8__1.cnf)"

# 14. Special characters ($ and #) in Organization escaped cleanly
OUT=$(run_pty "DEFAULT_O=Foo\$Bar #1" -- 5 1 esc.lan n d n n q)
SUBJ=$(openssl req -in csr/esc.lan.csr -noout -subject)
assert_contains "$SUBJ" 'Foo$Bar #1' "Special chars (\$ and #) in Organization preserved"

# 15. External CSR on existing leaf reuses key + Client CSR + Import signed cert + same-file guard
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

# Importing certs/esc.lan.crt onto itself must be rejected cleanly without backup
OUT=$(run_pty -- 5 4 "$ESC_IDX" "certs/esc.lan.crt" q)
assert_contains "$OUT" "Source file is already" "Import rejects same-file source cleanly"

# 16. Encrypted leaf key works smoothly in create_keystore (single key passphrase prompt!)
OUT=$(run_pty -- 3 c "encleaf.lan" n d 3 n y leafpass leafpass leafpass q)
assert_file "certs/encleaf.lan.crt" "Encrypted leaf cert created" "$OUT"

LEAF_LIST=()
for f in certs/*.crt; do
    bn=$(basename "$f")
    case "$bn" in
        *-fullchain.crt|"Corp Root CA.crt"|InterOne.crt|InterZero.crt) continue ;;
    esac
    LEAF_LIST+=("$bn")
done
ENC_IDX=$(index_in_list "encleaf.lan.crt" "${LEAF_LIST[@]}")
OUT=$(run_pty -- 6 "$ENC_IDX" y "" leafpass p12pass p12pass q)
assert_file "keystores/encleaf.lan.p12" "Keystore created smoothly for encrypted leaf key" "$OUT"
assert_eq "$(file_mode keystores)" "700" "keystores/ mode 0700"
assert_eq "$(file_mode keystores/encleaf.lan.p12)" "600" "p12 mode 0600"
assert_eq "$(grep -c 'BEGIN CERTIFICATE' certs/encleaf.lan-fullchain.crt)" "2" "Fullchain has 2 certs (Leaf + Inter, Root excluded)"
P12_OUT=$(openssl pkcs12 -in keystores/encleaf.lan.p12 -nokeys -passin pass:p12pass 2>/dev/null)
assert_eq "$(grep -c 'BEGIN CERTIFICATE' <<< "$P12_OUT")" "3" "PKCS12 embeds full 3-cert chain"

# Direct-from-Root leaf fullchain also excludes Root
ATOMIC_IDX=$(index_in_list "atomic.lan.crt" "${LEAF_LIST[@]}")
OUT=$(run_pty -- 6 "$ATOMIC_IDX" y "" p12pass p12pass q)
assert_eq "$(grep -c 'BEGIN CERTIFICATE' certs/atomic.lan-fullchain.crt)" "1" "Direct-from-Root fullchain excludes Root (1 cert)"

# 17. Root CA Renew (keep key) preserves chain validity
OUT=$(run_pty -- 1 u 1 k n rootpass q)
VOUT=$(openssl verify -CAfile "certs/Corp Root CA.crt" -untrusted certs/InterZero.crt certs/app.lan.crt 2>&1)
assert_contains "$VOUT" ": OK" "Root CA Renew (keep key) keeps existing chain valid"

# 18. Revoke & CRL (option 8) + Inventory detects REVOKED + repeat revoke handled cleanly
CANDIDATES=("${LEAF_LIST[@]}" "InterOne.crt" "InterZero.crt")
REV_IDX=$(index_in_list "app.lan.crt" "${CANDIDATES[@]}")
OUT=$(run_pty -- 8 "$REV_IDX" y q)
assert_file "certs/InterZero.crl" "CRL generated for InterZero" "$OUT"
SERIAL=$(openssl x509 -in certs/app.lan.crt -noout -serial | cut -d= -f2)
CRL_TXT=$(openssl crl -in certs/InterZero.crl -noout -text)
assert_contains "$CRL_TXT" "$SERIAL" "Revoked cert serial present in CRL"

OUT=$(run_pty -- 8 "$REV_IDX" q)
assert_contains "$OUT" "already revoked" "Duplicate revocation handled cleanly"

INV_OUT=$(run_pty -- 7 q)
assert_contains "$INV_OUT" "Corp Root CA.crt" "Inventory lists Root CA"
assert_contains "$INV_OUT" "SELF-SIGNED" "Inventory marks Root as SELF-SIGNED"
APP_LINE=$(grep "app.lan.crt" <<< "$INV_OUT" || true)
assert_contains "$APP_LINE" "REVOKED" "Inventory reports revoked cert as REVOKED (not VALID/OK)"
ENC_LINE=$(grep "encleaf.lan.crt" <<< "$INV_OUT" || true)
assert_contains "$ENC_LINE" "VALID" "Inventory reports unrevoked cert as VALID"
assert_contains "$ENC_LINE" " OK " "Inventory reports unrevoked cert chain as OK"

# 18b. Revoking Intermediate CA propagates REVOKED status to its child leaf certs!
INTER_IDX=$(index_in_list "InterZero.crt" "${CANDIDATES[@]}")
OUT=$(run_pty -- 8 "$INTER_IDX" y rootpass rootpass q)
assert_file "certs/Corp Root CA.crl" "Root CRL generated when revoking InterZero" "$OUT"
INV_OUT=$(run_pty -- 7 q)
ENC_LINE_AFTER=$(grep "encleaf.lan.crt" <<< "$INV_OUT" || true)
assert_contains "$ENC_LINE_AFTER" "REVOKED" "Revoking Intermediate CA marks child leaf cert as REVOKED"

# 19. After Root CA REKEY, strict resolve_ca_chain must NOT falsely match old certs
OUT=$(run_pty -- 1 u 1 n y n n q)
INV_OUT=$(run_pty -- 7 q)
assert_contains "$INV_OUT" "UNTRUSTED" "After Root rekey, old certs show UNTRUSTED"

# 20. RSA mode via env vars
OUT=$(run_pty "KEY_TYPE=rsa" "RSA_BITS=2048" -- 1 c RsaRoot n n q)
TXT=$(openssl x509 -in certs/RsaRoot.crt -noout -text)
assert_contains "$TXT" "rsaEncryption" "RSA mode generates RSA key"
assert_contains "$TXT" "sha256WithRSAEncryption" "RSA mode uses SHA-256"

# 21. VLX_SwissTools default workspace setup (first-run prompt + ~/.VLX_SwissTools conf + .bak on update + preserves extra keys + cancel/no-op)
VLX_TEST_CONF="${TMPD}/vlx_first_conf"
VLX_TEST_DATA="${TMPD}/vlx_first_data"
CUSTOM_PKI="${TMPD}/custom_pki_tree"
OUT=$(PKI_DIR="" run_pty "VLX_CONF_HOME=${VLX_TEST_CONF}" "VLX_DATA_HOME=${VLX_TEST_DATA}" -- "" 1 "VlxRoot" n n q)
CONF_F="${VLX_TEST_CONF}/PKI_SwissKnife/PKI_SwissKnife.conf"
assert_file "$CONF_F" "First-run creates VLX_CONF_HOME/PKI_SwissKnife/PKI_SwissKnife.conf" "$OUT"
assert_eq "$(file_mode "$CONF_F")" "600" "PKI_SwissKnife.conf mode 0600"
assert_file "${VLX_TEST_DATA}/PKI_SwissKnife/certs/VlxRoot.crt" "Cert stored in visible VLX_DATA_HOME/PKI_SwissKnife/certs/" "$OUT"

# Add a custom non-PKI_DIR setting to conf, verify option 10 preserves it across PKI_DIR update
echo "DEFAULT_O='PreservedOrg'" >> "$CONF_F"
OUT=$(PKI_DIR="" run_pty "VLX_CONF_HOME=${VLX_TEST_CONF}" "VLX_DATA_HOME=${VLX_TEST_DATA}" -- 10 "$CUSTOM_PKI" q)
assert_file "${CONF_F}.bak" "Changing PKI Directory backs up previous config to .conf.bak" "$OUT"
assert_eq "$(file_mode "${CONF_F}.bak")" "600" "PKI_SwissKnife.conf.bak mode 0600"
assert_contains "$(cat "$CONF_F")" "$CUSTOM_PKI" "PKI_SwissKnife.conf updated to custom PKI_DIR"
assert_contains "$(cat "$CONF_F")" "DEFAULT_O='PreservedOrg'" "Option 10 preserves non-PKI_DIR settings in conf"

# Option 10: 'q' cancels cleanly (does not create ./q), and Enter on same dir makes no changes
OUT=$(PKI_DIR="" run_pty "VLX_CONF_HOME=${VLX_TEST_CONF}" "VLX_DATA_HOME=${VLX_TEST_DATA}" -- 10 q 10 "" q)
assert_contains "$OUT" "Operation cancelled." "Option 10 supports 'q' cancel"
assert_contains "$OUT" "No changes made." "Option 10 Enter on unchanged dir does not rewrite conf"
assert_contains "$OUT" "Workspace: ${CUSTOM_PKI}" "Subsequent run automatically loads updated PKI_DIR from conf"
if [[ -d "${TMPD}/q" || -d "${CUSTOM_PKI}/q" ]]; then
    fail "Cancelling option 10 with 'q' created a 'q' directory!"
else
    pass "Cancelling option 10 with 'q' created no directory"
fi

# 22. check_conf_security is fail-closed on 0666 and symlinked PKI_CONF_FILE
chmod 666 "$CONF_F"
if PKI_CONF_FILE="$CONF_F" "$SCRIPT" help >/dev/null 2>&1; then
    fail "World-writable PKI_CONF_FILE (0666) MUST be refused"
else
    pass "World-writable PKI_CONF_FILE (0666) refused fail-closed"
fi
chmod 600 "$CONF_F"

ln -s "$CONF_F" "${TMPD}/linked.conf"
if PKI_CONF_FILE="${TMPD}/linked.conf" "$SCRIPT" help >/dev/null 2>&1; then
    fail "Symlinked PKI_CONF_FILE MUST be refused"
else
    pass "Symlinked PKI_CONF_FILE refused fail-closed"
fi

# 23. Relative PKI_CONF_FILE works cleanly
REL_CONF_OUT=$(cd "$TMPD" && PKI_CONF_FILE="vlx_first_conf/PKI_SwissKnife/PKI_SwissKnife.conf" "$SCRIPT" help)
assert_contains "$REL_CONF_OUT" "PreservedOrg" "Relative PKI_CONF_FILE resolves against CALLER_PWD and loads config"

# 24. Read-only conf directory causes save_pki_config to report failure cleanly (no masked exit code)
RO_CONF_DIR="${TMPD}/ro_conf_dir"
mkdir -p "$RO_CONF_DIR"
chmod 500 "$RO_CONF_DIR"
OUT=$(PKI_DIR="" run_pty "PKI_CONF_FILE=${RO_CONF_DIR}/PKI_SwissKnife.conf" "VLX_DATA_HOME=${VLX_TEST_DATA}" -- "" q)
chmod 700 "$RO_CONF_DIR"
assert_contains "$OUT" "Failed to save configuration" "save_pki_config reports error cleanly on read-only conf dir"

echo ""
echo "ALL ${PASSED} ASSERTIONS PASSED!"
