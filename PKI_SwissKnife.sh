#!/usr/bin/env bash

# PKI SwissKnife - OpenSSL PKI Automation Toolset
#
# Usage:
#   ./PKI_SwissKnife.sh [option]
#   ./PKI_SwissKnife.sh (interactive mode)

set -uo pipefail

# --- Configuration and Constants ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

KEY_PARAM=(-algorithm EC -pkeyopt ec_paramgen_curve:secp384r1)
DIGEST="-sha384"
ROOT_DAYS="${ROOT_DAYS:-3650}"
INTER_DAYS="${INTER_DAYS:-1825}"
LEAF_DAYS="${LEAF_DAYS:-397}"
DEFAULT_C="${DEFAULT_C:-IT}"
DEFAULT_O="${DEFAULT_O:-MyOrganization}"

# Global state populated by helper functions
CONF_C=""
CONF_O=""
SAN_BLOCK=""
PARSE_C=""
PARSE_O=""
PARSE_CN=""
PARSE_DNS_LIST=()
PARSE_IP_LIST=()

# --- Dependency & Validation Helpers ---

function check_dependencies {
    if ! command -v openssl >/dev/null 2>&1; then
        echo "[ERR]: 'openssl' is required but was not found in PATH." >&2
        exit 1
    fi
}

function validate_name {
    local name="$1"
    if [[ -z "$name" ]]; then
        echo "[ERR]: Name cannot be empty." >&2
        return 1
    fi
    if [[ "$name" == *"/"* || "$name" == *"\\"* || "$name" == *".."* ]]; then
        echo "[ERR]: Name cannot contain '/', '\\', or '..'." >&2
        return 1
    fi
    if [[ "$name" == *"*"* ]]; then
        echo "[ERR]: Do not include '*' in the base name. Enter the base domain (e.g. app.lan) and enable wildcard SAN when prompted." >&2
        return 1
    fi
    if [[ "$name" == .* || "$name" == -* ]]; then
        echo "[ERR]: Name cannot start with '.' or '-'." >&2
        return 1
    fi
    if [[ ! "$name" =~ ^[A-Za-z0-9._\ -]+$ ]]; then
        echo "[ERR]: Name contains unsupported characters. Allowed: letters, digits, '.', '_', '-', space." >&2
        return 1
    fi
    return 0
}

function is_ipv4 {
    local ip="$1"
    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        return 1
    fi
    local IFS='.'
    local octets
    read -ra octets <<< "$ip"
    local o
    for o in "${octets[@]}"; do
        if (( 10#$o > 255 )); then
            return 1
        fi
    done
    return 0
}

function is_ipv6 {
    local ip="$1"
    [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ ]]
}

function is_ip {
    is_ipv4 "$1" || is_ipv6 "$1"
}

function is_valid_port {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

function array_contains {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        if [[ "$item" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

function parse_openssl_date_epoch {
    local date_str="$1"
    local epoch=""

    # GNU date (Linux)
    if epoch=$(date -d "$date_str" +%s 2>/dev/null); then
        echo "$epoch"
        return 0
    fi

    # BSD date (macOS) - OpenSSL format: "Dec  3 22:34:49 2026 GMT"
    local normalized
    normalized=$(echo "$date_str" | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')
    if epoch=$(LC_ALL=C date -j -u -f "%b %e %T %Y %Z" "$normalized" +%s 2>/dev/null); then
        echo "$epoch"
        return 0
    fi

    return 1
}

function backup_existing_files {
    local ts
    ts=$(date +%Y%m%d_%H%M%S)
    local f
    for f in "$@"; do
        if [[ -f "$f" ]]; then
            cp -p "$f" "${f}.bak.${ts}"
            echo "Backed up: $f -> ${f}.bak.${ts}"
        fi
    done
}

# --- CLI Utility Functions ---

function show_help {
    echo "Usage: $0 [option]"
    echo ""
    echo "Options:"
    echo "  update                 Update the toolset from Git (git pull)"
    echo "  https <port> [host]    Check TLS certificate validity on <host>:<port> (default host: localhost)"
    echo "  help, -h, --help       Show this help message"
    echo ""
    echo "Environment overrides:"
    echo "  DEFAULT_C              Default Country (current: $DEFAULT_C)"
    echo "  DEFAULT_O              Default Organization (current: $DEFAULT_O)"
    echo "  ROOT_DAYS              Root CA validity in days (current: $ROOT_DAYS)"
    echo "  INTER_DAYS             Intermediate CA validity in days (current: $INTER_DAYS)"
    echo "  LEAF_DAYS              Leaf certificate validity in days (current: $LEAF_DAYS)"
    echo ""
    echo "Run without arguments for Interactive Mode."
}

function check_cert {
    local port="${1:-}"
    local host="${2:-localhost}"

    # Support host:port syntax as first argument
    if [[ "$port" == *:* ]]; then
        host="${port%:*}"
        port="${port##*:}"
    fi

    if [[ -z "$port" ]] || ! is_valid_port "$port"; then
        echo "[ERR]: A valid port number (1-65535) is required."
        echo "Usage: $0 https <port> [host]"
        return 1
    fi

    echo "Checking certificate on ${host}:${port}..."

    local cert_pem
    cert_pem=$(openssl s_client -connect "${host}:${port}" -servername "$host" -showcerts </dev/null 2>/dev/null | openssl x509 2>/dev/null)

    if [[ -z "$cert_pem" ]]; then
        echo "[ERR]: Could not retrieve certificate from ${host}:${port}"
        return 1
    fi

    local exp_date
    exp_date=$(printf '%s\n' "$cert_pem" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)

    if [[ -z "$exp_date" ]]; then
        echo "[ERR]: Could not parse certificate expiration date."
        return 1
    fi

    local exp_epoch now_epoch
    if exp_epoch=$(parse_openssl_date_epoch "$exp_date"); then
        now_epoch=$(date +%s)
        local diff_s=$(( exp_epoch - now_epoch ))

        if (( diff_s > 0 )); then
            local days_left=$(( diff_s / 86400 ))
            local hours_left=$(( (diff_s % 86400) / 3600 ))
            echo "Certificate is valid (expires: $exp_date)."
            if (( days_left == 0 )); then
                echo "[WARN]: The certificate expires in less than 1 day (${hours_left}h remaining)."
            elif (( days_left < 30 )); then
                echo "[WARN]: The certificate is about to expire (${days_left} days remaining)."
            else
                echo "Days until expiration: $days_left"
            fi
        else
            echo "[ERR]: The certificate is expired (expired: $exp_date)."
            return 1
        fi
    else
        # Fallback using OpenSSL's built-in -checkend (works on all platforms)
        if ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend 0 >/dev/null 2>&1; then
            echo "[ERR]: The certificate is expired (expired: $exp_date)."
            return 1
        elif ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
            echo "Certificate is valid (expires: $exp_date)."
            echo "[WARN]: The certificate expires in less than 30 days."
        else
            echo "Certificate is valid (expires: $exp_date)."
        fi
    fi
}

function update_repo {
    local from_menu="${1:-false}"

    if ! command -v git >/dev/null 2>&1; then
        echo "[ERR]: 'git' is required to update the toolset." >&2
        return 1
    fi

    if ! git -C "$SCRIPT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        echo "[ERR]: $SCRIPT_DIR is not a Git repository." >&2
        return 1
    fi

    echo "Updating repository in $SCRIPT_DIR..."
    if git -C "$SCRIPT_DIR" pull --ff-only; then
        if [[ "$from_menu" == "true" ]]; then
            echo "Update complete. Exiting so the updated script can be reloaded cleanly."
            exit 0
        fi
    else
        echo "[ERR]: Failed to update repository." >&2
        return 1
    fi
}

# --- PKI Helper Functions ---

function ensure_dirs {
    mkdir -p certs private csr config
    chmod 700 private
}

function ask_subject_details {
    local def_c="${1:-$DEFAULT_C}"
    local def_o="${2:-$DEFAULT_O}"
    local yn="" user_c="" user_o=""

    echo "Default Subject: C=$def_c, O=$def_o"
    read -r -p "Customize Subject? [y/N]: " yn || return 1
    if [[ "$yn" =~ ^[Yy] ]]; then
        read -r -p "Country (C, 2-letter code) [$def_c]: " user_c || return 1
        read -r -p "Organization (O) [$def_o]: " user_o || return 1
        CONF_C="${user_c:-$def_c}"
        CONF_O="${user_o:-$def_o}"
    else
        CONF_C="$def_c"
        CONF_O="$def_o"
    fi
}

function collect_sans {
    local cn="$1"
    local mode="${2:-server}" # server, client, mtls, csr
    local dns_list=()
    local ip_list=()
    local d ip

    if [[ "$mode" != "client" ]]; then
        if is_ip "$cn"; then
            ip_list+=("$cn")
        else
            dns_list+=("$cn")
            local default_wc="N"
            if array_contains "*.$cn" "${PARSE_DNS_LIST[@]+${PARSE_DNS_LIST[@]}}"; then
                default_wc="Y"
            fi
            local wc_yn=""
            if [[ "$default_wc" == "Y" ]]; then
                read -r -p "Include wildcard SAN (*.$cn)? [Y/n]: " wc_yn || return 1
                if [[ ! "$wc_yn" =~ ^[Nn] ]]; then
                    dns_list+=("*.$cn")
                fi
            else
                read -r -p "Include wildcard SAN (*.$cn)? [y/N]: " wc_yn || return 1
                if [[ "$wc_yn" =~ ^[Yy] ]]; then
                    dns_list+=("*.$cn")
                fi
            fi
        fi
    fi

    # Add preloaded extra SANs (from parse_config, avoiding duplicates)
    for d in "${PARSE_DNS_LIST[@]+${PARSE_DNS_LIST[@]}}"; do
        if [[ -n "$d" && "$d" != "$PARSE_CN" && "$d" != "*.$PARSE_CN" ]]; then
            if ! array_contains "$d" "${dns_list[@]+${dns_list[@]}}"; then
                dns_list+=("$d")
            fi
        fi
    done

    for ip in "${PARSE_IP_LIST[@]+${PARSE_IP_LIST[@]}}"; do
        if [[ -n "$ip" ]]; then
            if ! array_contains "$ip" "${ip_list[@]+${ip_list[@]}}"; then
                ip_list+=("$ip")
            fi
        fi
    done

    local add_san="" stype="" val=""
    while true; do
        echo "Current SANs:"
        if (( ${#dns_list[@]} > 0 )); then
            echo "  DNS: ${dns_list[*]}"
        else
            echo "  DNS: (none)"
        fi
        if (( ${#ip_list[@]} > 0 )); then
            echo "  IP:  ${ip_list[*]}"
        else
            echo "  IP:  (none)"
        fi
        read -r -p "Add another Subject Alternative Name (SAN)? [y/N]: " add_san || break
        if [[ ! "$add_san" =~ ^[Yy] ]]; then
            break
        fi

        echo "Type: 1) DNS  2) IP"
        read -r -p "Select type: " stype || break
        if [[ "$stype" == "1" ]]; then
            read -r -p "Enter DNS name: " val || break
            if [[ -n "$val" ]]; then
                if is_ip "$val"; then
                    echo "[WARN]: '$val' looks like an IP address; adding as IP SAN instead."
                    if ! array_contains "$val" "${ip_list[@]+${ip_list[@]}}"; then
                        ip_list+=("$val")
                    fi
                elif ! array_contains "$val" "${dns_list[@]+${dns_list[@]}}"; then
                    dns_list+=("$val")
                else
                    echo "Already present: $val"
                fi
            fi
        elif [[ "$stype" == "2" ]]; then
            read -r -p "Enter IP address: " val || break
            if [[ -n "$val" ]]; then
                if ! is_ip "$val"; then
                    echo "[ERR]: '$val' is not a valid IPv4 or IPv6 address."
                elif ! array_contains "$val" "${ip_list[@]+${ip_list[@]}}"; then
                    ip_list+=("$val")
                else
                    echo "Already present: $val"
                fi
            fi
        else
            echo "Invalid type."
        fi
    done

    # Build [ alt_names ] block only if at least one SAN exists
    SAN_BLOCK=""
    if (( ${#dns_list[@]} > 0 || ${#ip_list[@]} > 0 )); then
        SAN_BLOCK=$'[ alt_names ]'
        local i=1
        for d in "${dns_list[@]+${dns_list[@]}}"; do
            SAN_BLOCK+=$'\n'"DNS.$i = $d"
            ((i++))
        done

        local j=1
        for ip in "${ip_list[@]+${ip_list[@]}}"; do
            SAN_BLOCK+=$'\n'"IP.$j = $ip"
            ((j++))
        done
    fi
}

function generate_cnf {
    local type="$1"      # root, inter, server, client, mtls, csr
    local cn="$2"
    local san_block="$3"
    local c_val="$4"
    local o_val="$5"
    local pathlen="${6:-0}" # only used for 'inter' ("none" for unlimited)

    mkdir -p config
    local cnf_path="config/${cn}.cnf"

    local san_line=""
    if [[ -n "$san_block" ]]; then
        san_line="subjectAltName = @alt_names"
    fi

    local req_ext_line=""
    if [[ "$type" == "csr" ]]; then
        req_ext_line="req_extensions = req_ext"
    fi

    {
        cat <<EOF
[req]
distinguished_name = req_distinguished_name
prompt = no
${req_ext_line}

[req_distinguished_name]
C = ${c_val}
O = ${o_val}
CN = ${cn}
EOF

        case "$type" in
            root)
                cat <<EOF

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF
                ;;
            inter)
                local bc="critical, CA:true"
                if [[ "$pathlen" != "none" && -n "$pathlen" ]]; then
                    bc="critical, CA:true, pathlen:${pathlen}"
                fi
                cat <<EOF

[v3_inter]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = ${bc}
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF
                ;;
            server)
                cat <<EOF

[v3_srv]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
${san_line}
EOF
                ;;
            client)
                cat <<EOF

[v3_client]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
${san_line}
EOF
                ;;
            mtls)
                cat <<EOF

[v3_mtls]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
${san_line}
EOF
                ;;
            csr)
                cat <<EOF

[req_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
${san_line}
EOF
                ;;
        esac

        if [[ -n "$san_block" ]]; then
            echo ""
            echo "$san_block"
        fi
    } > "$cnf_path"
}

# Check if user wants to password-protect the private key
# $1: default ("y" for CAs, "n" for leaf certs/CSRs)
function get_enc_opt {
    local default="${1:-n}"
    local yn=""

    echo "" >&2
    echo "Do you want to password-protect the private key (AES-256)?" >&2
    if [[ "$default" == "y" ]]; then
        read -r -p "Enable password protection? [Y/n]: " yn || return 1
        case "$yn" in
            [Nn]* ) echo "" ;;
            * ) echo "-aes256" ;;
        esac
    else
        read -r -p "Enable password protection? [y/N]: " yn || return 1
        case "$yn" in
            [Yy]* ) echo "-aes256" ;;
            * ) echo "" ;;
        esac
    fi
}

function get_cert_dn_field {
    local cert_file="$1"
    local field="$2" # subject or issuer
    openssl x509 -in "$cert_file" -noout -"$field" -nameopt RFC2253 2>/dev/null | sed "s/^${field}=//"
}

# List CAs in certs/ directory
# $1: "root", "inter", or "all"
function list_cas {
    local type="$1"
    if [[ ! -d "certs" ]]; then return; fi

    shopt -s nullglob
    local crt_files=(certs/*.crt)
    shopt -u nullglob

    local f cert_text
    for f in "${crt_files[@]+${crt_files[@]}}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        cert_text=$(openssl x509 -in "$f" -noout -text 2>/dev/null) || continue

        if grep -q "CA:TRUE" <<< "$cert_text"; then
            local subj iss
            subj=$(get_cert_dn_field "$f" subject)
            iss=$(get_cert_dn_field "$f" issuer)

            local is_root=false
            if [[ -n "$subj" && "$subj" == "$iss" ]]; then
                is_root=true
            fi

            if [[ "$type" == "root" && "$is_root" == true ]]; then
                basename "$f"
            elif [[ "$type" == "inter" && "$is_root" == false ]]; then
                basename "$f"
            elif [[ "$type" == "all" ]]; then
                basename "$f"
            fi
        fi
    done
}

# List Leaf Certs (valid certs that are NOT CAs and NOT fullchain bundles)
function list_leafs {
    if [[ ! -d "certs" ]]; then return; fi

    shopt -s nullglob
    local crt_files=(certs/*.crt)
    shopt -u nullglob

    local f cert_text
    for f in "${crt_files[@]+${crt_files[@]}}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        cert_text=$(openssl x509 -in "$f" -noout -text 2>/dev/null) || continue

        if ! grep -q "CA:TRUE" <<< "$cert_text"; then
            basename "$f"
        fi
    done
}

# Select a CA from the list; echoes filename to stdout
function select_ca {
    local type="$1"
    local prompt="$2"

    local options=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done < <(list_cas "$type")

    if (( ${#options[@]} == 0 )); then
        echo "[ERR]: No CAs found of type '$type'." >&2
        return 1
    fi

    echo "$prompt" >&2
    local opt
    PS3="Select CA: "
    select opt in "${options[@]}"; do
        if [[ -n "$opt" ]]; then
            echo "$opt"
            return 0
        else
            echo "Invalid selection." >&2
        fi
    done
    return 1
}

# Select a Leaf certificate from the list; echoes filename to stdout
function select_leaf {
    local prompt="$1"

    local options=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done < <(list_leafs)

    if (( ${#options[@]} == 0 )); then
        echo "[ERR]: No leaf certificates found in certs/." >&2
        return 1
    fi

    echo "$prompt" >&2
    local opt
    PS3="Select Certificate: "
    select opt in "${options[@]}"; do
        if [[ -n "$opt" ]]; then
            echo "$opt"
            return 0
        else
            echo "Invalid selection." >&2
        fi
    done
    return 1
}

function reset_parsed_config {
    PARSE_C=""
    PARSE_O=""
    PARSE_CN=""
    PARSE_DNS_LIST=()
    PARSE_IP_LIST=()
}

function parse_config {
    local cnf_file="$1"
    reset_parsed_config

    if [[ ! -f "$cnf_file" ]]; then
        echo "[ERR]: Config file '$cnf_file' not found." >&2
        return 1
    fi

    local section="" line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip leading/trailing whitespace
        line=$(echo "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
        [[ -z "$line" || "$line" == \#* ]] && continue

        if [[ "$line" =~ ^\[[[:space:]]*([^][:space:]]+)[[:space:]]*\]$ ]]; then
            section="${BASH_REMATCH[1]}"
            continue
        fi

        if [[ "$line" == *"="* ]]; then
            key=$(echo "${line%%=*}" | sed -E 's/[[:space:]]+$//')
            val=$(echo "${line#*=}" | sed -E 's/^[[:space:]]+//')

            if [[ "$section" == "req_distinguished_name" ]]; then
                case "$key" in
                    C)  PARSE_C="$val" ;;
                    O)  PARSE_O="$val" ;;
                    CN) PARSE_CN="$val" ;;
                esac
            elif [[ "$section" == "alt_names" ]]; then
                if [[ "$key" == DNS.* && -n "$val" ]]; then
                    PARSE_DNS_LIST+=("$val")
                elif [[ "$key" == IP.* && -n "$val" ]]; then
                    PARSE_IP_LIST+=("$val")
                fi
            fi
        fi
    done < "$cnf_file"

    return 0
}

# Resolve issuer chain for a given certificate by matching Subject/Issuer DNs and verifying signatures.
# Outputs CA filenames (from certs/) ordered from immediate issuer up to Root CA (one per line).
function resolve_ca_chain {
    local current_cert="$1"
    local visited=()
    local max_depth=10
    local depth=0

    while (( depth < max_depth )); do
        local curr_subj curr_iss
        curr_subj=$(get_cert_dn_field "$current_cert" subject)
        curr_iss=$(get_cert_dn_field "$current_cert" issuer)

        # Stop if self-signed or unreadable
        if [[ -z "$curr_iss" || "$curr_subj" == "$curr_iss" ]]; then
            break
        fi

        local found_ca=""
        local ca_file ca_subj
        while IFS= read -r ca_file; do
            [[ -z "$ca_file" ]] && continue
            if array_contains "$ca_file" "${visited[@]+${visited[@]}}"; then
                continue
            fi
            ca_subj=$(get_cert_dn_field "certs/${ca_file}" subject)
            if [[ "$ca_subj" == "$curr_iss" ]]; then
                # Prefer a CA whose key actually signed current_cert (handles duplicate DNs)
                if openssl verify -no_check_time -partial_chain -trusted "certs/${ca_file}" "$current_cert" >/dev/null 2>&1; then
                    found_ca="$ca_file"
                    break
                elif [[ -z "$found_ca" ]]; then
                    found_ca="$ca_file"
                fi
            fi
        done < <(list_cas all)

        if [[ -z "$found_ca" ]]; then
            break
        fi

        echo "$found_ca"
        visited+=("$found_ca")
        current_cert="certs/${found_ca}"
        ((depth++))
    done
}

# --- Core PKI Logic ---

function create_root_ca {
    ensure_dirs

    local roots=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && roots+=("$line")
    done < <(list_cas root)

    local cn="" is_update=false
    if (( ${#roots[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Root CAs found:"
        local i=1 r
        for r in "${roots[@]}"; do
            echo " $i) $r"
            ((i++))
        done
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate a NEW Root CA, (u)pdate/overwrite an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Root CA to update: "
                select r in "${roots[@]}"; do
                    if [[ -n "$r" ]]; then
                        cn="${r%.crt}"
                        break
                    else
                        echo "Invalid selection."
                    fi
                done
                ;;
            [Cc])
                read -r -p "Common Name (e.g. RootCA): " cn || return
                ;;
            *)
                echo "Operation cancelled."
                return
                ;;
        esac
    else
        read -r -p "Common Name (e.g. RootCA): " cn || return
    fi

    if [[ -z "$cn" ]]; then echo "Operation cancelled."; return; fi
    validate_name "$cn" || return

    if [[ "$is_update" == true || -f "certs/${cn}.crt" || -f "private/${cn}.key" ]]; then
        echo "[WARN]: Overwriting Root CA '${cn}' generates a new keypair and INVALIDATES all certificates signed by the previous Root CA."
        local confirm=""
        read -r -p "Proceed and back up existing files? [y/N]: " confirm || return
        if [[ ! "$confirm" =~ ^[Yy] ]]; then
            echo "Operation cancelled."
            return
        fi
        backup_existing_files "certs/${cn}.crt" "private/${cn}.key" "config/${cn}.cnf"
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == true && -f "config/${cn}.cnf" ]]; then
        if parse_config "config/${cn}.cnf"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        fi
    fi

    ask_subject_details "$def_c" "$def_o" || return
    local enc
    enc=$(get_enc_opt "y") || return

    generate_cnf root "$cn" "" "$CONF_C" "$CONF_O"

    echo "Generating Root CA private key..."
    local enc_args=()
    [[ -n "$enc" ]] && enc_args+=("$enc")
    if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "private/${cn}.key" "${enc_args[@]+${enc_args[@]}}" ); then
        echo "[ERR]: Failed to generate private key." >&2
        rm -f "private/${cn}.key"
        return 1
    fi

    echo "Generating self-signed Root CA certificate (${ROOT_DAYS} days, ${DIGEST#-})..."
    if ! openssl req -x509 -new "$DIGEST" \
        -key "private/${cn}.key" \
        -config "config/${cn}.cnf" \
        -extensions v3_ca \
        -days "$ROOT_DAYS" \
        -out "certs/${cn}.crt"; then
        echo "[ERR]: Failed to generate Root CA certificate." >&2
        rm -f "certs/${cn}.crt"
        return 1
    fi

    echo "Root CA created: certs/${cn}.crt"
}

function create_intermediate_ca {
    ensure_dirs

    local all_cas=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && all_cas+=("$line")
    done < <(list_cas all)

    if (( ${#all_cas[@]} == 0 )); then
        echo "[ERR]: No Root or Intermediate CAs found. Please create a Root CA first."
        return 1
    fi

    local inters=()
    while IFS= read -r line; do
        [[ -n "$line" ]] && inters+=("$line")
    done < <(list_cas inter)

    local cn="" is_update=false
    if (( ${#inters[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Intermediate CAs found:"
        local i=1 r
        for r in "${inters[@]}"; do
            echo " $i) $r"
            ((i++))
        done
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate a NEW Intermediate CA, (u)pdate/overwrite an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Intermediate CA to update: "
                select r in "${inters[@]}"; do
                    if [[ -n "$r" ]]; then
                        cn="${r%.crt}"
                        break
                    else
                        echo "Invalid selection."
                    fi
                done
                ;;
            [Cc])
                read -r -p "Common Name Intermediate (e.g. InterCA): " cn || return
                ;;
            *)
                echo "Operation cancelled."
                return
                ;;
        esac
    else
        read -r -p "Common Name Intermediate (e.g. InterCA): " cn || return
    fi

    if [[ -z "$cn" ]]; then echo "Operation cancelled."; return; fi
    validate_name "$cn" || return

    # Select Signing CA (Parent)
    echo "------------------------------------------------"
    local parent_crt
    parent_crt=$(select_ca all "Select the Parent CA (Root or Intermediate) to sign this Intermediate CA:") || return

    local parent_name="${parent_crt%.crt}"
    if [[ "$parent_name" == "$cn" ]]; then
        echo "[ERR]: An Intermediate CA cannot be signed by itself." >&2
        return 1
    fi

    local parent_key="private/${parent_name}.key"
    if [[ ! -f "$parent_key" ]]; then
        echo "[ERR]: Private key for '$parent_name' not found at '$parent_key'." >&2
        return 1
    fi

    if [[ "$is_update" == true || -f "certs/${cn}.crt" || -f "private/${cn}.key" ]]; then
        echo "[WARN]: Overwriting Intermediate CA '${cn}' generates a new keypair and INVALIDATES all certificates signed by the previous Intermediate CA."
        local confirm=""
        read -r -p "Proceed and back up existing files? [y/N]: " confirm || return
        if [[ ! "$confirm" =~ ^[Yy] ]]; then
            echo "Operation cancelled."
            return
        fi
        backup_existing_files "certs/${cn}.crt" "private/${cn}.key" "csr/${cn}.csr" "config/${cn}.cnf"
    fi

    local pathlen=""
    read -r -p "Path length constraint (0 = leaf certs only, 'none' = unlimited) [0]: " pathlen || return
    pathlen="${pathlen:-0}"
    if [[ "$pathlen" != "none" && ! "$pathlen" =~ ^[0-9]+$ ]]; then
        echo "[ERR]: Invalid pathlen value '$pathlen'. Use a non-negative integer or 'none'." >&2
        return 1
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == true && -f "config/${cn}.cnf" ]]; then
        if parse_config "config/${cn}.cnf"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        fi
    fi

    ask_subject_details "$def_c" "$def_o" || return
    local enc
    enc=$(get_enc_opt "y") || return

    generate_cnf inter "$cn" "" "$CONF_C" "$CONF_O" "$pathlen"

    echo "Generating Intermediate CA private key..."
    local enc_args=()
    [[ -n "$enc" ]] && enc_args+=("$enc")
    if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "private/${cn}.key" "${enc_args[@]+${enc_args[@]}}" ); then
        echo "[ERR]: Failed to generate private key." >&2
        rm -f "private/${cn}.key"
        return 1
    fi

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "private/${cn}.key" \
        -config "config/${cn}.cnf" \
        -out "csr/${cn}.csr"; then
        echo "[ERR]: Failed to generate CSR." >&2
        rm -f "csr/${cn}.csr"
        return 1
    fi

    echo "Signing Intermediate CA (${INTER_DAYS} days, ${DIGEST#-})..."
    if ! openssl x509 -req "$DIGEST" \
        -in "csr/${cn}.csr" \
        -CA "certs/${parent_crt}" \
        -CAkey "$parent_key" \
        -CAserial "config/${parent_name}.srl" -CAcreateserial \
        -extfile "config/${cn}.cnf" \
        -extensions v3_inter \
        -days "$INTER_DAYS" \
        -out "certs/${cn}.crt"; then
        echo "[ERR]: Failed to sign Intermediate CA." >&2
        rm -f "certs/${cn}.crt"
        return 1
    fi

    echo "Intermediate CA created and signed: certs/${cn}.crt"
}

function create_leaf_cert {
    local mode="${1:-server}" # server, client, mtls
    local ext="v3_srv"
    case "$mode" in
        server) ext="v3_srv" ;;
        client) ext="v3_client" ;;
        mtls)   ext="v3_mtls" ;;
        *)
            echo "[ERR]: Unknown certificate mode '$mode'." >&2
            return 1
            ;;
    esac

    ensure_dirs
    reset_parsed_config

    local all_cas=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && all_cas+=("$line")
    done < <(list_cas all)

    if (( ${#all_cas[@]} == 0 )); then
        echo "[ERR]: No CAs found. Please create a CA first."
        return 1
    fi

    local leafs=()
    while IFS= read -r line; do
        [[ -n "$line" ]] && leafs+=("$line")
    done < <(list_leafs)

    local domain="" use_c="" use_o="" is_update=false
    local prompt_label="Domain or IP (e.g. app.lan)"
    if [[ "$mode" == "client" ]]; then
        prompt_label="Client Common Name (e.g. alice or service-client)"
    fi

    if (( ${#leafs[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Leaf Certificates found:"
        local i=1 l
        for l in "${leafs[@]}"; do
            echo " $i) $l"
            ((i++))
        done
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate NEW, (u)pdate existing, (r)euse config, or (q)uit? [c/u/r/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Certificate to update: "
                select l in "${leafs[@]}"; do
                    if [[ -n "$l" ]]; then
                        domain="${l%.crt}"
                        if [[ -f "config/${domain}.cnf" ]]; then
                            parse_config "config/${domain}.cnf"
                            use_c="$PARSE_C"
                            use_o="$PARSE_O"
                        fi
                        break
                    else
                        echo "Invalid selection."
                    fi
                done
                ;;
            [Rr])
                PS3="Select Certificate to reuse config from: "
                select l in "${leafs[@]}"; do
                    if [[ -n "$l" ]]; then
                        local base_cert="${l%.crt}"
                        parse_config "config/${base_cert}.cnf" || return
                        use_c="$PARSE_C"
                        use_o="$PARSE_O"
                        read -r -p "${prompt_label}: " domain || return
                        break
                    else
                        echo "Invalid selection."
                    fi
                done
                ;;
            [Cc])
                read -r -p "${prompt_label}: " domain || return
                ;;
            *)
                echo "Operation cancelled."
                return
                ;;
        esac
    else
        read -r -p "${prompt_label}: " domain || return
    fi

    if [[ -z "$domain" ]]; then echo "Operation cancelled."; return; fi
    validate_name "$domain" || return

    collect_sans "$domain" "$mode" || return

    # Select Signing CA
    echo "------------------------------------------------"
    local parent_crt
    parent_crt=$(select_ca all "Select the Signing CA (Root or Intermediate):") || return

    local parent_name="${parent_crt%.crt}"
    local parent_key="private/${parent_name}.key"

    if [[ ! -f "$parent_key" ]]; then
        echo "[ERR]: Private key for '$parent_name' not found at '$parent_key'." >&2
        return 1
    fi

    if [[ "$is_update" == true || -f "certs/${domain}.crt" || -f "private/${domain}.key" ]]; then
        backup_existing_files "certs/${domain}.crt" "private/${domain}.key" "csr/${domain}.csr" "config/${domain}.cnf"
    fi

    ask_subject_details "${use_c:-$DEFAULT_C}" "${use_o:-$DEFAULT_O}" || return
    local enc
    enc=$(get_enc_opt "n") || return

    generate_cnf "$mode" "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O"

    echo "Generating private key..."
    local enc_args=()
    [[ -n "$enc" ]] && enc_args+=("$enc")
    if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "private/${domain}.key" "${enc_args[@]+${enc_args[@]}}" ); then
        echo "[ERR]: Failed to generate private key." >&2
        rm -f "private/${domain}.key"
        return 1
    fi

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "private/${domain}.key" \
        -config "config/${domain}.cnf" \
        -out "csr/${domain}.csr"; then
        echo "[ERR]: Failed to generate CSR." >&2
        rm -f "csr/${domain}.csr"
        return 1
    fi

    echo "Signing certificate (${LEAF_DAYS} days, ${DIGEST#-})..."
    if ! openssl x509 -req "$DIGEST" \
        -in "csr/${domain}.csr" \
        -CA "certs/${parent_crt}" \
        -CAkey "$parent_key" \
        -CAserial "config/${parent_name}.srl" -CAcreateserial \
        -extfile "config/${domain}.cnf" \
        -extensions "$ext" \
        -days "$LEAF_DAYS" \
        -out "certs/${domain}.crt"; then
        echo "[ERR]: Failed to sign certificate." >&2
        rm -f "certs/${domain}.crt"
        return 1
    fi

    echo "Certificate generated: certs/${domain}.crt"
}

function create_mtls_menu {
    echo "------------------------------------------------"
    echo "Select mTLS certificate type:"
    echo " 1) Client-only certificate (EKU: clientAuth)"
    echo " 2) Dual-purpose Server + Client certificate (EKU: serverAuth, clientAuth)"
    echo "------------------------------------------------"
    local choice=""
    read -r -p "Select option [1/2]: " choice || return
    case "$choice" in
        1) create_leaf_cert client ;;
        2) create_leaf_cert mtls ;;
        *) echo "Operation cancelled." ;;
    esac
}

function create_csr_external {
    ensure_dirs
    reset_parsed_config

    local domain=""
    read -r -p "Domain or IP (e.g. app.lan): " domain || return
    if [[ -z "$domain" ]]; then echo "Operation cancelled."; return; fi
    validate_name "$domain" || return

    collect_sans "$domain" csr || return
    ask_subject_details "$DEFAULT_C" "$DEFAULT_O" || return

    local enc
    enc=$(get_enc_opt "n") || return

    if [[ -f "private/${domain}.key" || -f "csr/${domain}.csr" ]]; then
        backup_existing_files "private/${domain}.key" "csr/${domain}.csr" "config/${domain}.cnf"
    fi

    generate_cnf csr "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O"

    echo "Generating private key..."
    local enc_args=()
    [[ -n "$enc" ]] && enc_args+=("$enc")
    if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "private/${domain}.key" "${enc_args[@]+${enc_args[@]}}" ); then
        echo "[ERR]: Failed to generate private key." >&2
        rm -f "private/${domain}.key"
        return 1
    fi

    echo "Generating CSR with embedded SAN extensions (${DIGEST#-})..."
    if ! openssl req -new "$DIGEST" \
        -key "private/${domain}.key" \
        -config "config/${domain}.cnf" \
        -reqexts req_ext \
        -out "csr/${domain}.csr"; then
        echo "[ERR]: Failed to generate CSR." >&2
        rm -f "csr/${domain}.csr"
        return 1
    fi

    echo "CSR created: csr/${domain}.csr"
}

function create_keystore {
    ensure_dirs

    local leaf_crt
    leaf_crt=$(select_leaf "Select the Leaf Certificate to export:") || return
    local base="${leaf_crt%.crt}"

    if [[ ! -f "private/${base}.key" ]]; then
        echo "[ERR]: Private key 'private/${base}.key' not found." >&2
        return 1
    fi

    # Attempt automatic issuer chain resolution
    local chain_cas=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && chain_cas+=("$line")
    done < <(resolve_ca_chain "certs/${leaf_crt}")

    if (( ${#chain_cas[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Detected CA chain: ${leaf_crt} -> ${chain_cas[*]}"
        local use_detected=""
        read -r -p "Use this detected chain? [Y/n]: " use_detected || return
        if [[ "$use_detected" =~ ^[Nn] ]]; then
            chain_cas=()
        fi
    fi

    if (( ${#chain_cas[@]} == 0 )); then
        echo "------------------------------------------------"
        local manual_ca
        manual_ca=$(select_ca all "Select the CA to include in the chain:") || return
        chain_cas=("$manual_ca")
    fi

    # Build fullchain (leaf + intermediates; or leaf + root if signed directly by root) for Apache / Nginx
    local fullchain_path="certs/${base}-fullchain.crt"
    local ca_bundle_tmp
    ca_bundle_tmp=$(mktemp) || return 1

    : > "$ca_bundle_tmp"
    cat "certs/${leaf_crt}" > "$fullchain_path"

    local ca_file ca_subj ca_iss
    local total_cas=${#chain_cas[@]}
    for ca_file in "${chain_cas[@]}"; do
        cat "certs/${ca_file}" >> "$ca_bundle_tmp"
        ca_subj=$(get_cert_dn_field "certs/${ca_file}" subject)
        ca_iss=$(get_cert_dn_field "certs/${ca_file}" issuer)
        # Exclude self-signed Root CA from web fullchain when intermediates are present (RFC 8446 best practice)
        if (( total_cas > 1 )) && [[ -n "$ca_subj" && "$ca_subj" == "$ca_iss" ]]; then
            continue
        fi
        cat "certs/${ca_file}" >> "$fullchain_path"
    done

    echo "Fullchain created: $fullchain_path"

    # Keystore for Tomcat / Java (PKCS#12) with embedded CA chain
    local alias_name=""
    read -r -p "PKCS#12 friendly alias name [${base}]: " alias_name || { rm -f "$ca_bundle_tmp"; return; }
    alias_name="${alias_name:-$base}"

    local p12_path="certs/${base}.p12"
    echo "Creating PKCS#12 Keystore..."
    if ! ( umask 077 && openssl pkcs12 -export \
        -in "certs/${leaf_crt}" \
        -inkey "private/${base}.key" \
        -certfile "$ca_bundle_tmp" \
        -name "$alias_name" \
        -out "$p12_path" ); then
        echo "[ERR]: Failed to create PKCS#12 keystore." >&2
        rm -f "$ca_bundle_tmp" "$p12_path"
        return 1
    fi

    rm -f "$ca_bundle_tmp"
    echo "PKCS#12 Keystore created: $p12_path"
}

# --- Interactive Menu ---

function show_menu {
    echo "------------------------------------------------"
    echo "      PKI AUTOMATION TOOL - OPENSSL             "
    echo "------------------------------------------------"
    echo "1) Create Root CA"
    echo "2) Create Intermediate CA"
    echo "3) Create HTTPS/TLS Cert (Server)"
    echo "4) Create mTLS Cert (Client / Dual-Purpose)"
    echo "5) Create CSR for External CA"
    echo "6) Create Keystore (PKCS#12) & Fullchain"
    echo "7) Check HTTPS Certificate Expiry (host:port)"
    echo "8) Update Toolset"
    echo "q) Quit"
    echo "------------------------------------------------"
    read -r -p "Choose desired task: " opt
}

# --- Main Logic ---

check_dependencies

if (( $# > 0 )); then
    case "$1" in
        update)
            update_repo false
            ;;
        https)
            check_cert "${2:-}" "${3:-localhost}"
            ;;
        help|--help|-h)
            show_help
            ;;
        *)
            echo "[ERR]: Invalid option: $1" >&2
            show_help
            exit 1
            ;;
    esac
else
    while true; do
        opt=""
        if ! show_menu; then
            echo ""
            exit 0
        fi
        case "$opt" in
            1) create_root_ca ;;
            2) create_intermediate_ca ;;
            3) create_leaf_cert server ;;
            4) create_mtls_menu ;;
            5) create_csr_external ;;
            6) create_keystore ;;
            7)
                host_in=""
                port_in=""
                read -r -p "Host [localhost]: " host_in || continue
                read -r -p "Port to check: " port_in || continue
                check_cert "$port_in" "${host_in:-localhost}"
                ;;
            8) update_repo true ;;
            [Qq]) exit 0 ;;
            *) echo "Invalid option." ;;
        esac
        echo ""
    done
fi
