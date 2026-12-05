#!/usr/bin/env bash

# PKI SwissKnife - OpenSSL PKI Automation Toolset
#
# Usage:
#   ./PKI_SwissKnife.sh [option]
#   ./PKI_SwissKnife.sh (interactive mode)

set -uo pipefail

# --- Configuration and Constants ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

KEY_TYPE="${KEY_TYPE:-ec}" # ec or rsa
EC_CURVE="${EC_CURVE:-secp384r1}"
RSA_BITS="${RSA_BITS:-4096}"

case "$KEY_TYPE" in
    ec|EC)
        KEY_TYPE="ec"
        KEY_PARAM=(-algorithm EC -pkeyopt "ec_paramgen_curve:${EC_CURVE}")
        DIGEST="${DIGEST:--sha384}"
        ;;
    rsa|RSA)
        KEY_TYPE="rsa"
        KEY_PARAM=(-algorithm RSA -pkeyopt "rsa_keygen_bits:${RSA_BITS}")
        DIGEST="${DIGEST:--sha256}"
        ;;
    *)
        echo "[ERR]: Unsupported KEY_TYPE '$KEY_TYPE'. Use 'ec' or 'rsa'." >&2
        exit 1
        ;;
esac

ROOT_DAYS="${ROOT_DAYS:-3650}"
INTER_DAYS="${INTER_DAYS:-1825}"
LEAF_DAYS="${LEAF_DAYS:-397}"
CRL_DAYS="${CRL_DAYS:-30}"
DEFAULT_C="${DEFAULT_C:-IT}"
DEFAULT_O="${DEFAULT_O:-MyOrganization}"

# Global state populated by helper functions
STAGING_DIR=""
CONF_C=""
CONF_O=""
SAN_BLOCK=""
PARSE_C=""
PARSE_O=""
PARSE_CN=""
PARSE_DNS_LIST=()
PARSE_IP_LIST=()

# --- Staging & Cleanup ---

function cleanup_staging {
    if [[ -n "${STAGING_DIR:-}" && -d "$STAGING_DIR" ]]; then
        rm -rf "$STAGING_DIR"
    fi
    STAGING_DIR=""
}

function begin_staging {
    cleanup_staging
    STAGING_DIR=$(mktemp -d) || {
        echo "[ERR]: Could not create temporary staging directory." >&2
        return 1
    }
    chmod 700 "$STAGING_DIR"
}

trap cleanup_staging EXIT INT TERM

# --- Dependency & Validation Helpers ---

function check_dependencies {
    if ! command -v openssl >/dev/null 2>&1; then
        echo "[ERR]: 'openssl' is required but was not found in PATH." >&2
        exit 1
    fi
}

function trim_ws {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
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
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    # Reject triple colons or leading/trailing single colon
    [[ "$ip" == *:::* ]] && return 1
    if [[ "$ip" == :* && "$ip" != ::* ]]; then return 1; fi
    if [[ "$ip" == *: && "$ip" != *:: ]]; then return 1; fi

    # At most one "::"
    local stripped="${ip/::/}"
    if [[ "$stripped" == *::* ]]; then
        return 1
    fi

    local has_double=false
    [[ "$ip" == *::* ]] && has_double=true

    local left="" right=""
    if [[ "$has_double" == true ]]; then
        left="${ip%%::*}"
        right="${ip#*::}"
    else
        left="$ip"
    fi

    local count=0 group
    local IFS=':'
    if [[ -n "$left" ]]; then
        local lg=()
        read -ra lg <<< "$left"
        for group in "${lg[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            ((count++))
        done
    fi
    if [[ -n "$right" ]]; then
        local rg=()
        read -ra rg <<< "$right"
        for group in "${rg[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            ((count++))
        done
    fi

    if [[ "$has_double" == true ]]; then
        (( count < 8 ))
    else
        (( count == 8 ))
    fi
}

function is_ip {
    is_ipv4 "$1" || is_ipv6 "$1"
}

function is_valid_port {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

function is_valid_country {
    [[ "$1" =~ ^[A-Za-z]{2}$ ]]
}

function to_file_base {
    local name="$1"
    # Replace ':' (e.g. IPv6 addresses) with '_' for portable filenames
    printf '%s' "${name//:/_}"
}

# Validate a Common Name / domain / IP.
# $2: allow_spaces ("true" for CA/client CNs, "false" for DNS hostnames)
function validate_name {
    local name="$1"
    local allow_spaces="${2:-true}"

    if [[ -z "$name" ]]; then
        echo "[ERR]: Name cannot be empty." >&2
        return 1
    fi
    if [[ "$name" != "$(trim_ws "$name")" ]]; then
        echo "[ERR]: Name cannot have leading or trailing whitespace." >&2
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

    # Allow valid IPv6 addresses directly
    if is_ipv6 "$name"; then
        return 0
    fi

    if [[ "$name" == .* || "$name" == -* ]]; then
        echo "[ERR]: Name cannot start with '.' or '-'." >&2
        return 1
    fi

    if [[ "$allow_spaces" == "false" ]]; then
        if [[ "$name" =~ [[:space:]] ]]; then
            echo "[ERR]: Hostnames/domains cannot contain spaces." >&2
            return 1
        fi
        if [[ ! "$name" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "[ERR]: Name contains unsupported characters. Allowed: letters, digits, '.', '_', '-' (or a valid IPv6 address)." >&2
            return 1
        fi
    else
        if [[ ! "$name" =~ ^[A-Za-z0-9._\ -]+$ ]]; then
            echo "[ERR]: Name contains unsupported characters. Allowed: letters, digits, '.', '_', '-', space." >&2
            return 1
        fi
    fi
    return 0
}

function escape_cnf_value {
    local v="$1"
    v="${v//\\/\\\\}"
    v="${v//\$/\\\$}"
    v="${v//#/\\#}"
    printf '%s' "$v"
}

function unescape_cnf_value {
    local v="$1"
    v="${v//\\#/#}"
    v="${v//\\\$/\$}"
    v="${v//\\\\/\\}"
    printf '%s' "$v"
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

# --- Certificate Inspection Helpers ---

function get_cert_dn_field {
    local cert_file="$1"
    local field="$2" # subject or issuer
    openssl x509 -in "$cert_file" -noout -"$field" -nameopt RFC2253 2>/dev/null | sed "s/^${field}=//"
}

function is_ca_cert {
    local cert_file="$1"
    [[ -f "$cert_file" ]] || return 1
    openssl x509 -in "$cert_file" -noout -ext basicConstraints 2>/dev/null | grep -q "CA:TRUE"
}

function is_cert_expired {
    local cert_file="$1"
    ! openssl x509 -in "$cert_file" -noout -checkend 0 >/dev/null 2>&1
}

function get_cert_remaining_days {
    local cert_file="$1"
    local exp_date exp_epoch now_epoch
    exp_date=$(openssl x509 -in "$cert_file" -noout -enddate 2>/dev/null | cut -d= -f2)
    [[ -n "$exp_date" ]] || return 1
    exp_epoch=$(parse_openssl_date_epoch "$exp_date") || return 1
    now_epoch=$(date +%s)
    echo $(( (exp_epoch - now_epoch) / 86400 ))
}

# Outputs non-negative integer if pathlen is set on CA cert, or "none" if unlimited.
function get_ca_pathlen {
    local cert_file="$1"
    local bc
    bc=$(openssl x509 -in "$cert_file" -noout -ext basicConstraints 2>/dev/null)
    if [[ "$bc" =~ pathlen:([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "none"
    fi
}

function detect_leaf_mode {
    local cert_file="$1"
    local eku
    eku=$(openssl x509 -in "$cert_file" -noout -ext extendedKeyUsage 2>/dev/null || true)
    local has_srv=false has_cli=false
    grep -q "TLS Web Server Authentication" <<< "$eku" && has_srv=true
    grep -q "TLS Web Client Authentication" <<< "$eku" && has_cli=true

    if [[ "$has_srv" == true && "$has_cli" == true ]]; then
        echo "mtls"
    elif [[ "$has_cli" == true ]]; then
        echo "client"
    else
        echo "server"
    fi
}

# Fallback parser: extract C, O, CN, and SANs directly from an existing certificate
function parse_cert_metadata {
    local cert_file="$1"
    reset_parsed_config
    [[ -f "$cert_file" ]] || return 1

    local subj_lines line key val
    subj_lines=$(openssl x509 -in "$cert_file" -noout -subject -nameopt multiline 2>/dev/null) || return 1
    while IFS= read -r line; do
        line=$(trim_ws "$line")
        [[ "$line" == *"="* ]] || continue
        key=$(trim_ws "${line%%=*}")
        val=$(trim_ws "${line#*=}")
        case "$key" in
            countryName)      PARSE_C="$val" ;;
            organizationName) PARSE_O="$val" ;;
            commonName)       PARSE_CN="$val" ;;
        esac
    done <<< "$subj_lines"

    local san_out entry
    san_out=$(openssl x509 -in "$cert_file" -noout -ext subjectAltName 2>/dev/null | tail -n +2 || true)
    if [[ -n "$san_out" ]]; then
        local IFS=','
        local parts=()
        read -ra parts <<< "$san_out"
        for entry in "${parts[@]}"; do
            entry=$(trim_ws "$entry")
            if [[ "$entry" == DNS:* ]]; then
                PARSE_DNS_LIST+=("${entry#DNS:}")
            elif [[ "$entry" == "IP Address:"* ]]; then
                PARSE_IP_LIST+=("${entry#IP Address:}")
            fi
        done
    fi
    return 0
}

function certs_pubkey_match {
    local cert_file="$1"
    local key_file="$2"
    local p1 p2
    p1=$(openssl x509 -in "$cert_file" -noout -pubkey 2>/dev/null) || return 1
    p2=$(openssl pkey -in "$key_file" -pubout 2>/dev/null) || return 1
    [[ -n "$p1" && "$p1" == "$p2" ]]
}

# --- CLI Utility Functions ---

function show_help {
    echo "Usage: $0 [option]"
    echo ""
    echo "Options:"
    echo "  update                 Update the toolset from Git (git pull --ff-only)"
    echo "  https <port> [host]    Check TLS certificate expiry on <host>:<port> (default host: localhost)"
    echo "  help, -h, --help       Show this help message"
    echo ""
    echo "Environment overrides:"
    echo "  KEY_TYPE               Key algorithm: 'ec' or 'rsa' (current: $KEY_TYPE)"
    echo "  EC_CURVE               ECDSA curve when KEY_TYPE=ec (current: $EC_CURVE)"
    echo "  RSA_BITS               RSA key size when KEY_TYPE=rsa (current: $RSA_BITS)"
    echo "  DIGEST                 Signature digest (current: $DIGEST)"
    echo "  DEFAULT_C              Default Country (current: $DEFAULT_C)"
    echo "  DEFAULT_O              Default Organization (current: $DEFAULT_O)"
    echo "  ROOT_DAYS              Root CA validity in days (current: $ROOT_DAYS)"
    echo "  INTER_DAYS             Intermediate CA validity in days (current: $INTER_DAYS)"
    echo "  LEAF_DAYS              Leaf certificate validity in days (current: $LEAF_DAYS)"
    echo "  CRL_DAYS               CRL validity in days (current: $CRL_DAYS)"
    echo ""
    echo "Run without arguments for Interactive Mode."
}

function check_cert {
    local port="${1:-}"
    local host="${2:-localhost}"

    # Support host:port or [ipv6]:port syntax as first argument
    if [[ "$port" =~ ^\[([0-9a-fA-F:]+)\]:([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
    elif [[ "$port" == *:* ]] && ! is_ipv6 "$port"; then
        host="${port%:*}"
        port="${port##*:}"
    fi

    if [[ -z "$port" ]] || ! is_valid_port "$port"; then
        echo "[ERR]: A valid port number (1-65535) is required."
        echo "Usage: $0 https <port> [host]"
        return 1
    fi

    local connect_target="${host}:${port}"
    if is_ipv6 "$host"; then
        connect_target="[${host}]:${port}"
    fi

    echo "Checking certificate on ${connect_target}..."

    local sni_args=()
    if ! is_ip "$host"; then
        sni_args=(-servername "$host")
    fi

    local s_client_cmd=(openssl s_client -connect "$connect_target" "${sni_args[@]+${sni_args[@]}}")
    if command -v timeout >/dev/null 2>&1; then
        s_client_cmd=(timeout 10 "${s_client_cmd[@]}")
    fi

    local cert_pem
    cert_pem=$("${s_client_cmd[@]}" </dev/null 2>/dev/null | openssl x509 2>/dev/null)

    if [[ -z "$cert_pem" ]]; then
        echo "[ERR]: Could not retrieve certificate from ${connect_target} (connection failed or timed out)."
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
            echo "Certificate is within its validity period (expires: $exp_date; chain/hostname not verified)."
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
        if ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend 0 >/dev/null 2>&1; then
            echo "[ERR]: The certificate is expired (expired: $exp_date)."
            return 1
        elif ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
            echo "Certificate is within its validity period (expires: $exp_date; chain/hostname not verified)."
            echo "[WARN]: The certificate expires in less than 30 days."
        else
            echo "Certificate is within its validity period (expires: $exp_date; chain/hostname not verified)."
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

    local head_before head_after
    head_before=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null || echo "")

    echo "Updating repository in $SCRIPT_DIR..."
    if git -C "$SCRIPT_DIR" pull --ff-only; then
        head_after=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null || echo "")
        if [[ "$from_menu" == "true" && -n "$head_before" && "$head_before" != "$head_after" ]]; then
            echo "Update applied (${head_before:0:7} -> ${head_after:0:7}). Exiting so the updated script can be reloaded cleanly."
            exit 0
        fi
    else
        echo "[ERR]: Failed to update repository." >&2
        return 1
    fi
}

# --- PKI Helper Functions ---

function ensure_dirs {
    mkdir -p certs private csr config keystores
    chmod 700 private keystores
}

function ask_subject_details {
    local def_c="${1:-$DEFAULT_C}"
    local def_o="${2:-$DEFAULT_O}"
    local yn="" user_c="" user_o=""

    echo "Default Subject: C=$def_c, O=$def_o"
    read -r -p "Customize Subject? [y/N]: " yn || return 1
    if [[ "$yn" =~ ^[Yy] ]]; then
        while true; do
            read -r -p "Country (C, 2-letter ISO code) [$def_c]: " user_c || return 1
            user_c=$(trim_ws "${user_c:-$def_c}")
            if is_valid_country "$user_c"; then
                CONF_C=$(printf '%s' "$user_c" | tr '[:lower:]' '[:upper:]')
                break
            else
                echo "[ERR]: Country must be a 2-letter ISO code (e.g. IT, US, DE)."
            fi
        done
        read -r -p "Organization (O) [$def_o]: " user_o || return 1
        user_o=$(trim_ws "${user_o:-$def_o}")
        CONF_O="${user_o:-$def_o}"
    else
        if ! is_valid_country "$def_c"; then
            echo "[ERR]: Default Country '$def_c' is not a valid 2-letter ISO code." >&2
            return 1
        fi
        CONF_C=$(printf '%s' "$def_c" | tr '[:lower:]' '[:upper:]')
        CONF_O="$def_o"
    fi
}

function collect_sans {
    local cn="$1"
    local mode="${2:-server}" # server, client, mtls, csr_server, csr_client, csr_mtls
    local dns_list=()
    local ip_list=()
    local d ip

    if [[ "$mode" != "client" && "$mode" != "csr_client" ]]; then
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

    # Add preloaded extra SANs (from parse_config or cert metadata, avoiding duplicates and declined wildcard)
    for d in "${PARSE_DNS_LIST[@]+${PARSE_DNS_LIST[@]}}"; do
        if [[ -n "$d" && "$d" != "$cn" && "$d" != "*.$cn" && "$d" != "$PARSE_CN" && "$d" != "*.$PARSE_CN" ]]; then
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

    local san_action="" stype="" val=""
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

        read -r -p "SANs: (a)dd, (r)emove, or (d)one? [d]: " san_action || break
        san_action="${san_action:-d}"
        case "$san_action" in
            [Aa]|[Yy])
                echo "Type: 1) DNS  2) IP"
                read -r -p "Select type: " stype || break
                if [[ "$stype" == "1" ]]; then
                    read -r -p "Enter DNS name: " val || break
                    val=$(trim_ws "$val")
                    if [[ -n "$val" ]]; then
                        if [[ "$val" =~ [[:space:]] ]]; then
                            echo "[ERR]: DNS SAN cannot contain spaces."
                        elif is_ip "$val"; then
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
                    val=$(trim_ws "$val")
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
                ;;
            [Rr])
                read -r -p "Enter exact DNS or IP SAN to remove: " val || break
                val=$(trim_ws "$val")
                local new_dns=() new_ip=() removed=false
                for d in "${dns_list[@]+${dns_list[@]}}"; do
                    if [[ "$d" == "$val" ]]; then
                        removed=true
                    else
                        new_dns+=("$d")
                    fi
                done
                for ip in "${ip_list[@]+${ip_list[@]}}"; do
                    if [[ "$ip" == "$val" ]]; then
                        removed=true
                    else
                        new_ip+=("$ip")
                    fi
                done
                dns_list=("${new_dns[@]+${new_dns[@]}}")
                ip_list=("${new_ip[@]+${new_ip[@]}}")
                if [[ "$removed" == true ]]; then
                    echo "Removed SAN: $val"
                else
                    echo "SAN not found: $val"
                fi
                ;;
            [Dd]|[Nn])
                break
                ;;
            *)
                echo "Invalid option. Enter 'a', 'r', or 'd'."
                ;;
        esac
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
    local type="$1"      # root, inter, server, client, mtls, csr_server, csr_client, csr_mtls
    local cn="$2"
    local san_block="$3"
    local c_val="$4"
    local o_val="$5"
    local cnf_path="$6"
    local pathlen="${7:-0}" # only used for 'inter' ("none" for unlimited)

    local san_line=""
    if [[ -n "$san_block" ]]; then
        san_line="subjectAltName = @alt_names"
    fi

    local req_ext_line=""
    if [[ "$type" == csr_* ]]; then
        req_ext_line="req_extensions = req_ext"
    fi

    local leaf_ku="critical, digitalSignature"
    if [[ "$KEY_TYPE" == "rsa" ]]; then
        leaf_ku="critical, digitalSignature, keyEncipherment"
    fi

    local esc_c esc_o esc_cn
    esc_c=$(escape_cnf_value "$c_val")
    esc_o=$(escape_cnf_value "$o_val")
    esc_cn=$(escape_cnf_value "$cn")

    {
        cat <<EOF
[req]
distinguished_name = req_distinguished_name
prompt = no
${req_ext_line}

[req_distinguished_name]
C = ${esc_c}
O = ${esc_o}
CN = ${esc_cn}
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
keyUsage = ${leaf_ku}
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
keyUsage = ${leaf_ku}
extendedKeyUsage = serverAuth, clientAuth
${san_line}
EOF
                ;;
            csr_server)
                cat <<EOF

[req_ext]
basicConstraints = critical, CA:FALSE
keyUsage = ${leaf_ku}
extendedKeyUsage = serverAuth
${san_line}
EOF
                ;;
            csr_client)
                cat <<EOF

[req_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
${san_line}
EOF
                ;;
            csr_mtls)
                cat <<EOF

[req_ext]
basicConstraints = critical, CA:FALSE
keyUsage = ${leaf_ku}
extendedKeyUsage = serverAuth, clientAuth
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

# List CAs in certs/ directory using a single OpenSSL invocation per file.
# $1: "root", "inter", or "all"
function list_cas {
    local type="$1"
    if [[ ! -d "certs" ]]; then return; fi

    shopt -s nullglob
    local crt_files=(certs/*.crt)
    shopt -u nullglob

    local f info subj iss
    for f in "${crt_files[@]+${crt_files[@]}}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        info=$(openssl x509 -in "$f" -noout -subject -issuer -nameopt RFC2253 -ext basicConstraints 2>/dev/null) || continue
        grep -q "CA:TRUE" <<< "$info" || continue

        subj=$(grep -m1 '^subject=' <<< "$info" | sed 's/^subject=//')
        iss=$(grep -m1 '^issuer=' <<< "$info" | sed 's/^issuer=//')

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
    done
}

# List Leaf Certs (valid certs that are NOT CAs and NOT fullchain bundles)
function list_leafs {
    if [[ ! -d "certs" ]]; then return; fi

    shopt -s nullglob
    local crt_files=(certs/*.crt)
    shopt -u nullglob

    local f info
    for f in "${crt_files[@]+${crt_files[@]}}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        info=$(openssl x509 -in "$f" -noout -ext basicConstraints 2>/dev/null) || continue

        if ! grep -q "CA:TRUE" <<< "$info"; then
            basename "$f"
        fi
    done
}

# Select a CA from the list; echoes filename to stdout
# $3 (optional): "signing_leaf" | "signing_inter" | "any"
function select_ca {
    local type="$1"
    local prompt="$2"
    local filter="${3:-any}"

    local options=()
    local line ca_name
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        ca_name="${line%.crt}"
        if [[ "$filter" == "signing_leaf" || "$filter" == "signing_inter" ]]; then
            [[ -f "private/${ca_name}.key" ]] || continue
            is_cert_expired "certs/${line}" && continue
            if [[ "$filter" == "signing_inter" ]]; then
                local pl
                pl=$(get_ca_pathlen "certs/${line}")
                [[ "$pl" == "0" ]] && continue
            fi
        fi
        options+=("$line")
    done < <(list_cas "$type")

    if (( ${#options[@]} == 0 )); then
        if [[ "$filter" == "signing_inter" ]]; then
            echo "[ERR]: No eligible Parent CAs found (must have a private key, be unexpired, and not have pathlen:0)." >&2
        elif [[ "$filter" == "signing_leaf" ]]; then
            echo "[ERR]: No eligible Signing CAs found (must have a private key and be unexpired)." >&2
        else
            echo "[ERR]: No CAs found of type '$type'." >&2
        fi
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
        line=$(trim_ws "$line")
        [[ -z "$line" || "$line" == \#* ]] && continue

        if [[ "$line" =~ ^\[[[:space:]]*([^][:space:]]+)[[:space:]]*\]$ ]]; then
            section="${BASH_REMATCH[1]}"
            continue
        fi

        if [[ "$line" == *"="* ]]; then
            key=$(trim_ws "${line%%=*}")
            val=$(trim_ws "${line#*=}")

            if [[ "$section" == "req_distinguished_name" ]]; then
                val=$(unescape_cnf_value "$val")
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

# Resolve issuer chain for a given certificate by matching Subject/Issuer DNs AND verifying signatures.
# Caches CA metadata once to avoid quadratic openssl invocations.
# Outputs CA filenames (from certs/) ordered from immediate issuer up to Root CA (one per line).
function resolve_ca_chain {
    local current_cert="$1"
    local visited=()
    local max_depth=10
    local depth=0

    # Preload all CAs and their subjects once
    local ca_files=() ca_subjs=()
    local f info subj
    if [[ -d "certs" ]]; then
        shopt -s nullglob
        local crt_files=(certs/*.crt)
        shopt -u nullglob
        for f in "${crt_files[@]+${crt_files[@]}}"; do
            [[ "$f" == *-fullchain.crt ]] && continue
            info=$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 -ext basicConstraints 2>/dev/null) || continue
            grep -q "CA:TRUE" <<< "$info" || continue
            subj=$(grep -m1 '^subject=' <<< "$info" | sed 's/^subject=//')
            ca_files+=("$(basename "$f")")
            ca_subjs+=("$subj")
        done
    fi

    while (( depth < max_depth )); do
        local curr_subj curr_iss
        curr_subj=$(get_cert_dn_field "$current_cert" subject)
        curr_iss=$(get_cert_dn_field "$current_cert" issuer)

        # Stop if self-signed or unreadable
        if [[ -z "$curr_iss" || "$curr_subj" == "$curr_iss" ]]; then
            break
        fi

        local found_ca=""
        local i
        for (( i = 0; i < ${#ca_files[@]}; i++ )); do
            local ca_file="${ca_files[$i]}"
            if array_contains "$ca_file" "${visited[@]+${visited[@]}}"; then
                continue
            fi
            if [[ "${ca_subjs[$i]}" == "$curr_iss" ]]; then
                # Strictly require cryptographic signature verification (never accept unverified DN match)
                if openssl verify -no_check_time -partial_chain -trusted "certs/${ca_file}" "$current_cert" >/dev/null 2>&1; then
                    found_ca="$ca_file"
                    break
                fi
            fi
        done

        if [[ -z "$found_ca" ]]; then
            break
        fi

        echo "$found_ca"
        visited+=("$found_ca")
        current_cert="certs/${found_ca}"
        ((depth++))
    done
}

function warn_if_outlives_parent {
    local parent_crt="$1"
    local req_days="$2"
    local parent_days
    if parent_days=$(get_cert_remaining_days "certs/${parent_crt}"); then
        if (( req_days > parent_days )); then
            echo "[WARN]: Requested validity (${req_days}d) exceeds Parent CA '${parent_crt}' remaining validity (${parent_days}d)."
        fi
    fi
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
        read -r -p "Do you want to (c)reate a NEW Root CA, (u)pdate/renew an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Root CA to update/renew: "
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
    validate_name "$cn" true || return
    local base
    base=$(to_file_base "$cn")

    if [[ "$is_update" == false && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        echo "[ERR]: A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate." >&2
        return 1
    fi

    local keep_key=false
    if [[ "$is_update" == true ]]; then
        if [[ -f "private/${base}.key" ]]; then
            local key_choice=""
            read -r -p "Key action: (k)eep existing key [Renew without breaking chain] or (n)ew key [Rekey]? [k/n]: " key_choice || return
            case "$key_choice" in
                [Nn])
                    echo "[WARN]: Rekeying Root CA '${cn}' generates a new keypair and INVALIDATES all certificates signed by it."
                    local confirm=""
                    read -r -p "Proceed with rekey? [y/N]: " confirm || return
                    if [[ ! "$confirm" =~ ^[Yy] ]]; then
                        echo "Operation cancelled."
                        return
                    fi
                    keep_key=false
                    ;;
                [Kk]|"")
                    keep_key=true
                    ;;
                *)
                    echo "Operation cancelled."
                    return
                    ;;
            esac
        else
            echo "[ERR]: Existing key 'private/${base}.key' not found; cannot renew. Generating a new keypair will invalidate signed certs." >&2
            local confirm=""
            read -r -p "Proceed with new keypair? [y/N]: " confirm || return
            if [[ ! "$confirm" =~ ^[Yy] ]]; then
                echo "Operation cancelled."
                return
            fi
        fi
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == true ]]; then
        if [[ -f "config/${base}.cnf" ]] && parse_config "config/${base}.cnf"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        elif [[ -f "certs/${base}.crt" ]] && parse_cert_metadata "certs/${base}.crt"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        fi
    fi

    ask_subject_details "$def_c" "$def_o" || return

    local enc=""
    if [[ "$keep_key" == false ]]; then
        enc=$(get_enc_opt "y") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_crt="${STAGING_DIR}/${base}.crt"
    local key_for_req="$stg_key"

    generate_cnf root "$cn" "" "$CONF_C" "$CONF_O" "$stg_cnf"

    if [[ "$keep_key" == true ]]; then
        key_for_req="private/${base}.key"
        echo "Reusing existing Root CA private key: $key_for_req"
    else
        echo "Generating Root CA private key (${KEY_TYPE})..."
        local enc_args=()
        [[ -n "$enc" ]] && enc_args+=("$enc")
        if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "$stg_key" "${enc_args[@]+${enc_args[@]}}" ); then
            echo "[ERR]: Failed to generate private key. Existing files left untouched." >&2
            cleanup_staging
            return 1
        fi
    fi

    echo "Generating self-signed Root CA certificate (${ROOT_DAYS} days, ${DIGEST#-})..."
    if ! openssl req -x509 -new "$DIGEST" \
        -key "$key_for_req" \
        -config "$stg_cnf" \
        -extensions v3_ca \
        -days "$ROOT_DAYS" \
        -out "$stg_crt"; then
        echo "[ERR]: Failed to generate Root CA certificate. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    # Commit atomically
    if [[ "$is_update" == true ]]; then
        if [[ "$keep_key" == true ]]; then
            backup_existing_files "certs/${base}.crt" "config/${base}.cnf"
        else
            backup_existing_files "certs/${base}.crt" "private/${base}.key" "config/${base}.cnf"
        fi
    fi

    mv "$stg_cnf" "config/${base}.cnf"
    if [[ "$keep_key" == false ]]; then
        mv "$stg_key" "private/${base}.key"
    fi
    mv "$stg_crt" "certs/${base}.crt"
    cleanup_staging

    echo "Root CA ready: certs/${base}.crt"
}

function create_intermediate_ca {
    ensure_dirs

    local inters=()
    local line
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
        read -r -p "Do you want to (c)reate a NEW Intermediate CA, (u)pdate/renew an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Intermediate CA to update/renew: "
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
    validate_name "$cn" true || return
    local base
    base=$(to_file_base "$cn")

    if [[ "$is_update" == false && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        echo "[ERR]: A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate." >&2
        return 1
    fi

    # Select eligible Parent CA (must have private key, be unexpired, and not have pathlen:0)
    echo "------------------------------------------------"
    local parent_crt
    parent_crt=$(select_ca all "Select the Parent CA (Root or Intermediate) to sign this Intermediate CA:" "signing_inter") || return

    local parent_name="${parent_crt%.crt}"
    if [[ "$parent_name" == "$base" ]]; then
        echo "[ERR]: An Intermediate CA cannot be signed by itself." >&2
        return 1
    fi

    local parent_key="private/${parent_name}.key"
    warn_if_outlives_parent "$parent_crt" "$INTER_DAYS"

    local parent_pathlen
    parent_pathlen=$(get_ca_pathlen "certs/${parent_crt}")
    local default_pl="0"
    local max_pl=""
    if [[ "$parent_pathlen" != "none" ]]; then
        max_pl=$(( parent_pathlen - 1 ))
        default_pl="$max_pl"
        echo "Parent CA '${parent_crt}' has pathlen:${parent_pathlen} -> child pathlen must be <= ${max_pl}."
    fi

    local pathlen=""
    read -r -p "Path length constraint (0 = leaf certs only, 'none' = unlimited) [${default_pl}]: " pathlen || return
    pathlen="${pathlen:-$default_pl}"
    if [[ "$pathlen" != "none" && ! "$pathlen" =~ ^[0-9]+$ ]]; then
        echo "[ERR]: Invalid pathlen value '$pathlen'. Use a non-negative integer or 'none'." >&2
        return 1
    fi
    if [[ -n "$max_pl" ]]; then
        if [[ "$pathlen" == "none" ]] || (( pathlen > max_pl )); then
            echo "[ERR]: Requested pathlen '${pathlen}' exceeds parent CA limit (max allowed: ${max_pl})." >&2
            return 1
        fi
    fi

    local keep_key=false
    if [[ "$is_update" == true && -f "private/${base}.key" ]]; then
        local key_choice=""
        read -r -p "Key action: (k)eep existing key [Renew without breaking chain] or (n)ew key [Rekey]? [k/n]: " key_choice || return
        case "$key_choice" in
            [Nn])
                echo "[WARN]: Rekeying Intermediate CA '${cn}' generates a new keypair and INVALIDATES all certificates signed by it."
                local confirm=""
                read -r -p "Proceed with rekey? [y/N]: " confirm || return
                if [[ ! "$confirm" =~ ^[Yy] ]]; then
                    echo "Operation cancelled."
                    return
                fi
                keep_key=false
                ;;
            [Kk]|"")
                keep_key=true
                ;;
            *)
                echo "Operation cancelled."
                return
                ;;
        esac
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == true ]]; then
        if [[ -f "config/${base}.cnf" ]] && parse_config "config/${base}.cnf"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        elif [[ -f "certs/${base}.crt" ]] && parse_cert_metadata "certs/${base}.crt"; then
            def_c="${PARSE_C:-$DEFAULT_C}"
            def_o="${PARSE_O:-$DEFAULT_O}"
        fi
    fi

    ask_subject_details "$def_c" "$def_o" || return

    local enc=""
    if [[ "$keep_key" == false ]]; then
        enc=$(get_enc_opt "y") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"
    local stg_crt="${STAGING_DIR}/${base}.crt"
    local key_for_req="$stg_key"

    generate_cnf inter "$cn" "" "$CONF_C" "$CONF_O" "$stg_cnf" "$pathlen"

    if [[ "$keep_key" == true ]]; then
        key_for_req="private/${base}.key"
        echo "Reusing existing Intermediate CA private key: $key_for_req"
    else
        echo "Generating Intermediate CA private key (${KEY_TYPE})..."
        local enc_args=()
        [[ -n "$enc" ]] && enc_args+=("$enc")
        if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "$stg_key" "${enc_args[@]+${enc_args[@]}}" ); then
            echo "[ERR]: Failed to generate private key. Existing files left untouched." >&2
            cleanup_staging
            return 1
        fi
    fi

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "$key_for_req" \
        -config "$stg_cnf" \
        -out "$stg_csr"; then
        echo "[ERR]: Failed to generate CSR. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    echo "Signing Intermediate CA (${INTER_DAYS} days, ${DIGEST#-})..."
    if ! openssl x509 -req "$DIGEST" \
        -in "$stg_csr" \
        -CA "certs/${parent_crt}" \
        -CAkey "$parent_key" \
        -CAserial "config/${parent_name}.srl" -CAcreateserial \
        -extfile "$stg_cnf" \
        -extensions v3_inter \
        -days "$INTER_DAYS" \
        -out "$stg_crt"; then
        echo "[ERR]: Failed to sign Intermediate CA. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    # Commit atomically
    if [[ "$is_update" == true ]]; then
        if [[ "$keep_key" == true ]]; then
            backup_existing_files "certs/${base}.crt" "csr/${base}.csr" "config/${base}.cnf"
        else
            backup_existing_files "certs/${base}.crt" "private/${base}.key" "csr/${base}.csr" "config/${base}.cnf"
        fi
    fi

    mv "$stg_cnf" "config/${base}.cnf"
    if [[ "$keep_key" == false ]]; then
        mv "$stg_key" "private/${base}.key"
    fi
    mv "$stg_csr" "csr/${base}.csr"
    mv "$stg_crt" "certs/${base}.crt"
    cleanup_staging

    echo "Intermediate CA ready: certs/${base}.crt"
}

function create_leaf_cert {
    local mode="${1:-server}" # server, client, mtls
    ensure_dirs
    reset_parsed_config

    local leafs=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && leafs+=("$line")
    done < <(list_leafs)

    local domain="" base="" use_c="" use_o="" is_update=false
    local prompt_label="Domain or IP (e.g. app.lan, 192.168.1.10, or ::1)"
    local allow_spaces="false"
    if [[ "$mode" == "client" ]]; then
        prompt_label="Client Common Name (e.g. alice or service-client)"
        allow_spaces="true"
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
        read -r -p "Do you want to (c)reate NEW, (u)pdate/renew existing, (r)euse config, or (q)uit? [c/u/r/q]: " action || return
        case "$action" in
            [Uu])
                is_update=true
                PS3="Select Certificate to update/renew: "
                select l in "${leafs[@]}"; do
                    if [[ -n "$l" ]]; then
                        base="${l%.crt}"
                        if [[ -f "config/${base}.cnf" ]] && parse_config "config/${base}.cnf"; then
                            domain="${PARSE_CN:-$base}"
                            use_c="$PARSE_C"
                            use_o="$PARSE_O"
                        elif parse_cert_metadata "certs/${l}"; then
                            echo "[INFO]: Config file missing; loaded Subject and SANs directly from certs/${l}."
                            domain="${PARSE_CN:-$base}"
                            use_c="$PARSE_C"
                            use_o="$PARSE_O"
                        else
                            domain="$base"
                        fi

                        # Preserve original certificate EKU type unless user intentionally converts it
                        local orig_mode
                        orig_mode=$(detect_leaf_mode "certs/${l}")
                        if [[ "$orig_mode" != "$mode" ]]; then
                            echo "[WARN]: Existing certificate '${l}' is type '${orig_mode}', but you opened '${mode}' mode."
                            local keep_type=""
                            read -r -p "Keep original type '${orig_mode}'? [Y/n]: " keep_type || return
                            if [[ ! "$keep_type" =~ ^[Nn] ]]; then
                                mode="$orig_mode"
                                [[ "$mode" == "client" ]] && allow_spaces="true"
                            fi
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
                        local ref_base="${l%.crt}"
                        if [[ -f "config/${ref_base}.cnf" ]]; then
                            parse_config "config/${ref_base}.cnf" || return
                        else
                            parse_cert_metadata "certs/${l}" || return
                        fi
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
    validate_name "$domain" "$allow_spaces" || return
    if [[ -z "$base" ]]; then
        base=$(to_file_base "$domain")
    fi

    # Prevent overwriting a CA or silently clobbering an existing leaf in create mode
    if is_ca_cert "certs/${base}.crt"; then
        echo "[ERR]: '${base}' is an existing CA certificate. Refusing to overwrite a CA with a leaf certificate." >&2
        return 1
    fi
    if [[ "$is_update" == false && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        echo "[ERR]: A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate." >&2
        return 1
    fi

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

    collect_sans "$domain" "$mode" || return

    # Select eligible Signing CA (if updating, detect previous issuer first)
    echo "------------------------------------------------"
    local parent_crt=""
    if [[ "$is_update" == true && -f "certs/${base}.crt" ]]; then
        local prev_ca=""
        prev_ca=$(resolve_ca_chain "certs/${base}.crt" | head -n 1 || true)
        if [[ -n "$prev_ca" && -f "private/${prev_ca%.crt}.key" ]] && ! is_cert_expired "certs/${prev_ca}"; then
            local use_prev=""
            read -r -p "Previous signing CA detected: ${prev_ca}. Reuse it? [Y/n]: " use_prev || return
            if [[ ! "$use_prev" =~ ^[Nn] ]]; then
                parent_crt="$prev_ca"
            fi
        fi
    fi

    if [[ -z "$parent_crt" ]]; then
        parent_crt=$(select_ca all "Select the Signing CA (Root or Intermediate):" "signing_leaf") || return
    fi

    local parent_name="${parent_crt%.crt}"
    local parent_key="private/${parent_name}.key"
    warn_if_outlives_parent "$parent_crt" "$LEAF_DAYS"

    local keep_key=false
    if [[ "$is_update" == true && -f "private/${base}.key" ]]; then
        local key_choice=""
        read -r -p "Key action: (k)eep existing key [Renew] or (n)ew key [Rekey]? [n/k] (default: n): " key_choice || return
        if [[ "$key_choice" =~ ^[Kk] ]]; then
            keep_key=true
        fi
    fi

    ask_subject_details "${use_c:-$DEFAULT_C}" "${use_o:-$DEFAULT_O}" || return

    local enc=""
    if [[ "$keep_key" == false ]]; then
        enc=$(get_enc_opt "n") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"
    local stg_crt="${STAGING_DIR}/${base}.crt"
    local key_for_req="$stg_key"

    generate_cnf "$mode" "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O" "$stg_cnf"

    if [[ "$keep_key" == true ]]; then
        key_for_req="private/${base}.key"
        echo "Reusing existing private key: $key_for_req"
    else
        echo "Generating private key (${KEY_TYPE})..."
        local enc_args=()
        [[ -n "$enc" ]] && enc_args+=("$enc")
        if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "$stg_key" "${enc_args[@]+${enc_args[@]}}" ); then
            echo "[ERR]: Failed to generate private key. Existing files left untouched." >&2
            cleanup_staging
            return 1
        fi
    fi

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "$key_for_req" \
        -config "$stg_cnf" \
        -out "$stg_csr"; then
        echo "[ERR]: Failed to generate CSR. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    echo "Signing certificate (${LEAF_DAYS} days, ${DIGEST#-}, type: ${mode})..."
    if ! openssl x509 -req "$DIGEST" \
        -in "$stg_csr" \
        -CA "certs/${parent_crt}" \
        -CAkey "$parent_key" \
        -CAserial "config/${parent_name}.srl" -CAcreateserial \
        -extfile "$stg_cnf" \
        -extensions "$ext" \
        -days "$LEAF_DAYS" \
        -out "$stg_crt"; then
        echo "[ERR]: Failed to sign certificate. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    # Commit atomically
    if [[ "$is_update" == true ]]; then
        if [[ "$keep_key" == true ]]; then
            backup_existing_files "certs/${base}.crt" "csr/${base}.csr" "config/${base}.cnf"
        else
            backup_existing_files "certs/${base}.crt" "private/${base}.key" "csr/${base}.csr" "config/${base}.cnf"
        fi
    fi

    mv "$stg_cnf" "config/${base}.cnf"
    if [[ "$keep_key" == false ]]; then
        mv "$stg_key" "private/${base}.key"
    fi
    mv "$stg_csr" "csr/${base}.csr"
    mv "$stg_crt" "certs/${base}.crt"
    cleanup_staging

    echo "Certificate generated: certs/${base}.crt"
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

    echo "------------------------------------------------"
    echo "External CA CSR Options:"
    echo " 1) Generate Server CSR (serverAuth)"
    echo " 2) Generate Client CSR (clientAuth)"
    echo " 3) Generate Dual-Purpose mTLS CSR (serverAuth, clientAuth)"
    echo " 4) Import signed certificate for an existing CSR"
    echo "------------------------------------------------"
    local ctype=""
    read -r -p "Select option [1-4]: " ctype || return

    if [[ "$ctype" == "4" ]]; then
        import_signed_cert
        return
    fi

    local csr_mode="" allow_spaces="false"
    case "$ctype" in
        1) csr_mode="csr_server" ;;
        2) csr_mode="csr_client"; allow_spaces="true" ;;
        3) csr_mode="csr_mtls" ;;
        *) echo "Operation cancelled."; return ;;
    esac

    local domain=""
    read -r -p "Domain, IP, or Client CN (e.g. app.lan): " domain || return
    if [[ -z "$domain" ]]; then echo "Operation cancelled."; return; fi
    validate_name "$domain" "$allow_spaces" || return
    local base
    base=$(to_file_base "$domain")

    if is_ca_cert "certs/${base}.crt"; then
        echo "[ERR]: '${base}' is an existing CA. Choose a different name." >&2
        return 1
    fi

    local keep_key=false
    if [[ -f "certs/${base}.crt" ]]; then
        echo "[WARN]: A certificate 'certs/${base}.crt' already exists for '${base}'."
        echo "        Generating a new private key would mismatch the existing certificate."
        if [[ -f "private/${base}.key" ]]; then
            local kchoice=""
            read -r -p "Reuse existing private key for the CSR? [Y/n]: " kchoice || return
            if [[ "$kchoice" =~ ^[Nn] ]]; then
                echo "Operation cancelled to avoid breaking certs/${base}.crt. Use a different name."
                return 1
            fi
            keep_key=true
        else
            echo "[ERR]: Refusing to overwrite state for existing certificate '${base}'." >&2
            return 1
        fi
    elif [[ -f "private/${base}.key" ]]; then
        local kchoice=""
        read -r -p "Private key 'private/${base}.key' already exists. (k)eep it or (n)ew key? [k/n]: " kchoice || return
        if [[ ! "$kchoice" =~ ^[Nn] ]]; then
            keep_key=true
        fi
    fi

    collect_sans "$domain" "$csr_mode" || return
    ask_subject_details "$DEFAULT_C" "$DEFAULT_O" || return

    local enc=""
    if [[ "$keep_key" == false ]]; then
        enc=$(get_enc_opt "n") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"
    local key_for_req="$stg_key"

    generate_cnf "$csr_mode" "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O" "$stg_cnf"

    if [[ "$keep_key" == true ]]; then
        key_for_req="private/${base}.key"
        echo "Reusing existing private key: $key_for_req"
    else
        echo "Generating private key (${KEY_TYPE})..."
        local enc_args=()
        [[ -n "$enc" ]] && enc_args+=("$enc")
        if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "$stg_key" "${enc_args[@]+${enc_args[@]}}" ); then
            echo "[ERR]: Failed to generate private key. Existing files left untouched." >&2
            cleanup_staging
            return 1
        fi
    fi

    echo "Generating CSR with embedded extensions (${DIGEST#-})..."
    if ! openssl req -new "$DIGEST" \
        -key "$key_for_req" \
        -config "$stg_cnf" \
        -reqexts req_ext \
        -out "$stg_csr"; then
        echo "[ERR]: Failed to generate CSR. Existing files left untouched." >&2
        cleanup_staging
        return 1
    fi

    if [[ "$keep_key" == true ]]; then
        backup_existing_files "csr/${base}.csr" "config/${base}.cnf"
    else
        backup_existing_files "private/${base}.key" "csr/${base}.csr" "config/${base}.cnf"
    fi

    mv "$stg_cnf" "config/${base}.cnf"
    if [[ "$keep_key" == false ]]; then
        mv "$stg_key" "private/${base}.key"
    fi
    mv "$stg_csr" "csr/${base}.csr"
    cleanup_staging

    echo "CSR created: csr/${base}.csr"
}

function import_signed_cert {
    ensure_dirs

    shopt -s nullglob
    local csr_files=(csr/*.csr)
    shopt -u nullglob

    if (( ${#csr_files[@]} == 0 )); then
        echo "[ERR]: No CSRs found in csr/." >&2
        return 1
    fi

    local options=() f
    for f in "${csr_files[@]}"; do
        options+=("$(basename "$f")")
    done

    echo "Select the CSR matching the signed certificate:"
    local chosen_csr=""
    PS3="Select CSR: "
    select chosen_csr in "${options[@]}"; do
        if [[ -n "$chosen_csr" ]]; then
            break
        else
            echo "Invalid selection."
        fi
    done
    [[ -n "$chosen_csr" ]] || return

    local base="${chosen_csr%.csr}"
    local key_path="private/${base}.key"
    if [[ ! -f "$key_path" ]]; then
        echo "[ERR]: Matching private key '$key_path' not found." >&2
        return 1
    fi

    local src_crt=""
    read -r -p "Path to signed certificate file (.crt/.pem): " src_crt || return
    src_crt=$(trim_ws "$src_crt")
    if [[ ! -f "$src_crt" ]]; then
        echo "[ERR]: File '$src_crt' not found." >&2
        return 1
    fi

    if ! openssl x509 -in "$src_crt" -noout >/dev/null 2>&1; then
        echo "[ERR]: '$src_crt' is not a valid PEM X.509 certificate." >&2
        return 1
    fi

    echo "Verifying certificate public key matches '$key_path'..."
    if ! certs_pubkey_match "$src_crt" "$key_path"; then
        echo "[ERR]: Public key mismatch! '$src_crt' does NOT match '$key_path'." >&2
        return 1
    fi

    if [[ -f "certs/${base}.crt" ]]; then
        backup_existing_files "certs/${base}.crt"
    fi

    cp "$src_crt" "certs/${base}.crt"
    echo "Signed certificate verified and imported: certs/${base}.crt"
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

    if ! certs_pubkey_match "certs/${leaf_crt}" "private/${base}.key"; then
        echo "[ERR]: Public key of 'certs/${leaf_crt}' does NOT match 'private/${base}.key' (or key is unreadable)." >&2
        return 1
    fi

    # Attempt strict automatic issuer chain resolution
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

    # Verify full chain integrity (catches pathlen violations, expired CAs, etc.)
    begin_staging || return 1
    local ca_bundle_tmp="${STAGING_DIR}/ca_bundle.pem"
    local inter_bundle_tmp="${STAGING_DIR}/inter_bundle.pem"
    local root_tmp="${STAGING_DIR}/root.pem"
    local stg_fullchain="${STAGING_DIR}/${base}-fullchain.crt"
    local stg_p12="${STAGING_DIR}/${base}.p12"

    : > "$ca_bundle_tmp"
    : > "$inter_bundle_tmp"
    : > "$root_tmp"

    local ca_file ca_subj ca_iss has_inter=false has_root=false
    for ca_file in "${chain_cas[@]}"; do
        cat "certs/${ca_file}" >> "$ca_bundle_tmp"
        ca_subj=$(get_cert_dn_field "certs/${ca_file}" subject)
        ca_iss=$(get_cert_dn_field "certs/${ca_file}" issuer)
        if [[ -n "$ca_subj" && "$ca_subj" == "$ca_iss" ]]; then
            cat "certs/${ca_file}" >> "$root_tmp"
            has_root=true
        else
            cat "certs/${ca_file}" >> "$inter_bundle_tmp"
            has_inter=true
        fi
    done

    if [[ "$has_root" == true ]]; then
        local verify_args=(-CAfile "$root_tmp")
        [[ "$has_inter" == true ]] && verify_args+=(-untrusted "$inter_bundle_tmp")
        if ! openssl verify "${verify_args[@]}" "certs/${leaf_crt}" >/dev/null 2>&1; then
            echo "[WARN]: Full chain verification FAILED (e.g. pathlen violation or expired certificate)!" >&2
            openssl verify "${verify_args[@]}" "certs/${leaf_crt}" >&2 || true
        fi
    fi

    # Build fullchain (RFC 8446: leaf + intermediates only; never include self-signed Root CA)
    cat "certs/${leaf_crt}" > "$stg_fullchain"
    if [[ "$has_inter" == true ]]; then
        cat "$inter_bundle_tmp" >> "$stg_fullchain"
    else
        echo "[INFO]: Leaf is signed directly by Root CA (no intermediates); fullchain contains only the leaf certificate (Root CA excluded per RFC 8446)."
    fi

    # Keystore for Tomcat / Java (PKCS#12) with full CA chain embedded, stored in keystores/ (0700)
    local alias_name=""
    read -r -p "PKCS#12 friendly alias name [${base}]: " alias_name || { cleanup_staging; return; }
    alias_name="${alias_name:-$base}"

    echo "Creating PKCS#12 Keystore..."
    if ! ( umask 077 && openssl pkcs12 -export \
        -in "certs/${leaf_crt}" \
        -inkey "private/${base}.key" \
        -certfile "$ca_bundle_tmp" \
        -name "$alias_name" \
        -out "$stg_p12" ); then
        echo "[ERR]: Failed to create PKCS#12 keystore." >&2
        cleanup_staging
        return 1
    fi

    mv "$stg_fullchain" "certs/${base}-fullchain.crt"
    mv "$stg_p12" "keystores/${base}.p12"
    cleanup_staging

    echo "Fullchain created: certs/${base}-fullchain.crt"
    echo "PKCS#12 Keystore created: keystores/${base}.p12"
}

function inventory_and_verify {
    if [[ ! -d "certs" ]]; then
        echo "No certs/ directory found."
        return
    fi

    shopt -s nullglob
    local crt_files=(certs/*.crt)
    shopt -u nullglob

    if (( ${#crt_files[@]} == 0 )); then
        echo "No certificates found in certs/."
        return
    fi

    printf "%-28s %-10s %-10s %-12s %s\n" "CERTIFICATE" "TYPE" "STATUS" "CHAIN" "EXPIRES"
    printf "%-28s %-10s %-10s %-12s %s\n" "----------------------------" "----------" "----------" "------------" "------------------------"

    local f fname cert_type status chain_status exp_date rem_days
    for f in "${crt_files[@]}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        fname=$(basename "$f")
        if ! openssl x509 -in "$f" -noout >/dev/null 2>&1; then
            printf "%-28s %-10s %-10s %-12s %s\n" "$fname" "INVALID" "CORRUPT" "N/A" "-"
            continue
        fi

        exp_date=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)

        if is_cert_expired "$f"; then
            status="EXPIRED"
        elif rem_days=$(get_cert_remaining_days "$f") && (( rem_days < 30 )); then
            status="EXPIRING"
        else
            status="VALID"
        fi

        if is_ca_cert "$f"; then
            local subj iss
            subj=$(get_cert_dn_field "$f" subject)
            iss=$(get_cert_dn_field "$f" issuer)
            if [[ "$subj" == "$iss" ]]; then
                cert_type="Root CA"
                chain_status="SELF-SIGNED"
            else
                cert_type="Inter CA"
            fi
        else
            local lm
            lm=$(detect_leaf_mode "$f")
            case "$lm" in
                server) cert_type="Server" ;;
                client) cert_type="Client" ;;
                mtls)   cert_type="mTLS" ;;
            esac
        fi

        if [[ "$cert_type" != "Root CA" ]]; then
            local chain=() line
            while IFS= read -r line; do
                [[ -n "$line" ]] && chain+=("$line")
            done < <(resolve_ca_chain "$f")

            if (( ${#chain[@]} == 0 )); then
                chain_status="UNTRUSTED"
            else
                begin_staging || return 1
                local root_f="${STAGING_DIR}/r.pem" inter_f="${STAGING_DIR}/i.pem"
                : > "$root_f"; : > "$inter_f"
                local cf cs ci has_r=false has_i=false
                for cf in "${chain[@]}"; do
                    cs=$(get_cert_dn_field "certs/${cf}" subject)
                    ci=$(get_cert_dn_field "certs/${cf}" issuer)
                    if [[ "$cs" == "$ci" ]]; then
                        cat "certs/${cf}" >> "$root_f"; has_r=true
                    else
                        cat "certs/${cf}" >> "$inter_f"; has_i=true
                    fi
                done
                if [[ "$has_r" == true ]]; then
                    local vargs=(-CAfile "$root_f")
                    [[ "$has_i" == true ]] && vargs+=(-untrusted "$inter_f")
                    if openssl verify "${vargs[@]}" "$f" >/dev/null 2>&1; then
                        chain_status="OK"
                    else
                        chain_status="FAILED"
                    fi
                else
                    chain_status="INCOMPLETE"
                fi
                cleanup_staging
            fi
        fi

        printf "%-28s %-10s %-10s %-12s %s\n" "$fname" "$cert_type" "$status" "$chain_status" "$exp_date"
    done
}

function revoke_and_gencrl {
    ensure_dirs

    local candidates=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && candidates+=("$line")
    done < <(list_leafs; list_cas inter)

    if (( ${#candidates[@]} == 0 )); then
        echo "[ERR]: No revocable certificates (leaf or intermediate) found in certs/." >&2
        return 1
    fi

    echo "Select the certificate to revoke:"
    local target_crt=""
    PS3="Select Certificate: "
    select target_crt in "${candidates[@]}"; do
        if [[ -n "$target_crt" ]]; then
            break
        else
            echo "Invalid selection."
        fi
    done
    [[ -n "$target_crt" ]] || return

    # Identify signing CA
    local issuer_ca=""
    issuer_ca=$(resolve_ca_chain "certs/${target_crt}" | head -n 1 || true)
    if [[ -z "$issuer_ca" ]]; then
        echo "[WARN]: Could not automatically determine signing CA for '${target_crt}'."
        issuer_ca=$(select_ca all "Select the signing CA to issue the CRL:" "signing_leaf") || return
    else
        echo "Detected signing CA: ${issuer_ca}"
    fi

    local ca_name="${issuer_ca%.crt}"
    local ca_key="private/${ca_name}.key"
    if [[ ! -f "$ca_key" ]]; then
        echo "[ERR]: Private key for CA '${ca_name}' not found at '${ca_key}'." >&2
        return 1
    fi

    local confirm=""
    read -r -p "Revoke '${target_crt}' and update CRL 'certs/${ca_name}.crl'? [y/N]: " confirm || return
    if [[ ! "$confirm" =~ ^[Yy] ]]; then
        echo "Operation cancelled."
        return
    fi

    local db_dir="config/ca_db/${ca_name}"
    mkdir -p "$db_dir"
    [[ -f "${db_dir}/index.txt" ]] || : > "${db_dir}/index.txt"
    [[ -f "${db_dir}/crlnumber" ]] || echo "01" > "${db_dir}/crlnumber"

    begin_staging || return 1
    local ca_cnf="${STAGING_DIR}/crl.cnf"
    local stg_crl="${STAGING_DIR}/${ca_name}.crl"
    local md_name="${DIGEST#-}"

    cat > "$ca_cnf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
database = ${db_dir}/index.txt
crlnumber = ${db_dir}/crlnumber
default_md = ${md_name}
default_crl_days = ${CRL_DAYS}
certificate = certs/${issuer_ca}
private_key = ${ca_key}
EOF

    echo "Revoking certificate '${target_crt}'..."
    if ! openssl ca -batch -config "$ca_cnf" -revoke "certs/${target_crt}"; then
        echo "[ERR]: Failed to revoke certificate." >&2
        cleanup_staging
        return 1
    fi

    echo "Generating CRL (valid ${CRL_DAYS} days)..."
    if ! openssl ca -batch -config "$ca_cnf" -gencrl -out "$stg_crl"; then
        echo "[ERR]: Failed to generate CRL." >&2
        cleanup_staging
        return 1
    fi

    mv "$stg_crl" "certs/${ca_name}.crl"
    cleanup_staging
    echo "Certificate revoked and CRL updated: certs/${ca_name}.crl"
}

# --- Interactive Menu ---

function show_menu {
    echo "------------------------------------------------"
    echo "      PKI AUTOMATION TOOL - OPENSSL             "
    echo "------------------------------------------------"
    echo " 1) Create / Renew Root CA"
    echo " 2) Create / Renew Intermediate CA"
    echo " 3) Create / Renew HTTPS/TLS Cert (Server)"
    echo " 4) Create / Renew mTLS Cert (Client / Dual)"
    echo " 5) External CA CSR (Generate / Import Cert)"
    echo " 6) Create Keystore (PKCS#12) & Fullchain"
    echo " 7) Inventory & Verify Certificates"
    echo " 8) Revoke Certificate & Generate CRL"
    echo " 9) Check HTTPS Certificate Expiry (host:port)"
    echo "10) Update Toolset"
    echo " q) Quit"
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
            7) inventory_and_verify ;;
            8) revoke_and_gencrl ;;
            9)
                host_in=""
                port_in=""
                read -r -p "Host [localhost]: " host_in || continue
                read -r -p "Port to check: " port_in || continue
                check_cert "$port_in" "${host_in:-localhost}"
                ;;
            10) update_repo true ;;
            [Qq]) exit 0 ;;
            *) echo "Invalid option." ;;
        esac
        echo ""
    done
fi
