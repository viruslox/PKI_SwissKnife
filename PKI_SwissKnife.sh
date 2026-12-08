#!/usr/bin/env bash

# PKI SwissKnife - OpenSSL PKI Automation Toolset
#
# Usage:
#   ./PKI_SwissKnife.sh [option]
#   ./PKI_SwissKnife.sh (interactive mode)

set -uo pipefail

# --- Standardized SwissKnife Logging & Formatting Helpers ---

log_info() { printf '[INFO]: %s\n' "$*"; }
log_ok()   { printf '[OK]: %s\n' "$*"; }
log_warn() { printf '[WARN]: %s\n' "$*" >&2; }
log_err()  { printf '[ERR]: %s\n' "$*" >&2; }

print_header() {
    echo ""
    echo "================================================"
    echo "  $*"
    echo "================================================"
}

print_section() {
    echo "--- $* ---"
}

# --- Configuration & Environment Validation ---

_resolve_script_dir() {
    local src="$1" resolved=""
    if command -v readlink >/dev/null 2>&1; then
        resolved="$(readlink -f "$src" 2>/dev/null || true)"
    fi
    if [[ -n "$resolved" ]]; then
        dirname -- "$resolved"
    else
        (cd -P -- "$(dirname -- "$src")" && pwd)
    fi
}

SCRIPT_DIR="$(_resolve_script_dir "${BASH_SOURCE[0]}")"
CALLER_PWD="$PWD"

# Resolve HOME safely for minimal/cron/systemd environments under set -u
if [[ -z "${HOME:-}" ]]; then
    HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || true)"
fi

expand_user_path() {
    local p="$1"
    local home_dir="${HOME:-}"
    if [[ "$p" == "~" && -n "$home_dir" ]]; then
        printf '%s' "$home_dir"
    elif [[ "$p" == "~/"* && -n "$home_dir" ]]; then
        printf '%s/%s' "${home_dir%/}" "${p#\~/}"
    else
        printf '%s' "$p"
    fi
}

# Canonicalize any path against CALLER_PWD without dereferencing leaf symlinks
canonicalize_path() {
    local target
    target="$(expand_user_path "$1")"
    [[ -z "$target" ]] && return 0
    if [[ "$target" != /* ]]; then
        target="${CALLER_PWD%/}/${target}"
    fi
    if command -v realpath >/dev/null 2>&1; then
        local rp=""
        rp="$(realpath -s -m -- "$target" 2>/dev/null || true)"
        if [[ -n "$rp" ]]; then
            printf '%s' "$rp"
            return 0
        fi
    fi
    local cur="$target" suffix="" base real_cur
    while [[ "$cur" != "/" && ( ! -d "$cur" || -L "$cur" ) ]]; do
        base="$(basename -- "$cur")"
        suffix="${suffix:+/${suffix}}"
        suffix="${base}${suffix}"
        cur="$(dirname -- "$cur")"
    done
    real_cur="$(cd -P -- "$cur" 2>/dev/null && pwd || printf '%s' "$cur")"
    if [[ -z "$suffix" ]]; then
        printf '%s' "$real_cur"
    elif [[ "$real_cur" == "/" ]]; then
        printf '/%s' "$suffix"
    else
        printf '%s/%s' "$real_cur" "$suffix"
    fi
}

# Standardized VLX_SwissTools paths:
# - Hidden config dir: ~/.VLX_SwissTools/PKI_SwissKnife (mode 0700)
# - Visible data dir:  ~/VLX_SwissTools/PKI_SwissKnife  (configurable via PKI_DIR in .conf)
if [[ -z "${VLX_CONF_HOME:-}" || -z "${VLX_DATA_HOME:-}" ]]; then
    if [[ -z "${HOME:-}" ]]; then
        log_err "HOME is unset and VLX_CONF_HOME/VLX_DATA_HOME are not configured."
        exit 1
    fi
fi
VLX_CONF_HOME="$(canonicalize_path "${VLX_CONF_HOME:-${HOME}/.VLX_SwissTools}")"
VLX_DATA_HOME="$(canonicalize_path "${VLX_DATA_HOME:-${HOME}/VLX_SwissTools}")"
VLX_CONF_DIR="${VLX_CONF_HOME}/PKI_SwissKnife"
DEFAULT_PKI_DIR="${VLX_DATA_HOME}/PKI_SwissKnife"
PKI_CONF_FILE="$(canonicalize_path "${PKI_CONF_FILE:-${VLX_CONF_DIR}/PKI_SwissKnife.conf}")"

# Capture explicit caller environment overrides before loading saved config
_ENV_PKI_DIR="${PKI_DIR:-}"
_ENV_KEY_TYPE="${KEY_TYPE:-}"
_ENV_EC_CURVE="${EC_CURVE:-}"
_ENV_RSA_BITS="${RSA_BITS:-}"
_ENV_DIGEST="${DIGEST:-}"
_ENV_ROOT_DAYS="${ROOT_DAYS:-}"
_ENV_INTER_DAYS="${INTER_DAYS:-}"
_ENV_LEAF_DAYS="${LEAF_DAYS:-}"
_ENV_CRL_DAYS="${CRL_DAYS:-}"
_ENV_DEFAULT_C="${DEFAULT_C:-}"
_ENV_DEFAULT_O="${DEFAULT_O:-}"

PKI_DIR="${PKI_DIR:-}"
KEY_TYPE="${KEY_TYPE:-ec}"
EC_CURVE="${EC_CURVE:-secp384r1}"
RSA_BITS="${RSA_BITS:-4096}"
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
CA_CACHE_LOADED="false"
CA_CACHE_FILES=()
CA_CACHE_SUBJS=()

validate_positive_int() {
    local val="$1" name="$2" min="${3:-1}"
    if [[ ! "$val" =~ ^(0|[1-9][0-9]{0,8})$ ]] || (( 10#$val < min )); then
        log_err "Invalid ${name}='${val}'. Must be an integer >= ${min}."
        exit 1
    fi
}

check_dependencies() {
    if ! command -v openssl >/dev/null 2>&1; then
        log_err "'openssl' is required but was not found in PATH."
        exit 1
    fi
}

check_conf_security() {
    local target="$1"

    if [[ -L "$target" ]]; then
        log_err "Refusing to trust symlinked config file '$target'."
        exit 1
    fi

    local perms owner cur_uid
    perms="$(stat -c '%a' "$target" 2>/dev/null || stat -f '%Lp' "$target" 2>/dev/null || true)"
    owner="$(stat -c '%u' "$target" 2>/dev/null || stat -f '%u' "$target" 2>/dev/null || true)"
    if [[ -z "$perms" || ! "$perms" =~ ^[0-7]+$ || -z "$owner" || ! "$owner" =~ ^[0-9]+$ ]]; then
        log_err "Could not verify security attributes (permissions/ownership) of '$target'."
        exit 1
    fi
    cur_uid="$(id -u)"
    if [[ "$owner" != "$cur_uid" && "$owner" != "0" ]]; then
        log_err "Refusing to trust config file '$target' owned by UID $owner (expected UID $cur_uid or root)."
        exit 1
    fi
    local mode=$((8#$perms))
    if (( (mode & 8#022) != 0 )); then
        log_err "Refusing to trust group/world-writable config file '$target' (mode $perms). Inspect its contents and run: chmod 600 '$target'"
        exit 1
    fi
    if (( (mode & 8#044) != 0 )); then
        log_warn "Config file '$target' is readable by group/others (mode $perms). Tightening to 600..."
        chmod 600 "$target" 2>/dev/null || log_warn "Could not tighten permissions on '$target'."
    fi
}

load_pki_config() {
    if [[ -f "$PKI_CONF_FILE" || -L "$PKI_CONF_FILE" ]]; then
        check_conf_security "$PKI_CONF_FILE"
        # shellcheck disable=SC1090
        source "$PKI_CONF_FILE" || {
            log_err "Failed to load configuration file '$PKI_CONF_FILE'."
            exit 1
        }
        # Explicit environment overrides always take precedence over saved config
        [[ -n "$_ENV_PKI_DIR" ]]    && PKI_DIR="$_ENV_PKI_DIR"
        [[ -n "$_ENV_KEY_TYPE" ]]   && KEY_TYPE="$_ENV_KEY_TYPE"
        [[ -n "$_ENV_EC_CURVE" ]]   && EC_CURVE="$_ENV_EC_CURVE"
        [[ -n "$_ENV_RSA_BITS" ]]   && RSA_BITS="$_ENV_RSA_BITS"
        [[ -n "$_ENV_DIGEST" ]]     && DIGEST="$_ENV_DIGEST"
        [[ -n "$_ENV_ROOT_DAYS" ]]  && ROOT_DAYS="$_ENV_ROOT_DAYS"
        [[ -n "$_ENV_INTER_DAYS" ]] && INTER_DAYS="$_ENV_INTER_DAYS"
        [[ -n "$_ENV_LEAF_DAYS" ]]  && LEAF_DAYS="$_ENV_LEAF_DAYS"
        [[ -n "$_ENV_CRL_DAYS" ]]   && CRL_DAYS="$_ENV_CRL_DAYS"
        [[ -n "$_ENV_DEFAULT_C" ]]  && DEFAULT_C="$_ENV_DEFAULT_C"
        [[ -n "$_ENV_DEFAULT_O" ]]  && DEFAULT_O="$_ENV_DEFAULT_O"
    fi
}

save_pki_config() {
    local target_dir="$1"
    local conf_dir had_conf="false"
    conf_dir="$(dirname -- "$PKI_CONF_FILE")"
    [[ -f "$PKI_CONF_FILE" ]] && had_conf="true"

    if [[ -L "$PKI_CONF_FILE" ]]; then
        log_err "Refusing to overwrite symlinked config file '$PKI_CONF_FILE'."
        return 1
    fi

    if ! (
        umask 077
        if [[ ! -d "$conf_dir" ]]; then
            mkdir -p "$conf_dir" && chmod 700 "$conf_dir" || exit 1
        elif [[ -O "$conf_dir" ]]; then
            chmod go-rwx "$conf_dir" 2>/dev/null || true
        fi

        tmp_conf="$(mktemp "${conf_dir}/.pki-conf.XXXXXX")" || exit 1
        tmp_bak=""
        trap 'rm -f "$tmp_conf" "$tmp_bak"' EXIT

        quoted_dir="$(printf '%q' "$target_dir")"
        if [[ -f "$PKI_CONF_FILE" ]]; then
            # Preserve existing comments and non-PKI_DIR settings; update PKI_DIR in place or append
            NEW_PKI_LINE="PKI_DIR=${quoted_dir}" awk '
                BEGIN { updated = 0 }
                /^[[:space:]]*(export[[:space:]]+)?PKI_DIR=/ {
                    if (!updated) {
                        print ENVIRON["NEW_PKI_LINE"]
                        updated = 1
                    }
                    next
                }
                { print }
                END {
                    if (!updated) {
                        print ENVIRON["NEW_PKI_LINE"]
                    }
                }
            ' "$PKI_CONF_FILE" > "$tmp_conf" || exit 1
        else
            {
                printf '# PKI SwissKnife Configuration\n'
                printf '# Updated on %s\n\n' "$(date)"
                printf 'PKI_DIR=%s\n' "$quoted_dir"
            } > "$tmp_conf" || exit 1
        fi
        chmod 600 "$tmp_conf" || exit 1

        if [[ -f "$PKI_CONF_FILE" ]]; then
            tmp_bak="$(mktemp "${conf_dir}/.pki-bak.XXXXXX")" || exit 1
            cat -- "$PKI_CONF_FILE" > "$tmp_bak" || exit 1
            chmod 600 "$tmp_bak" || exit 1
            mv -f -- "$tmp_bak" "${PKI_CONF_FILE}.bak" || exit 1
            tmp_bak=""
        fi

        mv -f -- "$tmp_conf" "$PKI_CONF_FILE" || exit 1
        tmp_conf=""
    ); then
        log_err "Failed to save configuration to '$PKI_CONF_FILE'."
        return 1
    fi

    if [[ "$had_conf" == "true" ]]; then
        log_info "Previous configuration backed up (chmod 600) to: ${PKI_CONF_FILE}.bak"
    fi
    log_ok "Configuration saved to: ${PKI_CONF_FILE} (PKI_DIR=${target_dir})"
}

configure_pki_dir() {
    local is_first_run="${1:-false}"
    local cur_dir="${PKI_DIR:-$DEFAULT_PKI_DIR}"
    local input_dir=""

    if [[ "$is_first_run" == "true" ]]; then
        print_section "First-Run PKI Workspace Setup"
        echo "Settings are stored in: ${PKI_CONF_FILE}"
        echo "Choose where PKI certificates, keys, CSRs, and keystores should be stored."
        read -r -p "PKI Workspace Directory [${cur_dir}]: " input_dir || return 1
    else
        print_section "Configure PKI Directory"
        echo "Current PKI Directory: ${cur_dir}"
        read -r -p "PKI Workspace Directory [${cur_dir}] ('q' to cancel): " input_dir || return 1
    fi

    input_dir=$(trim_ws "$input_dir")
    if [[ "$is_first_run" != "true" && ( "$input_dir" == "q" || "$input_dir" == "Q" ) ]]; then
        echo "Operation cancelled."
        return 0
    fi
    input_dir="${input_dir:-$cur_dir}"
    input_dir="$(canonicalize_path "$input_dir")"
    if [[ -z "$input_dir" || "$input_dir" == "/" ]]; then
        log_err "Invalid PKI Directory '${input_dir}'."
        return 1
    fi

    if [[ "$is_first_run" != "true" && "$input_dir" == "$PKI_DIR" && -f "$PKI_CONF_FILE" ]]; then
        log_info "No changes made."
        return 0
    fi

    if ! mkdir -p "$input_dir"; then
        log_err "Could not create PKI Directory '${input_dir}'."
        return 1
    fi
    local resolved_dir
    resolved_dir="$(cd -P -- "$input_dir" && pwd)" || {
        log_err "Could not enter PKI Directory '${input_dir}'."
        return 1
    }

    save_pki_config "$resolved_dir" || return 1
    PKI_DIR="$resolved_dir"
    cd "$PKI_DIR" || return 1
    invalidate_ca_cache
    return 0
}

activate_pki_workspace() {
    # 1. Explicit PKI_DIR override via environment (ideal for multi-PKI or isolated test runs)
    if [[ -n "$_ENV_PKI_DIR" ]]; then
        local env_dir
        env_dir="$(canonicalize_path "$_ENV_PKI_DIR")"
        mkdir -p "$env_dir" || { log_err "Could not create PKI_DIR '${env_dir}'."; exit 1; }
        PKI_DIR="$(cd -P -- "$env_dir" && pwd)" || exit 1
        cd "$PKI_DIR" || exit 1
        return 0
    fi

    # 2. Loaded from ~/.VLX_SwissTools/PKI_SwissKnife/PKI_SwissKnife.conf
    if [[ -n "${PKI_DIR:-}" ]]; then
        local cfg_dir
        cfg_dir="$(canonicalize_path "$PKI_DIR")"
        mkdir -p "$cfg_dir" || { log_err "Could not create PKI_DIR '${cfg_dir}'."; exit 1; }
        PKI_DIR="$(cd -P -- "$cfg_dir" && pwd)" || exit 1
        cd "$PKI_DIR" || exit 1
        return 0
    fi

    # 3. First run (no saved config yet): ask interactively if TTY; otherwise defer creation until an operation runs
    if [[ -t 0 ]]; then
        if ! configure_pki_dir "true"; then
            log_err "PKI workspace setup cancelled."
            exit 1
        fi
    else
        PKI_DIR="$DEFAULT_PKI_DIR"
        if [[ -d "$PKI_DIR" ]]; then
            PKI_DIR="$(cd -P -- "$PKI_DIR" && pwd)" || exit 1
            cd "$PKI_DIR" || exit 1
        fi
    fi
}

init_config() {
    check_dependencies
    load_pki_config

    case "${KEY_TYPE,,}" in
        ec)
            KEY_TYPE="ec"
            if ! openssl ecparam -name "$EC_CURVE" -noout >/dev/null 2>&1; then
                log_err "Unsupported EC_CURVE '${EC_CURVE}'."
                exit 1
            fi
            KEY_PARAM=(-algorithm EC -pkeyopt "ec_paramgen_curve:${EC_CURVE}")
            DIGEST="${DIGEST:--sha384}"
            ;;
        rsa)
            KEY_TYPE="rsa"
            validate_positive_int "$RSA_BITS" "RSA_BITS" 2048
            KEY_PARAM=(-algorithm RSA -pkeyopt "rsa_keygen_bits:${RSA_BITS}")
            DIGEST="${DIGEST:--sha256}"
            ;;
        *)
            log_err "Unsupported KEY_TYPE '${KEY_TYPE}'. Use 'ec' or 'rsa'."
            exit 1
            ;;
    esac

    # Normalize DIGEST so both 'sha512' and '-sha512' work identically, and reject non-digest flags (e.g. 'hex', 'list')
    local digest_name="${DIGEST#-}"
    digest_name="${digest_name,,}"
    case "$digest_name" in
        sha224|sha256|sha384|sha512|sha3-224|sha3-256|sha3-384|sha3-512|sha512-256|sm3)
            DIGEST="-${digest_name}"
            ;;
        *)
            log_err "Unsupported DIGEST '${DIGEST#-}' (allowed: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512, sha512-256, sha224, sm3)."
            exit 1
            ;;
    esac
    if ! openssl dgst "$DIGEST" </dev/null >/dev/null 2>&1; then
        log_err "Digest '${DIGEST#-}' is not supported by this OpenSSL build."
        exit 1
    fi

    if ! is_valid_country "$DEFAULT_C"; then
        log_err "Invalid DEFAULT_C='${DEFAULT_C}'. Must be a 2-letter ISO country code."
        exit 1
    fi

    validate_positive_int "$ROOT_DAYS"  "ROOT_DAYS"  1
    validate_positive_int "$INTER_DAYS" "INTER_DAYS" 1
    validate_positive_int "$LEAF_DAYS"  "LEAF_DAYS"  1
    validate_positive_int "$CRL_DAYS"   "CRL_DAYS"   1
}

# --- Staging & Cleanup ---

cleanup_staging() {
    if [[ -n "${STAGING_DIR:-}" && -d "$STAGING_DIR" ]]; then
        rm -rf "$STAGING_DIR"
    fi
    STAGING_DIR=""
}

begin_staging() {
    cleanup_staging
    # Prefer staging inside PKI_DIR so commits are same-filesystem atomic renames
    if [[ -n "${PKI_DIR:-}" && -d "$PKI_DIR" && -w "$PKI_DIR" ]]; then
        STAGING_DIR=$(mktemp -d "${PKI_DIR}/.staging.XXXXXX") || STAGING_DIR=""
    fi
    if [[ -z "$STAGING_DIR" ]]; then
        STAGING_DIR=$(mktemp -d) || {
            log_err "Could not create temporary staging directory."
            return 1
        }
    fi
    chmod 700 "$STAGING_DIR"
}

trap cleanup_staging EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- String, IP & Name Validation Helpers ---

trim_ws() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

is_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    local octets=() o
    read -ra octets <<< "$ip"
    for o in "${octets[@]}"; do
        # Reject leading zeros (e.g. 01, 001) which OpenSSL rejects in IP SANs
        if [[ "$o" =~ ^0[0-9]+$ ]]; then
            return 1
        fi
        if (( 10#$o > 255 )); then
            return 1
        fi
    done
    return 0
}

is_ipv6() {
    local ip="$1"
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    [[ "$ip" == *:::* ]] && return 1
    if [[ "$ip" == :* && "$ip" != ::* ]]; then return 1; fi
    if [[ "$ip" == *: && "$ip" != *:: ]]; then return 1; fi

    local stripped="${ip/::/}"
    [[ "$stripped" == *::* ]] && return 1

    local has_double="false"
    [[ "$ip" == *::* ]] && has_double="true"

    local left="" right=""
    if [[ "$has_double" == "true" ]]; then
        left="${ip%%::*}"
        right="${ip#*::}"
    else
        left="$ip"
    fi

    local count=0 group IFS=':'
    if [[ -n "$left" ]]; then
        local lg=()
        read -ra lg <<< "$left"
        for group in "${lg[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            count=$((count + 1))
        done
    fi
    if [[ -n "$right" ]]; then
        local rg=()
        read -ra rg <<< "$right"
        for group in "${rg[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            count=$((count + 1))
        done
    fi

    if [[ "$has_double" == "true" ]]; then
        (( count < 8 ))
    else
        (( count == 8 ))
    fi
}

# Expand a valid IPv6 address to canonical lowercase 8x4 hex form for reliable deduplication
normalize_ipv6() {
    local ip
    ip=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    local left="" right="" lg=() rg=()
    local IFS=':'

    if [[ "$ip" == *::* ]]; then
        left="${ip%%::*}"
        right="${ip#*::}"
        [[ -n "$left" ]] && read -ra lg <<< "$left"
        [[ -n "$right" ]] && read -ra rg <<< "$right"
    else
        read -ra lg <<< "$ip"
    fi

    local missing=$(( 8 - ${#lg[@]} - ${#rg[@]} ))
    local full=() g i
    for g in "${lg[@]+${lg[@]}}"; do
        full+=("$(printf '%04x' "0x$g")")
    done
    for (( i = 0; i < missing; i++ )); do
        full+=("0000")
    done
    for g in "${rg[@]+${rg[@]}}"; do
        full+=("$(printf '%04x' "0x$g")")
    done

    local out=""
    for (( i = 0; i < ${#full[@]}; i++ )); do
        (( i > 0 )) && out+=":"
        out+="${full[$i]}"
    done
    printf '%s' "$out"
}

is_ip() {
    is_ipv4 "$1" || is_ipv6 "$1"
}

is_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

is_valid_country() {
    [[ "$1" =~ ^[A-Za-z]{2}$ ]]
}

# Validate a DNS SAN (optional single leading '*.', valid hostname characters, per-label hyphen checks, not numeric-only)
is_valid_dns_san() {
    local d="$1"
    [[ -n "$d" ]] || return 1
    [[ "$d" =~ [[:space:]] ]] && return 1

    local host="$d"
    if [[ "$host" == "*."* ]]; then
        host="${host#\*.}"
        [[ -n "$host" ]] || return 1
    fi
    # Reject any remaining '*', '..', leading/trailing '.' or '-'
    [[ "$host" == *"*"* || "$host" == *".."* ]] && return 1
    [[ "$host" == .* || "$host" == *. || "$host" == -* || "$host" == *- ]] && return 1
    [[ "$host" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
    # Reject invalid IPv4-like strings (e.g. 999.999.999.999 or 127.0.0.01)
    if [[ "$host" =~ ^[0-9.]+$ ]]; then
        return 1
    fi
    # Reject labels starting or ending with '-'
    local IFS='.'
    local labels=() lbl
    read -ra labels <<< "$host"
    for lbl in "${labels[@]}"; do
        [[ -n "$lbl" && "$lbl" != -* && "$lbl" != *- ]] || return 1
    done
    return 0
}

to_file_base() {
    local name="$1"
    # Replace ':' (e.g. IPv6 addresses) with '_' for portable filenames
    printf '%s' "${name//:/_}"
}

# Validate a Common Name / domain / IP.
# $2: allow_spaces ("true" for CA/client CNs, "false" for DNS hostnames)
validate_name() {
    local name="$1"
    local allow_spaces="${2:-true}"

    if [[ -z "$name" ]]; then
        log_err "Name cannot be empty."
        return 1
    fi
    if [[ "$name" != "$(trim_ws "$name")" ]]; then
        log_err "Name cannot have leading or trailing whitespace."
        return 1
    fi
    if [[ "$name" == *"/"* || "$name" == *"\\"* || "$name" == *".."* ]]; then
        log_err "Name cannot contain '/', '\\', or '..'."
        return 1
    fi
    if [[ "$name" == *-fullchain ]]; then
        log_err "Name cannot end with '-fullchain' (reserved suffix for exported fullchain bundles)."
        return 1
    fi
    if [[ "$name" == *"*"* ]]; then
        log_err "Do not include '*' in the base name. Enter the base domain (e.g. app.lan) and enable wildcard SAN when prompted."
        return 1
    fi

    if is_ip "$name"; then
        return 0
    fi

    if [[ "$name" == .* || "$name" == *. || "$name" == -* ]]; then
        log_err "Name cannot start with '.'/'-' or end with '.'."
        return 1
    fi

    if [[ "$allow_spaces" == "false" ]]; then
        if [[ "$name" =~ [[:space:]] ]]; then
            log_err "Hostnames/domains cannot contain spaces."
            return 1
        fi
        if [[ "$name" == *- ]]; then
            log_err "Hostnames/domains cannot end with '-'."
            return 1
        fi
        if [[ "$name" =~ ^[0-9.]+$ ]]; then
            log_err "'${name}' looks like a malformed IPv4 address (no leading zeros, octets 0-255)."
            return 1
        fi
        if ! is_valid_dns_san "$name"; then
            log_err "Name '${name}' is not a valid hostname (allowed: letters, digits, '.', '_', '-'; labels cannot start or end with '-')."
            return 1
        fi
    else
        if [[ ! "$name" =~ ^[A-Za-z0-9._\ -]+$ ]]; then
            log_err "Name contains unsupported characters. Allowed: letters, digits, '.', '_', '-', space."
            return 1
        fi
    fi
    return 0
}

escape_cnf_value() {
    local v="$1"
    v="${v//\\/\\\\}"
    v="${v//\$/\\\$}"
    v="${v//#/\\#}"
    printf '%s' "$v"
}

unescape_cnf_value() {
    local v="$1"
    v="${v//\\#/#}"
    v="${v//\\\$/\$}"
    v="${v//\\\\/\\}"
    printf '%s' "$v"
}

array_contains() {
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

ip_array_contains() {
    local needle="$1"
    shift
    local norm_needle="$needle"
    is_ipv6 "$needle" && norm_needle=$(normalize_ipv6 "$needle")

    local item norm_item
    for item in "$@"; do
        norm_item="$item"
        is_ipv6 "$item" && norm_item=$(normalize_ipv6 "$item")
        if [[ "$norm_item" == "$norm_needle" ]]; then
            return 0
        fi
    done
    return 1
}

parse_openssl_date_epoch() {
    local date_str="$1"
    local epoch=""

    # GNU date (Linux)
    if epoch=$(LC_ALL=C date -d "$date_str" +%s 2>/dev/null); then
        echo "$epoch"
        return 0
    fi

    # BSD date (macOS) - OpenSSL format: "Dec  3 22:34:49 2026 GMT"
    local normalized
    normalized=$(sed -E 's/[[:space:]]+/ /g' <<< "$(trim_ws "$date_str")")
    if epoch=$(LC_ALL=C date -j -u -f "%b %d %T %Y GMT" "$normalized" +%s 2>/dev/null); then
        echo "$epoch"
        return 0
    fi
    if epoch=$(LC_ALL=C date -j -u -f "%b %e %T %Y %Z" "$normalized" +%s 2>/dev/null); then
        echo "$epoch"
        return 0
    fi

    return 1
}

backup_existing_files() {
    local ts
    ts=$(date +%Y%m%d_%H%M%S)
    local f bak idx
    for f in "$@"; do
        if [[ -f "$f" ]]; then
            bak="${f}.bak.${ts}"
            idx=1
            while [[ -e "$bak" ]]; do
                bak="${f}.bak.${ts}.${idx}"
                ((idx++))
            done
            if [[ "$f" == private/* ]]; then
                if ! ( umask 077 && cp -p "$f" "$bak" ); then
                    log_err "Failed to back up '${f}'."
                    return 1
                fi
            else
                if ! cp -p "$f" "$bak"; then
                    log_err "Failed to back up '${f}'."
                    return 1
                fi
            fi
            echo "Backed up: $f -> $bak"
        fi
    done
    return 0
}

# --- Certificate Inspection Helpers ---

get_cert_dn_field() {
    local cert_file="$1"
    local field="$2" # subject or issuer
    openssl x509 -in "$cert_file" -noout -"$field" -nameopt RFC2253 2>/dev/null | sed "s/^${field}=//"
}

is_ca_cert() {
    local cert_file="$1"
    [[ -f "$cert_file" ]] || return 1
    openssl x509 -in "$cert_file" -noout -ext basicConstraints 2>/dev/null | grep -q "CA:TRUE"
}

is_cert_expired() {
    local cert_file="$1"
    [[ -f "$cert_file" ]] || return 1
    ! openssl x509 -in "$cert_file" -noout -checkend 0 >/dev/null 2>&1
}

is_cert_not_yet_valid() {
    local cert_file="$1"
    local start_date start_epoch now_epoch
    start_date=$(openssl x509 -in "$cert_file" -noout -startdate 2>/dev/null | cut -d= -f2)
    [[ -n "$start_date" ]] || return 1
    start_epoch=$(parse_openssl_date_epoch "$start_date") || return 1
    now_epoch=$(date +%s)
    (( start_epoch > now_epoch ))
}

get_cert_remaining_days() {
    local cert_file="$1"
    local exp_date exp_epoch now_epoch
    exp_date=$(openssl x509 -in "$cert_file" -noout -enddate 2>/dev/null | cut -d= -f2)
    [[ -n "$exp_date" ]] || return 1
    exp_epoch=$(parse_openssl_date_epoch "$exp_date") || return 1
    now_epoch=$(date +%s)
    echo $(( (exp_epoch - now_epoch) / 86400 ))
}

get_ca_pathlen() {
    local cert_file="$1"
    local bc
    bc=$(openssl x509 -in "$cert_file" -noout -ext basicConstraints 2>/dev/null)
    if [[ "$bc" =~ pathlen:([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "none"
    fi
}

detect_leaf_mode() {
    local cert_file="$1"
    local eku
    eku=$(openssl x509 -in "$cert_file" -noout -ext extendedKeyUsage 2>/dev/null || true)
    local has_srv="false" has_cli="false"
    grep -q "TLS Web Server Authentication" <<< "$eku" && has_srv="true"
    grep -q "TLS Web Client Authentication" <<< "$eku" && has_cli="true"

    if [[ "$has_srv" == "true" && "$has_cli" == "true" ]]; then
        echo "mtls"
    elif [[ "$has_cli" == "true" ]]; then
        echo "client"
    else
        echo "server"
    fi
}

# Detect actual key algorithm ("rsa" or "ec") without prompting for a passphrase when possible
detect_existing_key_type() {
    local cert_file="$1"
    local key_file="$2"

    if [[ -f "$cert_file" ]]; then
        if openssl x509 -in "$cert_file" -noout -text 2>/dev/null | grep -q "Public Key Algorithm: rsaEncryption"; then
            echo "rsa"
            return 0
        fi
        echo "ec"
        return 0
    fi

    if [[ -f "$key_file" ]] && ! grep -q "ENCRYPTED" "$key_file" 2>/dev/null; then
        if openssl pkey -in "$key_file" -noout -text_pub 2>/dev/null | grep -qi "RSA"; then
            echo "rsa"
            return 0
        fi
        echo "ec"
        return 0
    fi

    echo "$KEY_TYPE"
}

is_key_encrypted() {
    local key_file="$1"
    [[ -f "$key_file" ]] && grep -q "ENCRYPTED" "$key_file" 2>/dev/null
}

certs_pubkey_match() {
    local cert_file="$1"
    local key_file="$2"
    local p1 p2
    p1=$(openssl x509 -in "$cert_file" -noout -pubkey 2>/dev/null) || return 1
    if is_key_encrypted "$key_file"; then
        log_info "Key '${key_file}' is password-protected; enter its passphrase to verify public key match."
        p2=$(openssl pkey -in "$key_file" -pubout) || return 1
    else
        p2=$(openssl pkey -in "$key_file" -pubout 2>/dev/null) || return 1
    fi
    [[ -n "$p1" && "$p1" == "$p2" ]]
}

is_crl_valid_for_ca() {
    local crl_file="$1"
    local ca_cert="$2"
    [[ -f "$crl_file" && -f "$ca_cert" ]] || return 1
    openssl crl -in "$crl_file" -noout -verify -CAfile "$ca_cert" >/dev/null 2>&1
}

is_crl_expired() {
    local crl_file="$1"
    [[ -f "$crl_file" ]] || return 0
    local next_upd upd_epoch now_epoch
    next_upd=$(openssl crl -in "$crl_file" -noout -nextupdate 2>/dev/null | cut -d= -f2)
    [[ -n "$next_upd" ]] || return 1
    upd_epoch=$(parse_openssl_date_epoch "$next_upd") || return 1
    now_epoch=$(date +%s)
    (( upd_epoch <= now_epoch ))
}

is_cert_revoked_in_crl() {
    local cert_file="$1"
    local crl_file="$2"
    [[ -f "$crl_file" ]] || return 1
    local serial
    serial=$(openssl x509 -in "$cert_file" -noout -serial 2>/dev/null | cut -d= -f2)
    [[ -n "$serial" ]] || return 1
    openssl crl -in "$crl_file" -noout -text 2>/dev/null | grep -qiE "Serial Number:[[:space:]]*${serial}[[:space:]]*$"
}

# --- CLI Utility Functions ---

show_help() {
    cat <<EOF
Usage: $(basename "$0") [command]

Commands:
  (none)                 Launch the interactive main menu
  update                 Update PKI SwissKnife via git pull (--ff-only)
  https <port> [host]    Check TLS certificate expiry on <host>:<port> (default host: localhost)
                         Also accepts <host>:<port> or [<ipv6>]:<port> as a single argument
  help, -h, --help       Show this help message

Environment overrides:
  PKI_DIR                PKI workspace directory (current: ${PKI_DIR:-$DEFAULT_PKI_DIR})
  PKI_CONF_FILE          Configuration file path (current: $PKI_CONF_FILE)
  VLX_CONF_HOME          Base hidden config dir (current: $VLX_CONF_HOME)
  VLX_DATA_HOME          Base visible data dir (current: $VLX_DATA_HOME)
  KEY_TYPE               Key algorithm: 'ec' or 'rsa' (current: $KEY_TYPE)
  EC_CURVE               ECDSA curve when KEY_TYPE=ec (current: $EC_CURVE)
  RSA_BITS               RSA key size when KEY_TYPE=rsa (current: $RSA_BITS)
  DIGEST                 Signature digest, e.g. sha384 or -sha384 (current: ${DIGEST#-})
  DEFAULT_C              Default Country (current: $DEFAULT_C)
  DEFAULT_O              Default Organization (current: $DEFAULT_O)
  ROOT_DAYS              Root CA validity in days (current: $ROOT_DAYS)
  INTER_DAYS             Intermediate CA validity in days (current: $INTER_DAYS)
  LEAF_DAYS              Leaf certificate validity in days (current: $LEAF_DAYS)
  CRL_DAYS               CRL validity in days (current: $CRL_DAYS)
EOF
}

check_cert() {
    local port="${1:-}"
    local host="${2:-localhost}"
    local from_menu="${3:-false}"
    local bracketed_ipv6="false"

    # Support host:port or [ipv6]:port syntax as first argument
    if [[ "$port" =~ ^\[([^\]]+)\]:([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        bracketed_ipv6="true"
    elif [[ "$port" == *:* ]] && ! is_ipv6 "$port"; then
        host="${port%:*}"
        port="${port##*:}"
    fi

    host=$(trim_ws "$host")
    port=$(trim_ws "$port")

    if [[ -z "$host" || "$host" == *"://"* || "$host" =~ [[:space:]] ]] \
        || { [[ "$bracketed_ipv6" == "true" || "$host" == *:* ]] && ! is_ipv6 "$host"; }; then
        log_err "A valid host (hostname, IPv4, or IPv6) is required (got '${host}')."
        [[ "$from_menu" != "true" ]] && echo "Usage: $(basename "$0") https <port> [host]" >&2
        return 1
    fi

    if [[ -z "$port" ]] || ! is_valid_port "$port"; then
        log_err "A valid port number (1-65535) is required."
        [[ "$from_menu" != "true" ]] && echo "Usage: $(basename "$0") https <port> [host]" >&2
        return 1
    fi

    local connect_target="${host}:${port}"
    if is_ipv6 "$host"; then
        connect_target="[${host}]:${port}"
    fi

    log_info "Checking certificate on ${connect_target}..."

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
        log_err "Could not retrieve certificate from ${connect_target} (connection failed or timed out)."
        return 1
    fi

    local start_date start_epoch exp_date exp_epoch now_epoch
    start_date=$(printf '%s\n' "$cert_pem" | openssl x509 -noout -startdate 2>/dev/null | cut -d= -f2)
    exp_date=$(printf '%s\n' "$cert_pem" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)

    if [[ -z "$exp_date" ]]; then
        log_err "Could not parse certificate expiration date."
        return 1
    fi

    now_epoch=$(date +%s)
    if [[ -n "$start_date" ]] && start_epoch=$(parse_openssl_date_epoch "$start_date"); then
        if (( start_epoch > now_epoch )); then
            log_err "The certificate is NOT YET VALID (notBefore: ${start_date})."
            return 1
        fi
    fi

    if exp_epoch=$(parse_openssl_date_epoch "$exp_date"); then
        local diff_s=$(( exp_epoch - now_epoch ))

        if (( diff_s > 0 )); then
            local days_left=$(( diff_s / 86400 ))
            local hours_left=$(( (diff_s % 86400) / 3600 ))
            log_ok "Certificate is within its validity period (expires: ${exp_date}; chain/hostname not verified)."
            if (( days_left == 0 )); then
                log_warn "The certificate expires in less than 1 day (${hours_left}h remaining)."
            elif (( days_left < 30 )); then
                log_warn "The certificate is about to expire (${days_left} days remaining)."
            else
                echo "Days until expiration: ${days_left}"
            fi
        else
            log_err "The certificate is expired (expired: ${exp_date})."
            return 1
        fi
    else
        if ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend 0 >/dev/null 2>&1; then
            log_err "The certificate is expired (expired: ${exp_date})."
            return 1
        elif ! printf '%s\n' "$cert_pem" | openssl x509 -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
            log_ok "Certificate is within its validity period (expires: ${exp_date}; chain/hostname not verified)."
            log_warn "The certificate expires in less than 30 days."
        else
            log_ok "Certificate is within its validity period (expires: ${exp_date}; chain/hostname not verified)."
        fi
    fi
}

update_repo() {
    local from_menu="${1:-false}"

    log_info "Updating PKI SwissKnife..."
    if ! command -v git >/dev/null 2>&1; then
        log_err "'git' is not installed. Please install git."
        return 1
    fi

    if ! git -C "$SCRIPT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        log_err "'${SCRIPT_DIR}' is not a git repository. Cannot auto-update."
        return 1
    fi

    local head_before head_after
    head_before=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null || echo "")

    if git -C "$SCRIPT_DIR" pull --ff-only; then
        head_after=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null || echo "")
        log_ok "Update completed successfully."
        if [[ "$from_menu" == "true" && -n "$head_before" && "$head_before" != "$head_after" ]]; then
            log_info "Update applied (${head_before:0:7} -> ${head_after:0:7}). Exiting so the updated script can be reloaded cleanly."
            exit 0
        fi
    else
        log_err "Update failed (check connectivity, local modifications, or git configuration)."
        return 1
    fi
}

# --- PKI Directory, Metadata & Prompt Helpers ---

ensure_dirs() {
    if [[ -n "${PKI_DIR:-}" ]]; then
        if [[ ! -d "$PKI_DIR" ]]; then
            mkdir -p "$PKI_DIR" || {
                log_err "Failed to create PKI workspace directory '${PKI_DIR}'."
                return 1
            }
        fi
        PKI_DIR="$(cd -P -- "$PKI_DIR" && pwd)" || {
            log_err "Failed to resolve PKI workspace directory '${PKI_DIR}'."
            return 1
        }
        cd "$PKI_DIR" || {
            log_err "Failed to enter PKI workspace directory '${PKI_DIR}'."
            return 1
        }
    fi
    if ! mkdir -p certs csr config || ! ( umask 077 && mkdir -p private keystores ) || ! chmod 700 private keystores; then
        log_err "Failed to create required PKI directories with secure permissions."
        return 1
    fi
}

reset_parsed_config() {
    PARSE_C=""
    PARSE_O=""
    PARSE_CN=""
    PARSE_DNS_LIST=()
    PARSE_IP_LIST=()
}

parse_config() {
    local cnf_file="$1"
    reset_parsed_config

    if [[ ! -f "$cnf_file" ]]; then
        log_err "Config file '${cnf_file}' not found."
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

parse_cert_metadata() {
    local cert_file="$1"
    reset_parsed_config
    [[ -f "$cert_file" ]] || return 1

    local subj_lines line key val
    subj_lines=$(openssl x509 -in "$cert_file" -noout -subject -nameopt multiline,utf8 2>/dev/null) || return 1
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
    san_out=$(openssl x509 -in "$cert_file" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr '\n' ',' || true)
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

# Load Subject & SANs from config/<base>.cnf, falling back to certs/<base>.crt
load_existing_metadata() {
    local base="$1"
    if [[ -f "config/${base}.cnf" ]] && parse_config "config/${base}.cnf"; then
        return 0
    elif [[ -f "certs/${base}.crt" ]] && parse_cert_metadata "certs/${base}.crt"; then
        log_info "Config file missing; loaded Subject and SANs directly from certs/${base}.crt."
        return 0
    fi
    reset_parsed_config
    return 1
}

ask_subject_details() {
    local def_c="${1:-$DEFAULT_C}"
    local def_o="${2:-$DEFAULT_O}"
    local yn="" user_c="" user_o=""

    echo "Default Subject: C=${def_c}, O=${def_o}"
    read -r -p "Customize Subject? [y/N]: " yn || return 1
    if [[ "$yn" =~ ^[Yy] ]]; then
        while true; do
            read -r -p "Country (C, 2-letter ISO code) [${def_c}]: " user_c || return 1
            user_c=$(trim_ws "$user_c")
            user_c="${user_c:-$def_c}"
            if is_valid_country "$user_c"; then
                CONF_C=$(printf '%s' "$user_c" | tr '[:lower:]' '[:upper:]')
                break
            else
                log_err "Country must be a 2-letter ISO code (e.g. IT, US, DE)."
            fi
        done
        while true; do
            read -r -p "Organization (O) [${def_o}]: " user_o || return 1
            user_o=$(trim_ws "$user_o")
            user_o="${user_o:-$def_o}"
            if [[ -n "$user_o" && "$user_o" != *$'\r'* ]]; then
                CONF_O="$user_o"
                break
            fi
            log_err "Organization cannot be empty."
        done
    else
        if ! is_valid_country "$def_c"; then
            log_err "Default Country '${def_c}' is not a valid 2-letter ISO code."
            return 1
        fi
        local trimmed_o
        trimmed_o=$(trim_ws "$def_o")
        if [[ -z "$trimmed_o" ]]; then
            log_err "Default Organization (DEFAULT_O) cannot be empty."
            return 1
        fi
        CONF_C=$(printf '%s' "$def_c" | tr '[:lower:]' '[:upper:]')
        CONF_O="$trimmed_o"
    fi
}

# Prompt user for key reuse (Renew) vs new key (Rekey) when updating an existing entity.
# Echoes "true" (keep key) or "false" (generate new key); returns non-zero on cancellation.
ask_key_action() {
    local label="$1"
    local key_path="$2"
    local default_keep="$3" # "true" -> [K/n], "false" -> [k/N]
    local is_ca="$4"        # "true" -> warn strongly on rekey or missing key

    if [[ -f "$key_path" ]]; then
        local prompt_suffix="[k/N]"
        local desc="(k)eep existing key [Renew] or (n)ew key [Rekey]"
        if [[ "$default_keep" == "true" ]]; then
            prompt_suffix="[K/n]"
            [[ "$is_ca" == "true" ]] && desc="(k)eep existing key [Renew without breaking chain] or (n)ew key [Rekey]"
        fi

        local key_choice=""
        read -r -p "Key action: ${desc}? ${prompt_suffix}: " key_choice || return 1

        if [[ -z "$key_choice" ]]; then
            if [[ "$default_keep" == "true" ]]; then
                echo "true"
                return 0
            else
                echo "false"
                return 0
            fi
        fi

        case "$key_choice" in
            [Kk])
                echo "true"
                return 0
                ;;
            [Nn])
                if [[ "$is_ca" == "true" ]]; then
                    log_warn "Rekeying ${label} generates a new keypair and INVALIDATES all certificates signed by it."
                    local confirm=""
                    read -r -p "Proceed with rekey? [y/N]: " confirm || return 1
                    if [[ ! "$confirm" =~ ^[Yy] ]]; then
                        echo "Operation cancelled." >&2
                        return 1
                    fi
                fi
                echo "false"
                return 0
                ;;
            *)
                echo "Operation cancelled." >&2
                return 1
                ;;
        esac
    else
        if [[ "$is_ca" == "true" ]]; then
            log_err "Existing key '${key_path}' not found; cannot renew."
            log_warn "Generating a new keypair for ${label} will INVALIDATE all certificates signed by it."
            local confirm=""
            read -r -p "Proceed with new keypair? [y/N]: " confirm || return 1
            if [[ ! "$confirm" =~ ^[Yy] ]]; then
                echo "Operation cancelled." >&2
                return 1
            fi
        fi
        echo "false"
        return 0
    fi
}

get_enc_opt() {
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

collect_sans() {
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
                read -r -p "Include wildcard SAN (*.${cn})? [Y/n]: " wc_yn || return 1
                if [[ ! "$wc_yn" =~ ^[Nn] ]]; then
                    dns_list+=("*.$cn")
                fi
            else
                read -r -p "Include wildcard SAN (*.${cn})? [y/N]: " wc_yn || return 1
                if [[ "$wc_yn" =~ ^[Yy] ]]; then
                    dns_list+=("*.$cn")
                fi
            fi
        fi
    fi

    # Add preloaded extra SANs (avoiding duplicates, declined wildcard, reused old IP CN, and expanded IPv6 duplicates)
    local is_client_mode="false"
    [[ "$mode" == "client" || "$mode" == "csr_client" ]] && is_client_mode="true"

    for d in "${PARSE_DNS_LIST[@]+${PARSE_DNS_LIST[@]}}"; do
        [[ -n "$d" ]] || continue
        if [[ "$is_client_mode" == "false" ]]; then
            if [[ "$d" == "$cn" || "$d" == "*.$cn" || "$d" == "$PARSE_CN" || "$d" == "*.$PARSE_CN" ]]; then
                continue
            fi
        elif [[ -n "$PARSE_CN" && "$cn" != "$PARSE_CN" && ( "$d" == "$PARSE_CN" || "$d" == "*.$PARSE_CN" ) ]]; then
            continue
        fi
        if ! array_contains "$d" "${dns_list[@]+${dns_list[@]}}"; then
            dns_list+=("$d")
        fi
    done

    for ip in "${PARSE_IP_LIST[@]+${PARSE_IP_LIST[@]}}"; do
        [[ -n "$ip" ]] || continue
        # When reusing config from an IP cert for a different CN, don't carry over the old cert's primary IP CN
        if [[ -n "$PARSE_CN" && "$cn" != "$PARSE_CN" ]] && is_ip "$PARSE_CN"; then
            if [[ "$ip" == "$PARSE_CN" ]] || ( is_ipv6 "$ip" && is_ipv6 "$PARSE_CN" && [[ "$(normalize_ipv6 "$ip")" == "$(normalize_ipv6 "$PARSE_CN")" ]] ); then
                continue
            fi
        fi
        if ! ip_array_contains "$ip" "${ip_list[@]+${ip_list[@]}}"; then
            ip_list+=("$ip")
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

        read -r -p "SANs: (a)dd, (r)emove, or (d)one? [a/r/D]: " san_action || return 1
        san_action="${san_action:-d}"
        case "$san_action" in
            [Aa]|[Yy])
                echo "Type: 1) DNS  2) IP"
                read -r -p "Select type [1/2]: " stype || return 1
                if [[ "$stype" == "1" ]]; then
                    read -r -p "Enter DNS name: " val || return 1
                    val=$(trim_ws "$val")
                    if [[ -n "$val" ]]; then
                        if is_ip "$val"; then
                            log_warn "'${val}' looks like an IP address; adding as IP SAN instead."
                            if ! ip_array_contains "$val" "${ip_list[@]+${ip_list[@]}}"; then
                                ip_list+=("$val")
                            fi
                        elif ! is_valid_dns_san "$val"; then
                            log_err "'${val}' is not a valid DNS SAN (allowed: hostname or '*.domain', no spaces or special chars)."
                        elif ! array_contains "$val" "${dns_list[@]+${dns_list[@]}}"; then
                            dns_list+=("$val")
                        else
                            echo "Already present: ${val}"
                        fi
                    fi
                elif [[ "$stype" == "2" ]]; then
                    read -r -p "Enter IP address: " val || return 1
                    val=$(trim_ws "$val")
                    if [[ -n "$val" ]]; then
                        if ! is_ip "$val"; then
                            log_err "'${val}' is not a valid IPv4 or IPv6 address."
                        elif ! ip_array_contains "$val" "${ip_list[@]+${ip_list[@]}}"; then
                            ip_list+=("$val")
                        else
                            echo "Already present: ${val}"
                        fi
                    fi
                else
                    log_err "Invalid type."
                fi
                ;;
            [Rr])
                read -r -p "Enter exact DNS or IP SAN to remove: " val || return 1
                val=$(trim_ws "$val")
                local new_dns=() new_ip=() removed="false"
                for d in "${dns_list[@]+${dns_list[@]}}"; do
                    if [[ "$d" == "$val" ]]; then
                        removed="true"
                    else
                        new_dns+=("$d")
                    fi
                done
                for ip in "${ip_list[@]+${ip_list[@]}}"; do
                    if [[ "$ip" == "$val" ]] || ( is_ipv6 "$val" && is_ipv6 "$ip" && [[ "$(normalize_ipv6 "$ip")" == "$(normalize_ipv6 "$val")" ]] ); then
                        removed="true"
                    else
                        new_ip+=("$ip")
                    fi
                done
                dns_list=("${new_dns[@]+${new_dns[@]}}")
                ip_list=("${new_ip[@]+${new_ip[@]}}")
                if [[ "$removed" == "true" ]]; then
                    echo "Removed SAN: ${val}"
                else
                    echo "SAN not found: ${val}"
                fi
                ;;
            [Dd]|[Nn])
                if [[ "$is_client_mode" == "false" ]] && (( ${#dns_list[@]} == 0 && ${#ip_list[@]} == 0 )); then
                    log_warn "No SANs configured for a server/mTLS certificate; modern TLS clients require at least one SAN."
                fi
                break
                ;;
            *)
                log_err "Invalid option. Enter 'a', 'r', or 'd'."
                ;;
        esac
    done

    SAN_BLOCK=""
    if (( ${#dns_list[@]} > 0 || ${#ip_list[@]} > 0 )); then
        SAN_BLOCK=$'[ alt_names ]'
        local i=1
        for d in "${dns_list[@]+${dns_list[@]}}"; do
            SAN_BLOCK+=$'\n'"DNS.${i} = ${d}"
            ((i++))
        done

        local j=1
        for ip in "${ip_list[@]+${ip_list[@]}}"; do
            SAN_BLOCK+=$'\n'"IP.${j} = ${ip}"
            ((j++))
        done
    fi
}

generate_cnf() {
    local type="$1"      # root, inter, server, client, mtls, csr_server, csr_client, csr_mtls
    local cn="$2"
    local san_block="$3"
    local c_val="$4"
    local o_val="$5"
    local cnf_path="$6"
    local eff_key_type="${7:-$KEY_TYPE}"
    local pathlen="${8:-0}" # only used for 'inter' ("none" for unlimited)

    local san_line=""
    [[ -n "$san_block" ]] && san_line="subjectAltName = @alt_names"

    local req_ext_line=""
    [[ "$type" == csr_* ]] && req_ext_line="req_extensions = req_ext"

    local leaf_ku="critical, digitalSignature"
    if [[ "$eff_key_type" == "rsa" ]]; then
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
            server|client|mtls|csr_server|csr_client|csr_mtls)
                local sec_name="" ku="$leaf_ku" eku="" is_csr="false"
                case "$type" in
                    server)     sec_name="v3_srv";    eku="serverAuth" ;;
                    client)     sec_name="v3_client"; eku="clientAuth"; ku="critical, digitalSignature" ;;
                    mtls)       sec_name="v3_mtls";   eku="serverAuth, clientAuth" ;;
                    csr_server) sec_name="req_ext";   eku="serverAuth"; is_csr="true" ;;
                    csr_client) sec_name="req_ext";   eku="clientAuth"; ku="critical, digitalSignature"; is_csr="true" ;;
                    csr_mtls)   sec_name="req_ext";   eku="serverAuth, clientAuth"; is_csr="true" ;;
                esac

                echo ""
                echo "[${sec_name}]"
                if [[ "$is_csr" == "false" ]]; then
                    echo "subjectKeyIdentifier = hash"
                    echo "authorityKeyIdentifier = keyid:always,issuer"
                fi
                echo "basicConstraints = critical, CA:FALSE"
                echo "keyUsage = ${ku}"
                echo "extendedKeyUsage = ${eku}"
                [[ -n "$san_line" ]] && echo "$san_line"
                ;;
        esac

        if [[ -n "$san_block" ]]; then
            echo ""
            echo "$san_block"
        fi
    } > "$cnf_path"
}

# --- Unified Artifact Generation & Commit Helpers ---

# Sets KEY_FOR_REQ to either existing private/<base>.key or freshly generated $stg_key
KEY_FOR_REQ=""
prepare_key_for_req() {
    local keep_key="$1"
    local base="$2"
    local stg_key="$3"
    local enc="$4"
    local label="$5"

    if [[ "$keep_key" == "true" ]]; then
        KEY_FOR_REQ="private/${base}.key"
        echo "Reusing existing ${label} private key: ${KEY_FOR_REQ}"
        return 0
    fi

    KEY_FOR_REQ="$stg_key"
    echo "Generating ${label} private key (${KEY_TYPE})..."
    local enc_args=()
    [[ -n "$enc" ]] && enc_args+=("$enc")
    if ! ( umask 077 && openssl genpkey "${KEY_PARAM[@]}" -out "$stg_key" "${enc_args[@]+${enc_args[@]}}" ); then
        log_err "Failed to generate private key. Existing files left untouched."
        cleanup_staging
        return 1
    fi
    return 0
}

# Atomically back up existing files (if requested) and commit staged artifacts
commit_staged_artifacts() {
    local do_backup="$1"
    local keep_key="$2"
    local base="$3"
    local stg_cnf="$4"
    local stg_key="$5"
    local stg_csr="$6" # empty for Root CA
    local stg_crt="$7" # empty for External CSR

    if [[ "$do_backup" == "true" ]]; then
        local to_backup=()
        [[ -n "$stg_crt" ]] && to_backup+=("certs/${base}.crt")
        [[ "$keep_key" == "false" ]] && to_backup+=("private/${base}.key")
        [[ -n "$stg_csr" ]] && to_backup+=("csr/${base}.csr")
        [[ -n "$stg_cnf" ]] && to_backup+=("config/${base}.cnf")
        if ! backup_existing_files "${to_backup[@]+${to_backup[@]}}"; then
            log_err "Backup failed. Aborting commit; existing files left untouched."
            cleanup_staging
            return 1
        fi
    fi

    if [[ -n "$stg_cnf" ]] && ! mv -f "$stg_cnf" "config/${base}.cnf"; then
        log_err "Failed to commit config/${base}.cnf."
        cleanup_staging
        return 1
    fi
    if [[ "$keep_key" == "false" && -n "$stg_key" ]] && ! mv -f "$stg_key" "private/${base}.key"; then
        log_err "Failed to commit private/${base}.key."
        cleanup_staging
        return 1
    fi
    if [[ -n "$stg_csr" ]] && ! mv -f "$stg_csr" "csr/${base}.csr"; then
        log_err "Failed to commit csr/${base}.csr."
        cleanup_staging
        return 1
    fi
    if [[ -n "$stg_crt" ]] && ! mv -f "$stg_crt" "certs/${base}.crt"; then
        log_err "Failed to commit certs/${base}.crt."
        cleanup_staging
        return 1
    fi
    cleanup_staging
    return 0
}

# --- CA Cache, Discovery, Selection & Chain Verification ---

invalidate_ca_cache() {
    CA_CACHE_LOADED="false"
    CA_CACHE_FILES=()
    CA_CACHE_SUBJS=()
}

load_ca_cache() {
    [[ "$CA_CACHE_LOADED" == "true" ]] && return 0
    CA_CACHE_FILES=()
    CA_CACHE_SUBJS=()

    if [[ -d "certs" ]]; then
        shopt -s nullglob
        local crt_files=(certs/*.crt)
        shopt -u nullglob
        local f info subj
        for f in "${crt_files[@]+${crt_files[@]}}"; do
            [[ "$f" == *-fullchain.crt ]] && continue
            info=$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 -ext basicConstraints 2>/dev/null) || continue
            grep -q "CA:TRUE" <<< "$info" || continue
            subj=$(grep -m1 '^subject=' <<< "$info" | sed 's/^subject=//')
            CA_CACHE_FILES+=("$(basename "$f")")
            CA_CACHE_SUBJS+=("$subj")
        done
    fi
    CA_CACHE_LOADED="true"
}

list_cas() {
    local type="$1" # root, inter, all
    [[ -d "certs" ]] || return 0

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

        local is_root="false"
        [[ -n "$subj" && "$subj" == "$iss" ]] && is_root="true"

        if [[ "$type" == "root" && "$is_root" == "true" ]]; then
            basename "$f"
        elif [[ "$type" == "inter" && "$is_root" == "false" ]]; then
            basename "$f"
        elif [[ "$type" == "all" ]]; then
            basename "$f"
        fi
    done
}

list_leafs() {
    [[ -d "certs" ]] || return 0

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

# Resolve issuer chain using cached CA metadata and strict cryptographic signature verification.
resolve_ca_chain() {
    local current_cert="$1"
    local visited=()
    local max_depth=10
    local depth=0

    load_ca_cache

    while (( depth < max_depth )); do
        local curr_subj curr_iss
        curr_subj=$(get_cert_dn_field "$current_cert" subject)
        curr_iss=$(get_cert_dn_field "$current_cert" issuer)

        if [[ -z "$curr_iss" || "$curr_subj" == "$curr_iss" ]]; then
            break
        fi

        local found_ca="" i
        for (( i = 0; i < ${#CA_CACHE_FILES[@]}; i++ )); do
            local ca_file="${CA_CACHE_FILES[$i]}"
            if array_contains "$ca_file" "${visited[@]+${visited[@]}}"; then
                continue
            fi
            if [[ "${CA_CACHE_SUBJS[$i]}" == "$curr_iss" ]]; then
                if openssl verify -no-CApath -no-CAstore -no-CAfile -no_check_time -partial_chain -trusted "certs/${ca_file}" "$current_cert" >/dev/null 2>&1; then
                    found_ca="$ca_file"
                    break
                fi
            fi
        done

        [[ -n "$found_ca" ]] || break

        echo "$found_ca"
        visited+=("$found_ca")
        current_cert="certs/${found_ca}"
        depth=$((depth + 1))
    done
}

# List eligible CAs for signing, optionally excluding a target CA and its descendants (prevents cycles)
list_eligible_cas() {
    local type="$1"
    local filter="${2:-any}"    # any, signing_leaf, signing_inter
    local exclude_crt="${3:-}"  # e.g. InterA.crt when updating InterA

    load_ca_cache

    local line ca_name
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        ca_name="${line%.crt}"

        if [[ -n "$exclude_crt" ]]; then
            [[ "$line" == "$exclude_crt" ]] && continue
            # Also exclude any CA that chains through exclude_crt (cycle prevention)
            if resolve_ca_chain "certs/${line}" | grep -Fxq -- "$exclude_crt"; then
                continue
            fi
        fi

        if [[ "$filter" == "signing_leaf" || "$filter" == "signing_inter" ]]; then
            [[ -f "private/${ca_name}.key" ]] || continue
            is_cert_expired "certs/${line}" && continue
            is_cert_not_yet_valid "certs/${line}" && continue
            # Exclude revoked Intermediate CAs (check parent CA's verified CRL)
            local ca_parent ca_parent_crl
            ca_parent=$(resolve_ca_chain "certs/${line}" | head -n 1 || true)
            if [[ -n "$ca_parent" ]]; then
                ca_parent_crl="certs/${ca_parent%.crt}.crl"
                if is_crl_valid_for_ca "$ca_parent_crl" "certs/${ca_parent}" && is_cert_revoked_in_crl "certs/${line}" "$ca_parent_crl"; then
                    continue
                fi
            fi
            if [[ "$filter" == "signing_inter" ]]; then
                local pl
                pl=$(get_ca_pathlen "certs/${line}")
                [[ "$pl" == "0" ]] && continue
            fi
        fi
        echo "$line"
    done < <(list_cas "$type")
}

has_eligible_ca() {
    local filter="$1"
    local found
    found=$(list_eligible_cas all "$filter" | head -n 1 || true)
    if [[ -z "$found" ]]; then
        if [[ "$filter" == "signing_inter" ]]; then
            log_err "No eligible Parent CAs found (must have a private key, be unexpired, and not have pathlen:0)."
        else
            log_err "No eligible Signing CAs found (must have a private key and be unexpired)."
        fi
        return 1
    fi
    return 0
}

select_ca() {
    local type="$1"
    local prompt="$2"
    local filter="${3:-any}"
    local exclude_crt="${4:-}"

    local options=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done < <(list_eligible_cas "$type" "$filter" "$exclude_crt")

    if (( ${#options[@]} == 0 )); then
        if [[ "$filter" == "signing_inter" ]]; then
            log_err "No eligible Parent CAs found (must have a private key, be unexpired, and not have pathlen:0)."
        elif [[ "$filter" == "signing_leaf" ]]; then
            log_err "No eligible Signing CAs found (must have a private key and be unexpired)."
        else
            log_err "No CAs found of type '${type}'."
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

select_leaf() {
    local prompt="$1"

    local options=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done < <(list_leafs)

    if (( ${#options[@]} == 0 )); then
        log_err "No leaf certificates found in certs/."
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

warn_if_outlives_parent() {
    local parent_crt="$1"
    local req_days="$2"
    local parent_days
    if parent_days=$(get_cert_remaining_days "certs/${parent_crt}"); then
        if (( req_days > parent_days )); then
            log_warn "Requested validity (${req_days}d) exceeds Parent CA '${parent_crt}' remaining validity (${parent_days}d)."
        fi
    fi
}

# Verify a certificate against a resolved CA chain array (including CRL checks along the full chain).
# Echoes one of: OK, FAILED, INCOMPLETE, UNTRUSTED, REVOKED
verify_cert_chain() {
    local cert_file="$1"
    shift
    local chain=("$@")

    if (( ${#chain[@]} == 0 )); then
        echo "UNTRUSTED"
        return 1
    fi

    # Check CRL revocation along every cryptographically verified link in the chain (leaf -> inter -> ... -> root)
    local idx check_target issuer_ca crl_file
    check_target="$cert_file"
    for (( idx = 0; idx < ${#chain[@]}; idx++ )); do
        issuer_ca="${chain[$idx]}"
        if ! openssl verify -no-CApath -no-CAstore -no-CAfile -no_check_time -partial_chain -trusted "certs/${issuer_ca}" "$check_target" >/dev/null 2>&1; then
            break
        fi
        crl_file="certs/${issuer_ca%.crt}.crl"
        if [[ -f "$crl_file" ]] && is_crl_valid_for_ca "$crl_file" "certs/${issuer_ca}"; then
            if is_cert_revoked_in_crl "$check_target" "$crl_file"; then
                echo "REVOKED"
                return 1
            fi
        fi
        check_target="certs/${issuer_ca}"
    done

    (
        local work_dir
        work_dir=$(mktemp -d) || exit 1
        trap 'rm -rf "$work_dir"' EXIT
        local root_f="${work_dir}/root.pem" inter_f="${work_dir}/inter.pem"
        : > "$root_f"
        : > "$inter_f"

        local cf cs ci has_r="false" has_i="false"
        for cf in "${chain[@]}"; do
            cs=$(get_cert_dn_field "certs/${cf}" subject)
            ci=$(get_cert_dn_field "certs/${cf}" issuer)
            if [[ -n "$cs" && "$cs" == "$ci" ]]; then
                cat "certs/${cf}" >> "$root_f"
                has_r="true"
            else
                cat "certs/${cf}" >> "$inter_f"
                has_i="true"
            fi
        done

        local result="INCOMPLETE" rc=1
        if [[ "$has_r" == "true" ]]; then
            local vargs=(-no-CApath -no-CAstore -CAfile "$root_f")
            [[ "$has_i" == "true" ]] && vargs+=(-untrusted "$inter_f")
            if openssl verify "${vargs[@]}" "$cert_file" >/dev/null 2>&1; then
                result="OK"
                rc=0
            else
                result="FAILED"
                rc=1
            fi
        fi

        echo "$result"
        exit "$rc"
    )
}

# --- Core PKI Operations ---

create_root_ca() {
    ensure_dirs || return 1
    invalidate_ca_cache

    local roots=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && roots+=("$line")
    done < <(list_cas root)

    local cn="" base="" is_update="false"
    if (( ${#roots[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Root CAs: ${roots[*]}"
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate a NEW Root CA, (u)pdate/renew an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update="true"
                local r
                PS3="Select Root CA to update/renew: "
                select r in "${roots[@]}"; do
                    if [[ -n "$r" ]]; then
                        base="${r%.crt}"
                        if load_existing_metadata "$base"; then
                            cn="${PARSE_CN:-$base}"
                        else
                            cn="$base"
                        fi
                        break
                    else
                        echo "Invalid selection." >&2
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
    validate_name "$cn" "true" || return
    [[ -z "$base" ]] && base=$(to_file_base "$cn")

    if [[ "$is_update" == "false" && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        log_err "A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate."
        return 1
    fi

    local keep_key="false"
    if [[ "$is_update" == "true" ]]; then
        keep_key=$(ask_key_action "Root CA '${cn}'" "private/${base}.key" "true" "true") || return
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == "true" ]]; then
        def_c="${PARSE_C:-$DEFAULT_C}"
        def_o="${PARSE_O:-$DEFAULT_O}"
    fi

    ask_subject_details "$def_c" "$def_o" || return
    if [[ "$keep_key" == "true" && "$is_update" == "true" ]] && [[ "$CONF_C" != "$def_c" || "$CONF_O" != "$def_o" ]]; then
        log_warn "Changing Subject (C/O) while renewing a Root CA will break Issuer DN matching for previously signed certificates."
    fi

    local enc=""
    if [[ "$keep_key" == "false" ]]; then
        enc=$(get_enc_opt "y") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_crt="${STAGING_DIR}/${base}.crt"

    generate_cnf root "$cn" "" "$CONF_C" "$CONF_O" "$stg_cnf"
    prepare_key_for_req "$keep_key" "$base" "$stg_key" "$enc" "Root CA" || return 1

    echo "Generating self-signed Root CA certificate (${ROOT_DAYS} days, ${DIGEST#-})..."
    if ! openssl req -x509 -new "$DIGEST" \
        -key "$KEY_FOR_REQ" \
        -config "$stg_cnf" \
        -extensions v3_ca \
        -days "$ROOT_DAYS" \
        -out "$stg_crt"; then
        log_err "Failed to generate Root CA certificate. Existing files left untouched."
        cleanup_staging
        return 1
    fi

    commit_staged_artifacts "$is_update" "$keep_key" "$base" "$stg_cnf" "$stg_key" "" "$stg_crt" || return 1
    invalidate_ca_cache
    log_ok "Root CA ready: certs/${base}.crt"
}

create_intermediate_ca() {
    ensure_dirs || return 1
    invalidate_ca_cache

    # Fail fast before prompting if no eligible Parent CA exists
    has_eligible_ca "signing_inter" || return 1

    local inters=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && inters+=("$line")
    done < <(list_cas inter)

    local cn="" base="" is_update="false"
    if (( ${#inters[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Intermediate CAs: ${inters[*]}"
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate a NEW Intermediate CA, (u)pdate/renew an existing one, or (q)uit? [c/u/q]: " action || return
        case "$action" in
            [Uu])
                is_update="true"
                local r
                PS3="Select Intermediate CA to update/renew: "
                select r in "${inters[@]}"; do
                    if [[ -n "$r" ]]; then
                        base="${r%.crt}"
                        if load_existing_metadata "$base"; then
                            cn="${PARSE_CN:-$base}"
                        else
                            cn="$base"
                        fi
                        break
                    else
                        echo "Invalid selection." >&2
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
    validate_name "$cn" "true" || return
    [[ -z "$base" ]] && base=$(to_file_base "$cn")

    if [[ "$is_update" == "false" && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        log_err "A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate."
        return 1
    fi

    # Select eligible Parent CA (auto-detect previous parent on update; exclude self & descendants)
    echo "------------------------------------------------"
    local parent_crt="" exclude_self=""
    [[ "$is_update" == "true" ]] && exclude_self="${base}.crt"
    load_ca_cache

    if [[ "$is_update" == "true" && -f "certs/${base}.crt" ]]; then
        local prev_parent=""
        prev_parent=$(resolve_ca_chain "certs/${base}.crt" | head -n 1 || true)
        if [[ -n "$prev_parent" && "$prev_parent" != "$exclude_self" && -f "private/${prev_parent%.crt}.key" ]] \
            && ! is_cert_expired "certs/${prev_parent}" \
            && [[ "$(get_ca_pathlen "certs/${prev_parent}")" != "0" ]]; then
            local use_prev=""
            read -r -p "Previous Parent CA detected: ${prev_parent}. Reuse it? [Y/n]: " use_prev || return
            if [[ ! "$use_prev" =~ ^[Nn] ]]; then
                parent_crt="$prev_parent"
            fi
        fi
    fi

    if [[ -z "$parent_crt" ]]; then
        parent_crt=$(select_ca all "Select the Parent CA (Root or Intermediate) to sign this Intermediate CA:" "signing_inter" "$exclude_self") || return
    fi

    local parent_name="${parent_crt%.crt}"
    local parent_key="private/${parent_name}.key"
    warn_if_outlives_parent "$parent_crt" "$INTER_DAYS"

    local parent_pathlen default_pl="0" max_pl=""
    parent_pathlen=$(get_ca_pathlen "certs/${parent_crt}")
    if [[ "$is_update" == "true" && -f "certs/${base}.crt" ]]; then
        default_pl=$(get_ca_pathlen "certs/${base}.crt")
    fi
    if [[ "$parent_pathlen" != "none" ]]; then
        max_pl=$(( 10#$parent_pathlen - 1 ))
        if [[ "$default_pl" == "none" ]] || (( 10#$default_pl > 10#$max_pl )); then
            default_pl="$max_pl"
        fi
        echo "Parent CA '${parent_crt}' has pathlen:${parent_pathlen} -> child pathlen must be <= ${max_pl}."
    fi

    local pathlen=""
    read -r -p "Path length constraint (0 = leaf certs only, 'none' = unlimited) [${default_pl}]: " pathlen || return
    pathlen=$(trim_ws "$pathlen")
    pathlen="${pathlen:-$default_pl}"
    pathlen="${pathlen,,}"
    if [[ "$pathlen" != "none" && ! "$pathlen" =~ ^(0|[1-9][0-9]{0,5})$ ]]; then
        log_err "Invalid pathlen value '${pathlen}'. Use a non-negative integer (no leading zeros) or 'none'."
        return 1
    fi
    if [[ -n "$max_pl" ]]; then
        if [[ "$pathlen" == "none" ]] || (( 10#$pathlen > 10#$max_pl )); then
            log_err "Requested pathlen '${pathlen}' exceeds parent CA limit (max allowed: ${max_pl})."
            return 1
        fi
    fi

    local keep_key="false"
    if [[ "$is_update" == "true" ]]; then
        keep_key=$(ask_key_action "Intermediate CA '${cn}'" "private/${base}.key" "true" "true") || return
    fi

    local def_c="$DEFAULT_C" def_o="$DEFAULT_O"
    if [[ "$is_update" == "true" ]]; then
        def_c="${PARSE_C:-$DEFAULT_C}"
        def_o="${PARSE_O:-$DEFAULT_O}"
    fi

    ask_subject_details "$def_c" "$def_o" || return
    if [[ "$keep_key" == "true" && "$is_update" == "true" ]] && [[ "$CONF_C" != "$def_c" || "$CONF_O" != "$def_o" ]]; then
        log_warn "Changing Subject (C/O) while renewing an Intermediate CA will break Issuer DN matching for previously signed certificates."
    fi

    local enc=""
    if [[ "$keep_key" == "false" ]]; then
        enc=$(get_enc_opt "y") || return
    fi

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"
    local stg_crt="${STAGING_DIR}/${base}.crt"

    generate_cnf inter "$cn" "" "$CONF_C" "$CONF_O" "$stg_cnf" "" "$pathlen"
    prepare_key_for_req "$keep_key" "$base" "$stg_key" "$enc" "Intermediate CA" || return 1

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "$KEY_FOR_REQ" \
        -config "$stg_cnf" \
        -out "$stg_csr"; then
        log_err "Failed to generate CSR. Existing files left untouched."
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
        log_err "Failed to sign Intermediate CA. Existing files left untouched."
        cleanup_staging
        return 1
    fi

    commit_staged_artifacts "$is_update" "$keep_key" "$base" "$stg_cnf" "$stg_key" "$stg_csr" "$stg_crt" || return 1
    invalidate_ca_cache
    log_ok "Intermediate CA ready: certs/${base}.crt"
}

create_leaf_cert() {
    local mode="${1:-server}" # server, client, mtls
    ensure_dirs || return 1
    reset_parsed_config
    invalidate_ca_cache

    # Fail fast before prompting if no eligible Signing CA exists
    has_eligible_ca "signing_leaf" || return 1

    local leafs=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && leafs+=("$line")
    done < <(list_leafs)

    local domain="" base="" use_c="" use_o="" is_update="false"
    local prompt_label="Domain or IP (e.g. app.lan, 192.168.1.10, or ::1)"
    local allow_spaces="false"
    if [[ "$mode" == "client" ]]; then
        prompt_label="Client Common Name (e.g. alice or service-client)"
        allow_spaces="true"
    fi

    if (( ${#leafs[@]} > 0 )); then
        echo "------------------------------------------------"
        echo "Existing Leaf Certificates: ${leafs[*]}"
        echo "------------------------------------------------"

        local action=""
        read -r -p "Do you want to (c)reate NEW, (u)pdate/renew existing, (r)euse config, or (q)uit? [c/u/r/q]: " action || return
        case "$action" in
            [Uu])
                is_update="true"
                local l
                PS3="Select Certificate to update/renew: "
                select l in "${leafs[@]}"; do
                    if [[ -n "$l" ]]; then
                        base="${l%.crt}"
                        if load_existing_metadata "$base"; then
                            domain="${PARSE_CN:-$base}"
                            use_c="$PARSE_C"
                            use_o="$PARSE_O"
                        else
                            domain="$base"
                        fi

                        local orig_mode
                        orig_mode=$(detect_leaf_mode "certs/${l}")
                        if [[ "$orig_mode" != "$mode" ]]; then
                            log_warn "Existing certificate '${l}' is type '${orig_mode}', but you opened '${mode}' mode."
                            local keep_type=""
                            read -r -p "Keep original type '${orig_mode}'? [Y/n]: " keep_type || return
                            if [[ ! "$keep_type" =~ ^[Nn] ]]; then
                                mode="$orig_mode"
                                if [[ "$mode" == "client" ]]; then
                                    allow_spaces="true"
                                else
                                    allow_spaces="false"
                                fi
                            fi
                        fi
                        break
                    else
                        echo "Invalid selection." >&2
                    fi
                done
                ;;
            [Rr])
                local l
                PS3="Select Certificate to reuse config from: "
                select l in "${leafs[@]}"; do
                    if [[ -n "$l" ]]; then
                        load_existing_metadata "${l%.crt}" || return
                        use_c="$PARSE_C"
                        use_o="$PARSE_O"
                        read -r -p "${prompt_label}: " domain || return
                        break
                    else
                        echo "Invalid selection." >&2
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
    [[ -z "$base" ]] && base=$(to_file_base "$domain")

    if is_ca_cert "certs/${base}.crt"; then
        log_err "'${base}' is an existing CA certificate. Refusing to overwrite a CA with a leaf certificate."
        return 1
    fi
    if [[ "$is_update" == "false" && ( -f "certs/${base}.crt" || -f "private/${base}.key" ) ]]; then
        log_err "A certificate or key named '${base}' already exists. Choose a different name or use (u)pdate."
        return 1
    fi

    local ext="v3_srv"
    case "$mode" in
        server) ext="v3_srv" ;;
        client) ext="v3_client" ;;
        mtls)   ext="v3_mtls" ;;
        *)
            log_err "Unknown certificate mode '${mode}'."
            return 1
            ;;
    esac

    collect_sans "$domain" "$mode" || return

    # Select eligible Signing CA (auto-detect previous issuer on update)
    echo "------------------------------------------------"
    local parent_crt=""
    load_ca_cache
    if [[ "$is_update" == "true" && -f "certs/${base}.crt" ]]; then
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

    local keep_key="false"
    if [[ "$is_update" == "true" && -f "private/${base}.key" ]]; then
        keep_key=$(ask_key_action "Leaf '${domain}'" "private/${base}.key" "false" "false") || return
    fi

    ask_subject_details "${use_c:-$DEFAULT_C}" "${use_o:-$DEFAULT_O}" || return

    local enc=""
    if [[ "$keep_key" == "false" ]]; then
        enc=$(get_enc_opt "n") || return
    fi

    local eff_key_type="$KEY_TYPE"
    [[ "$keep_key" == "true" ]] && eff_key_type=$(detect_existing_key_type "certs/${base}.crt" "private/${base}.key")

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"
    local stg_crt="${STAGING_DIR}/${base}.crt"

    generate_cnf "$mode" "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O" "$stg_cnf" "$eff_key_type"
    prepare_key_for_req "$keep_key" "$base" "$stg_key" "$enc" "leaf" || return 1

    echo "Generating CSR..."
    if ! openssl req -new "$DIGEST" \
        -key "$KEY_FOR_REQ" \
        -config "$stg_cnf" \
        -out "$stg_csr"; then
        log_err "Failed to generate CSR. Existing files left untouched."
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
        log_err "Failed to sign certificate. Existing files left untouched."
        cleanup_staging
        return 1
    fi

    commit_staged_artifacts "$is_update" "$keep_key" "$base" "$stg_cnf" "$stg_key" "$stg_csr" "$stg_crt" || return 1
    log_ok "Certificate generated: certs/${base}.crt"
}

create_mtls_menu() {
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

create_csr_external() {
    ensure_dirs || return 1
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
        log_err "'${base}' is an existing CA. Choose a different name."
        return 1
    fi

    local keep_key="false"
    if [[ -f "certs/${base}.crt" ]]; then
        log_warn "A certificate 'certs/${base}.crt' already exists for '${base}'."
        echo "        Generating a new private key would mismatch the existing certificate." >&2
        if [[ -f "private/${base}.key" ]]; then
            local kchoice=""
            read -r -p "Reuse existing private key for the CSR? [Y/n]: " kchoice || return
            if [[ "$kchoice" =~ ^[Nn] ]]; then
                echo "Operation cancelled to avoid breaking certs/${base}.crt. Use a different name."
                return 1
            fi
            keep_key="true"
            load_existing_metadata "$base" || true
        else
            log_err "Refusing to overwrite state for existing certificate '${base}'."
            return 1
        fi
    elif [[ -f "private/${base}.key" ]]; then
        keep_key=$(ask_key_action "CSR '${domain}'" "private/${base}.key" "true" "false") || return
        load_existing_metadata "$base" || true
    fi

    collect_sans "$domain" "$csr_mode" || return
    ask_subject_details "${PARSE_C:-$DEFAULT_C}" "${PARSE_O:-$DEFAULT_O}" || return

    local enc=""
    if [[ "$keep_key" == "false" ]]; then
        enc=$(get_enc_opt "n") || return
    fi

    local eff_key_type="$KEY_TYPE"
    [[ "$keep_key" == "true" ]] && eff_key_type=$(detect_existing_key_type "certs/${base}.crt" "private/${base}.key")

    begin_staging || return 1
    local stg_cnf="${STAGING_DIR}/${base}.cnf"
    local stg_key="${STAGING_DIR}/${base}.key"
    local stg_csr="${STAGING_DIR}/${base}.csr"

    generate_cnf "$csr_mode" "$domain" "$SAN_BLOCK" "$CONF_C" "$CONF_O" "$stg_cnf" "$eff_key_type"
    prepare_key_for_req "$keep_key" "$base" "$stg_key" "$enc" "CSR" || return 1

    echo "Generating CSR with embedded extensions (${DIGEST#-})..."
    if ! openssl req -new "$DIGEST" \
        -key "$KEY_FOR_REQ" \
        -config "$stg_cnf" \
        -reqexts req_ext \
        -out "$stg_csr"; then
        log_err "Failed to generate CSR. Existing files left untouched."
        cleanup_staging
        return 1
    fi

    local do_backup="false"
    [[ -f "csr/${base}.csr" || -f "config/${base}.cnf" || ( "$keep_key" == "false" && -f "private/${base}.key" ) ]] && do_backup="true"
    commit_staged_artifacts "$do_backup" "$keep_key" "$base" "$stg_cnf" "$stg_key" "$stg_csr" "" || return 1
    log_ok "CSR created: csr/${base}.csr"
}

import_signed_cert() {
    ensure_dirs || return 1

    shopt -s nullglob
    local csr_files=(csr/*.csr)
    shopt -u nullglob

    if (( ${#csr_files[@]} == 0 )); then
        log_err "No CSRs found in csr/."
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
            echo "Invalid selection." >&2
        fi
    done
    [[ -n "$chosen_csr" ]] || return

    local base="${chosen_csr%.csr}"
    local key_path="private/${base}.key"
    if [[ ! -f "$key_path" ]]; then
        log_err "Matching private key '${key_path}' not found."
        return 1
    fi

    local src_crt=""
    read -r -p "Path to signed certificate file (.crt/.pem): " src_crt || return
    src_crt=$(trim_ws "$src_crt")
    if [[ -z "$src_crt" ]]; then
        echo "Operation cancelled."
        return 0
    fi
    src_crt=$(expand_user_path "$src_crt")
    if [[ "$src_crt" != /* ]]; then
        if [[ -f "${CALLER_PWD}/${src_crt}" ]]; then
            src_crt="${CALLER_PWD}/${src_crt}"
        fi
    fi
    if [[ ! -f "$src_crt" ]]; then
        log_err "File '${src_crt}' not found."
        return 1
    fi

    if [[ -f "certs/${base}.crt" && "$src_crt" -ef "certs/${base}.crt" ]]; then
        log_err "Source file is already 'certs/${base}.crt'."
        return 1
    fi

    if is_ca_cert "certs/${base}.crt"; then
        log_err "'certs/${base}.crt' is an existing CA certificate. Refusing to overwrite."
        return 1
    fi

    if ! openssl x509 -in "$src_crt" -noout >/dev/null 2>&1; then
        log_err "'${src_crt}' is not a valid PEM X.509 certificate."
        return 1
    fi

    echo "Verifying certificate public key matches '${key_path}'..."
    if ! certs_pubkey_match "$src_crt" "$key_path"; then
        log_err "Public key mismatch! '${src_crt}' does NOT match '${key_path}'."
        return 1
    fi

    begin_staging || return 1
    local stg_crt="${STAGING_DIR}/${base}.crt"
    # Extract and normalize a single clean PEM certificate (strips extra bundle certs, CRLF, or read-only mode)
    if ! openssl x509 -in "$src_crt" -out "$stg_crt" 2>/dev/null; then
        log_err "Failed to normalize and stage '${src_crt}'."
        cleanup_staging
        return 1
    fi

    if [[ -f "certs/${base}.crt" ]]; then
        if ! backup_existing_files "certs/${base}.crt"; then
            log_err "Backup failed. Aborting import; existing certificate left untouched."
            cleanup_staging
            return 1
        fi
    fi

    if ! mv -f "$stg_crt" "certs/${base}.crt"; then
        log_err "Failed to install imported certificate 'certs/${base}.crt'."
        cleanup_staging
        return 1
    fi
    cleanup_staging
    invalidate_ca_cache
    log_ok "Signed certificate verified and imported: certs/${base}.crt"
}

create_keystore() {
    ensure_dirs || return 1
    invalidate_ca_cache
    load_ca_cache

    local leaf_crt
    leaf_crt=$(select_leaf "Select the Leaf Certificate to export:") || return
    local base="${leaf_crt%.crt}"

    if [[ ! -f "private/${base}.key" ]]; then
        log_err "Private key 'private/${base}.key' not found."
        return 1
    fi

    # Pre-verify pubkey match silently for unencrypted keys; for encrypted keys,
    # openssl pkcs12 -export verifies the match while prompting for the passphrase only once.
    if ! is_key_encrypted "private/${base}.key"; then
        if ! certs_pubkey_match "certs/${leaf_crt}" "private/${base}.key"; then
            log_err "Public key of 'certs/${leaf_crt}' does NOT match 'private/${base}.key'."
            return 1
        fi
    fi

    local chain_cas=() line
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
        # Also append the selected CA's own parent chain (e.g. Root CA above an Intermediate CA)
        while IFS= read -r line; do
            [[ -n "$line" ]] && chain_cas+=("$line")
        done < <(resolve_ca_chain "certs/${manual_ca}")
    fi

    local chain_res
    chain_res=$(verify_cert_chain "certs/${leaf_crt}" "${chain_cas[@]}") || true
    if [[ "$chain_res" != "OK" ]]; then
        log_warn "Chain verification status for '${leaf_crt}': ${chain_res}."
    fi

    begin_staging || return 1
    local ca_bundle_tmp="${STAGING_DIR}/ca_bundle.pem"
    local inter_bundle_tmp="${STAGING_DIR}/inter_bundle.pem"
    local stg_fullchain="${STAGING_DIR}/${base}-fullchain.crt"
    local stg_p12="${STAGING_DIR}/${base}.p12"

    : > "$ca_bundle_tmp"
    : > "$inter_bundle_tmp"

    local ca_file ca_subj ca_iss has_inter="false"
    for ca_file in "${chain_cas[@]}"; do
        cat "certs/${ca_file}" >> "$ca_bundle_tmp"
        ca_subj=$(get_cert_dn_field "certs/${ca_file}" subject)
        ca_iss=$(get_cert_dn_field "certs/${ca_file}" issuer)
        if [[ -z "$ca_subj" || "$ca_subj" != "$ca_iss" ]]; then
            cat "certs/${ca_file}" >> "$inter_bundle_tmp"
            has_inter="true"
        fi
    done

    # Build fullchain (RFC 8446: leaf + intermediates only; never include self-signed Root CA)
    cat "certs/${leaf_crt}" > "$stg_fullchain"
    if [[ "$has_inter" == "true" ]]; then
        cat "$inter_bundle_tmp" >> "$stg_fullchain"
    else
        log_info "Leaf is signed directly by Root CA (no intermediates); fullchain contains only the leaf certificate (Root CA excluded per RFC 8446)."
    fi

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
        log_err "Failed to create PKCS#12 keystore (wrong passphrase or key/cert mismatch)."
        cleanup_staging
        return 1
    fi

    if ! mv -f "$stg_fullchain" "certs/${base}-fullchain.crt" || ! mv -f "$stg_p12" "keystores/${base}.p12"; then
        log_err "Failed to install exported fullchain or PKCS#12 keystore."
        cleanup_staging
        return 1
    fi
    cleanup_staging

    log_ok "Fullchain created: certs/${base}-fullchain.crt"
    log_ok "PKCS#12 Keystore created: keystores/${base}.p12"
}

inventory_and_verify() {
    if [[ ! -d "certs" ]]; then
        echo "No certs/ directory found."
        return
    fi

    shopt -s nullglob
    local raw_files=(certs/*.crt)
    shopt -u nullglob

    local crt_files=() f
    for f in "${raw_files[@]+${raw_files[@]}}"; do
        [[ "$f" == *-fullchain.crt ]] && continue
        crt_files+=("$f")
    done

    if (( ${#crt_files[@]} == 0 )); then
        echo "No certificates found in certs/."
        return
    fi

    # Preload CA cache once so inventory stays O(N)
    invalidate_ca_cache
    load_ca_cache

    printf "%-28s %-10s %-10s %-12s %s\n" "CERTIFICATE" "TYPE" "STATUS" "CHAIN" "EXPIRES"
    printf "%-28s %-10s %-10s %-12s %s\n" "----------------------------" "----------" "----------" "------------" "------------------------"

    local fname cert_type status chain_status exp_date rem_days
    for f in "${crt_files[@]}"; do
        fname=$(basename "$f")
        if ! openssl x509 -in "$f" -noout >/dev/null 2>&1; then
            printf "%-28s %-10s %-10s %-12s %s\n" "$fname" "INVALID" "CORRUPT" "N/A" "-"
            continue
        fi

        exp_date=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)

        if is_cert_expired "$f"; then
            status="EXPIRED"
        elif is_cert_not_yet_valid "$f"; then
            status="FUTURE"
        elif rem_days=$(get_cert_remaining_days "$f") && (( rem_days < 30 )); then
            status="EXPIRING"
        else
            status="VALID"
        fi

        if is_ca_cert "$f"; then
            local subj iss
            subj=$(get_cert_dn_field "$f" subject)
            iss=$(get_cert_dn_field "$f" issuer)
            if [[ -n "$subj" && "$subj" == "$iss" ]]; then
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

            chain_status=$(verify_cert_chain "$f" "${chain[@]+${chain[@]}}") || true
            if [[ "$chain_status" == "REVOKED" ]]; then
                status="REVOKED"
            fi
        fi

        printf "%-28s %-10s %-10s %-12s %s\n" "$fname" "$cert_type" "$status" "$chain_status" "$exp_date"
    done
}

revoke_and_gencrl() {
    ensure_dirs || return 1
    invalidate_ca_cache
    load_ca_cache

    local candidates=() line
    while IFS= read -r line; do
        [[ -n "$line" ]] && candidates+=("$line")
    done < <(list_leafs; list_cas inter)

    if (( ${#candidates[@]} == 0 )); then
        log_err "No revocable certificates (leaf or intermediate) found in certs/."
        return 1
    fi

    echo "Select the certificate to revoke:"
    local target_crt=""
    PS3="Select Certificate: "
    select target_crt in "${candidates[@]}"; do
        if [[ -n "$target_crt" ]]; then
            break
        else
            echo "Invalid selection." >&2
        fi
    done
    [[ -n "$target_crt" ]] || return

    local issuer_ca=""
    issuer_ca=$(resolve_ca_chain "certs/${target_crt}" | head -n 1 || true)
    if [[ -z "$issuer_ca" ]]; then
        log_warn "Could not automatically determine signing CA for '${target_crt}'."
        issuer_ca=$(select_ca all "Select the signing CA to issue the CRL:" "signing_leaf" "$target_crt") || return
    else
        echo "Detected signing CA: ${issuer_ca}"
    fi

    local ca_name="${issuer_ca%.crt}"
    local ca_key="private/${ca_name}.key"
    if [[ ! -f "$ca_key" ]]; then
        log_err "Private key for CA '${ca_name}' not found at '${ca_key}'."
        return 1
    fi

    local already_revoked="false"
    if [[ -f "certs/${ca_name}.crl" ]] \
        && is_crl_valid_for_ca "certs/${ca_name}.crl" "certs/${issuer_ca}" \
        && is_cert_revoked_in_crl "certs/${target_crt}" "certs/${ca_name}.crl"; then
        if ! is_crl_expired "certs/${ca_name}.crl"; then
            log_info "'${target_crt}' is already revoked in 'certs/${ca_name}.crl'."
            return 0
        fi
        already_revoked="true"
        log_warn "'${target_crt}' is already revoked, but CRL 'certs/${ca_name}.crl' has expired."
    fi

    local confirm=""
    if [[ "$already_revoked" == "true" ]]; then
        read -r -p "Refresh expired CRL 'certs/${ca_name}.crl'? [y/N]: " confirm || return
    else
        read -r -p "Revoke '${target_crt}' and update CRL 'certs/${ca_name}.crl'? [y/N]: " confirm || return
    fi
    if [[ ! "$confirm" =~ ^[Yy] ]]; then
        echo "Operation cancelled."
        return
    fi

    # Stage a copy of the CA CRL database so revoke + gencrl is fully atomic
    local db_dir="config/ca_db/${ca_name}"
    begin_staging || return 1
    local stg_db="${STAGING_DIR}/ca_db"
    local ca_cnf="${STAGING_DIR}/crl.cnf"
    local stg_crl="${STAGING_DIR}/${ca_name}.crl"
    local md_name="${DIGEST#-}"

    mkdir -p "$stg_db" || { cleanup_staging; return 1; }
    if [[ -d "$db_dir" ]]; then
        cp -a "${db_dir}/." "$stg_db/" || { cleanup_staging; return 1; }
    fi
    [[ -f "${stg_db}/index.txt" ]] || : > "${stg_db}/index.txt"
    [[ -f "${stg_db}/crlnumber" ]] || echo "01" > "${stg_db}/crlnumber"

    local esc_stg_db esc_issuer esc_ca_key
    esc_stg_db=$(escape_cnf_value "$stg_db")
    esc_issuer=$(escape_cnf_value "certs/${issuer_ca}")
    esc_ca_key=$(escape_cnf_value "$ca_key")

    cat > "$ca_cnf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
database = ${esc_stg_db}/index.txt
crlnumber = ${esc_stg_db}/crlnumber
default_md = ${md_name}
default_crl_days = ${CRL_DAYS}
crl_extensions = crl_ext
certificate = ${esc_issuer}
private_key = ${esc_ca_key}

[crl_ext]
authorityKeyIdentifier = keyid:always
EOF

    if [[ "$already_revoked" != "true" ]]; then
        local target_serial
        target_serial=$(openssl x509 -in "certs/${target_crt}" -noout -serial 2>/dev/null | cut -d= -f2)
        if [[ -n "$target_serial" ]] && grep -qiE "^R[[:space:]].*[[:space:]]${target_serial}[[:space:]]" "${stg_db}/index.txt"; then
            log_info "Certificate '${target_crt}' already recorded as revoked in CA DB; regenerating CRL..."
        else
            echo "Revoking certificate '${target_crt}'..."
            if ! openssl ca -batch -config "$ca_cnf" -revoke "certs/${target_crt}"; then
                log_err "Failed to revoke certificate. CRL and database left untouched."
                cleanup_staging
                return 1
            fi
        fi
    fi

    echo "Generating CRL (valid ${CRL_DAYS} days)..."
    if ! openssl ca -batch -config "$ca_cnf" -gencrl -out "$stg_crl"; then
        log_err "Failed to generate CRL. CRL and database left untouched."
        cleanup_staging
        return 1
    fi

    # Commit DB and CRL atomically only after both steps succeeded
    if ! mkdir -p "$db_dir" || ! cp -a "${stg_db}/." "$db_dir/" || ! mv -f "$stg_crl" "certs/${ca_name}.crl"; then
        log_err "Failed to commit CRL database or CRL file."
        cleanup_staging
        return 1
    fi
    cleanup_staging
    log_ok "Certificate revoked and CRL updated: certs/${ca_name}.crl"
}

# --- Interactive Menu ---

show_menu() {
    print_header "PKI SwissKnife - Main Menu"
    echo "  Workspace: ${PKI_DIR}"
    echo "------------------------------------------------"
    echo "   1) Create / Renew Root CA"
    echo "   2) Create / Renew Intermediate CA"
    echo "   3) Create / Renew HTTPS/TLS Cert (Server)"
    echo "   4) Create / Renew mTLS Cert (Client / Dual)"
    echo "   5) External CA CSR (Generate / Import Cert)"
    echo "   6) Create Keystore (PKCS#12) & Fullchain"
    echo "   7) Inventory & Verify Certificates"
    echo "   8) Revoke Certificate & Generate CRL"
    echo "   9) Check HTTPS Certificate Expiry (host:port)"
    echo "  10) Configure PKI Directory"
    echo "  11) Update Suite (git pull --ff-only)"
    echo "   q) Exit"
    echo "================================================"
    read -r -p "Select an option [1-11, q]: " opt
}

# --- Main Logic ---

init_config

if (( $# > 0 )); then
    case "$1" in
        update)
            if (( $# > 1 )); then
                log_err "Too many arguments: $*"
                show_help >&2
                exit 1
            fi
            update_repo "false"
            ;;
        https)
            if (( $# > 3 )); then
                log_err "Too many arguments: $*"
                show_help >&2
                exit 1
            fi
            check_cert "${2:-}" "${3:-localhost}"
            ;;
        help|--help|-h)
            if (( $# > 1 )); then
                log_err "Too many arguments: $*"
                show_help >&2
                exit 1
            fi
            show_help
            ;;
        *)
            log_err "Unknown command '$1'."
            show_help >&2
            exit 1
            ;;
    esac
else
    activate_pki_workspace
    while true; do
        opt=""
        if ! show_menu; then
            echo ""
            echo "Exiting..."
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
                read -r -p "Host or host:port [localhost]: " host_in || continue
                host_in=$(trim_ws "$host_in")
                host_in="${host_in:-localhost}"
                if [[ "$host_in" =~ ^\[([^\]]+)\]:([0-9]+)$ ]] || ( [[ "$host_in" == *:* ]] && ! is_ipv6 "$host_in" ); then
                    check_cert "$host_in" "" "true"
                else
                    read -r -p "Port to check: " port_in || continue
                    port_in=$(trim_ws "$port_in")
                    check_cert "$port_in" "$host_in" "true"
                fi
                ;;
            10) configure_pki_dir "false" ;;
            11) update_repo "true" ;;
            [Qq])
                echo "Exiting..."
                exit 0
                ;;
            *) log_err "Invalid option '$opt'." ;;
        esac
        echo ""
    done
fi
