# PKI SwissKnife

## Overview

**PKI SwissKnife** is a Bash-based toolset designed to automate the creation and management of a Public Key Infrastructure (PKI) using OpenSSL. It handles Root CAs, Intermediate CAs, HTTPS/TLS Server Certificates, mTLS Certificates (Client-only or Dual-Purpose), External CA CSRs (including signed certificate import), PKCS#12 keystores, fullchains, certificate inventory/verification, and CRL revocation.

## Features

*   **Atomic Operations**: All key, CSR, certificate, keystore, and CRL generations are staged in a temporary directory (cleaned via `trap` on exit/interrupt) and committed only when every step succeeds — failed operations never corrupt or delete existing certificates.
*   **Root & Intermediate CAs**:
    *   Create new CAs or **Renew** existing CAs while keeping the same keypair (extending validity without invalidating signed certificates), or explicitly **Rekey** with timestamped backups.
    *   Enforces parent CA eligibility before signing: checks private key presence, expiration, and `pathlen` constraints (e.g., blocks signing sub-intermediates under a `pathlen:0` CA), and warns if a certificate outlives its parent CA.
*   **HTTPS/TLS & mTLS Certificates**:
    *   Supports Server (`serverAuth`), Client-only (`clientAuth`), and Dual-Purpose mTLS (`serverAuth, clientAuth`) certificates.
    *   Full SAN management (add/remove DNS & IPv4/IPv6 SANs, strict IP validation, optional wildcards, deduplication).
    *   Preserves original certificate type (EKU), signing CA, Subject, and SANs on update (with fallback extraction directly from `.crt` if `.cnf` is missing).
    *   Protects against name collisions between CAs, leaves, and external CSRs.
*   **External CA CSR Workflow**:
    *   Generate Server, Client, or Dual-Purpose CSRs with embedded SAN and key-usage extensions (`req_ext`).
    *   Import signed certificates returned by an external CA with automatic public-key verification against the local private key.
*   **Keystore & Fullchain Export**:
    *   Strict cryptographic chain resolution (`openssl verify`) and full-chain validation.
    *   Exports web fullchains (`certs/<name>-fullchain.crt`, leaf + intermediates only per RFC 8446).
    *   Exports PKCS#12 keystores (`keystores/<name>.p12`, directory mode `0700`, file mode `0600`) with the full CA chain embedded.
*   **Inventory & Verification**: Lists all CAs and leaf certificates with type, expiration/revocation status (`VALID` / `EXPIRING` / `EXPIRED` / `REVOKED`), and chain verification result (including CRL checks).
*   **Revocation & CRL**: Revoke leaf or intermediate certificates and generate/update `certs/<CA>.crl`.
*   **Live Endpoint Expiry Check**: Inspect live TLS endpoints (`host:port`, IPv4, or `[IPv6]:port`) with timeout and conditional SNI.
*   **Secure, Configurable Defaults**:
    *   **Algorithm**: ECDSA (`secp384r1`) with SHA-384 and RFC-compliant `keyUsage` (`digitalSignature`). Optional RSA mode (`KEY_TYPE=rsa`, default 4096-bit, SHA-256).
    *   **Encryption**: AES-256 enabled by default for CA keys (`[Y/n]`), optional for leaf keys (`[y/N]`); keys and `.p12` files created atomically with `0600` permissions.
    *   **Validity**: 3650d Root CA, 1825d Intermediate CA, 397d Leaf, 30d CRL.

## Prerequisites

*   **Operating System**: Linux, WSL, or macOS.
*   **Dependencies**:
    *   **OpenSSL 3.x** (recommended) available in `PATH`:
        *   Ubuntu/Debian: `sudo apt install openssl`
        *   RHEL/CentOS/Fedora: `sudo dnf install openssl`
        *   macOS: `brew install openssl` (ensure Homebrew's `openssl` precedes system LibreSSL in `PATH`, as LibreSSL lacks some OpenSSL 3 flags).
    *   `git` (optional, only required for the `update` command).
    *   `script` (from `util-linux`, optional, only required to run the automated test suite).

## Installation

1.  Clone the repository:
    ```bash
    git clone https://github.com/viruslox/PKI_SwissKnife.git
    cd PKI_SwissKnife
    ```

2.  Make the script executable:
    ```bash
    chmod +x PKI_SwissKnife.sh
    ```

## Usage

### Interactive Mode

```bash
./PKI_SwissKnife.sh
```

```text
------------------------------------------------
          PKI SWISSKNIFE - OPENSSL
------------------------------------------------
 1) Create / Renew Root CA
 2) Create / Renew Intermediate CA
 3) Create / Renew HTTPS/TLS Cert (Server)
 4) Create / Renew mTLS Cert (Client / Dual)
 5) External CA CSR (Generate / Import Cert)
 6) Create Keystore (PKCS#12) & Fullchain
 7) Inventory & Verify Certificates
 8) Revoke Certificate & Generate CRL
 9) Check HTTPS Certificate Expiry (host:port)
10) Update Toolset
 q) Quit
------------------------------------------------
```

### CLI Mode

```bash
# Check certificate expiry on localhost:443
./PKI_SwissKnife.sh https 443

# Check certificate expiry on a remote host or IPv6
./PKI_SwissKnife.sh https 443 example.com
./PKI_SwissKnife.sh https example.com:443
./PKI_SwissKnife.sh https '[::1]:443'

# Update the toolset via git pull --ff-only
./PKI_SwissKnife.sh update

# Show help and environment variable overrides
./PKI_SwissKnife.sh help
```

### Environment Variable Overrides

```bash
KEY_TYPE="rsa" RSA_BITS="4096" DEFAULT_C="US" DEFAULT_O="AcmeCorp" LEAF_DAYS="365" ./PKI_SwissKnife.sh
```

Supported variables: `KEY_TYPE` (`ec`|`rsa`), `EC_CURVE`, `RSA_BITS`, `DIGEST`, `DEFAULT_C`, `DEFAULT_O`, `ROOT_DAYS`, `INTER_DAYS`, `LEAF_DAYS`, `CRL_DAYS`.

### Directory Structure

Generated in the current working directory:

*   `certs/`: Public certificates (`.crt`), web fullchains (`-fullchain.crt`), and CRLs (`.crl`).
*   `private/`: Private keys (`.key`, directory mode `0700`, file mode `0600`).
*   `keystores/`: PKCS#12 keystores (`.p12`, directory mode `0700`, file mode `0600`).
*   `csr/`: Certificate Signing Requests (`.csr`).
*   `config/`: OpenSSL configuration files (`.cnf`), CA serial files (`.srl`), and CRL databases (`ca_db/`).

## Running Tests

```bash
./tests/test_pki.sh
```

## License

This project is licensed under the GNU General Public License v3.0 (GPLv3). See the [LICENSE](LICENSE) file for details.
