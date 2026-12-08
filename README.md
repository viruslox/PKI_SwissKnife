# PKI SwissKnife

Part of the **SwissKnife** operations suite — a comprehensive Bash toolset for automating the creation and management of a Public Key Infrastructure (PKI) using OpenSSL.
Designed for **User-Space** usage (no root required), covering Root CAs, Intermediate CAs, HTTPS/TLS Server Certificates, mTLS Certificates (Client-only or Dual-Purpose), External CA CSRs (including signed certificate import), PKCS#12 keystores, fullchains, certificate inventory/verification, and CRL revocation.

## Features

* **Interactive Main Menu**: Unified entry point (`PKI_SwissKnife.sh`) with safe self-update support (`update` via `git pull --ff-only`).
* **Atomic Operations**: All key, CSR, certificate, keystore, and CRL generations are staged in a temporary directory (cleaned via `EXIT`/`INT`/`TERM` traps) and committed only when every step succeeds — failed operations never corrupt or delete existing certificates.
* **Root & Intermediate CAs**:
  * Create new CAs, **Renew** existing CAs while keeping the same keypair (extending validity without invalidating signed certificates), or explicitly **Rekey** with timestamped `.bak.<timestamp>` backups.
  * Enforces parent CA eligibility before signing: checks private key presence, expiration, and `pathlen` constraints (e.g., blocks signing sub-intermediates under a `pathlen:0` CA), prevents signing cycles, and warns if a certificate outlives its parent CA or changes Subject DN on renewal.
* **HTTPS/TLS & mTLS Certificates**:
  * Supports Server (`serverAuth`), Client-only (`clientAuth`), and Dual-Purpose mTLS (`serverAuth, clientAuth`) certificates.
  * Full SAN management (add/remove DNS & IPv4/IPv6 SANs, strict IP and per-label DNS validation, optional wildcards, deduplication).
  * Preserves original certificate type (EKU), signing CA, Subject, and SANs on update (with fallback extraction directly from `.crt` if `.cnf` is missing).
  * Protects against name collisions between CAs, leaves, reserved `-fullchain` names, and external CSRs.
* **External CA CSR Workflow**:
  * Generate Server, Client, or Dual-Purpose CSRs with embedded SAN and key-usage extensions (`req_ext`), preserving Subject and SANs when renewing an existing leaf key.
  * Import signed certificates returned by an external CA with automatic public-key verification against the local private key and single-cert PEM normalization.
* **Keystore & Fullchain Export**:
  * Strict cryptographic chain resolution (`openssl verify` isolated from system trust stores) and full-chain validation.
  * Exports web fullchains (`certs/<name>-fullchain.crt`, leaf + intermediates only per RFC 8446).
  * Exports PKCS#12 keystores (`keystores/<name>.p12`, directory mode `0700`, file mode `0600`) with the full CA chain embedded.
* **Inventory & Verification**: Lists all CAs and leaf certificates with type, status (`VALID` / `EXPIRING` / `EXPIRED` / `FUTURE` / `REVOKED` / `CORRUPT`), and chain verification result (including CRL checks along the entire chain, propagating revoked Intermediate CAs to child certificates).
* **Revocation & CRL**: Revoke leaf or intermediate certificates and generate/update `certs/<CA>.crl` (with `authorityKeyIdentifier`).
* **Live Endpoint Expiry Check**: Inspect live TLS endpoints (`host:port`, IPv4, or `[IPv6]:port`) with timeout, `notBefore`/`notAfter` checks, and conditional SNI.
* **Secure, Configurable Defaults**:
  * **Algorithm**: ECDSA (`secp384r1`) with SHA-384 and RFC-compliant `keyUsage` (`digitalSignature`). Optional RSA mode (`KEY_TYPE=rsa`, default 4096-bit, SHA-256).
  * **Encryption**: AES-256 enabled by default for CA keys (`[Y/n]`), optional for leaf keys (`[y/N]`); keys and `.p12` files created atomically with `0600` permissions.
  * **Validity**: 3650d Root CA, 1825d Intermediate CA, 397d Leaf, 30d CRL.

## Requirements

* **Operating System**: Linux, WSL, or macOS.
* `bash` (4.4+)
* **OpenSSL 3.x** (recommended) available in `PATH`:
  * Ubuntu/Debian: `sudo apt install openssl`
  * RHEL/CentOS/Fedora: `sudo dnf install openssl`
  * macOS: `brew install openssl` (ensure Homebrew's `openssl` precedes system LibreSSL in `PATH`, as LibreSSL lacks some OpenSSL 3 flags).
* Standard utilities: `date`, `grep`, `mktemp`, `sed`, `tr`
* Optional utilities: `timeout` (live endpoint check timeout), `git` (self-update), `script` from `util-linux` (automated PTY test suite)

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/viruslox/PKI_SwissKnife.git
   cd PKI_SwissKnife
   ```

2. Ensure the script is executable:
   ```bash
   chmod +x PKI_SwissKnife.sh
   ```

## Usage

### Interactive Menu

Launch the primary entry point without arguments:

```bash
./PKI_SwissKnife.sh
```

```text
================================================
  PKI SwissKnife - Main Menu
================================================
   1) Create / Renew Root CA
   2) Create / Renew Intermediate CA
   3) Create / Renew HTTPS/TLS Cert (Server)
   4) Create / Renew mTLS Cert (Client / Dual)
   5) External CA CSR (Generate / Import Cert)
   6) Create Keystore (PKCS#12) & Fullchain
   7) Inventory & Verify Certificates
   8) Revoke Certificate & Generate CRL
   9) Check HTTPS Certificate Expiry (host:port)
  10) Update Suite (git pull --ff-only)
   q) Exit
================================================
```

### CLI & Automation

```bash
# Show help and environment variable overrides
./PKI_SwissKnife.sh help

# Check certificate expiry on localhost:443
./PKI_SwissKnife.sh https 443

# Check certificate expiry on a remote host, host:port, or IPv6
./PKI_SwissKnife.sh https 443 example.com
./PKI_SwissKnife.sh https example.com:443
./PKI_SwissKnife.sh https '[::1]:443'
```

Environment variable overrides:

```bash
KEY_TYPE="rsa" RSA_BITS="4096" DEFAULT_C="US" DEFAULT_O="AcmeCorp" LEAF_DAYS="365" ./PKI_SwissKnife.sh
```

Supported variables: `KEY_TYPE` (`ec`|`rsa`), `EC_CURVE`, `RSA_BITS`, `DIGEST`, `DEFAULT_C`, `DEFAULT_O`, `ROOT_DAYS`, `INTER_DAYS`, `LEAF_DAYS`, `CRL_DAYS`.

### Updating

Update to the latest version via `git pull --ff-only` (from CLI or main menu option `10`):

```bash
./PKI_SwissKnife.sh update
```

## Running Tests

```bash
./tests/run_tests.sh
```

(Or directly via `./tests/test_pki.sh`.)

## Directory Structure

PKI artifacts are generated in the current working directory (updating existing files creates timestamped `.bak.<timestamp>` backups):

```text
PKI_SwissKnife/
├── PKI_SwissKnife.sh           # Main menu & CLI entrypoint
├── tests/                      # Automated test suite
│   ├── run_tests.sh
│   └── test_pki.sh
├── certs/                      # Public certificates (.crt), web fullchains (-fullchain.crt), CRLs (.crl) (gitignored)
├── private/                    # Private keys (.key, dir 0700, files 0600) (gitignored)
├── keystores/                  # PKCS#12 keystores (.p12, dir 0700, files 0600) (gitignored)
├── csr/                        # Certificate Signing Requests (.csr) (gitignored)
└── config/                     # OpenSSL configs (.cnf), CA serials (.srl), CRL databases (ca_db/) (gitignored)
```

## License

This project is licensed under the GNU General Public License v3.0 (GPLv3) — see the [LICENSE](LICENSE) file for details.

## Disclaimer

These scripts are provided "as is" without warranty of any kind. Protect your CA private keys carefully and always test certificate workflows in a staging environment before deploying to production.
