# PKI SwissKnife

## Overview

**PKI SwissKnife** is a Bash-based toolset designed to automate the creation and management of a Public Key Infrastructure (PKI) using OpenSSL. It streamlines generating Root CAs, Intermediate CAs, Server TLS Certificates, mTLS Certificates (Client-only or Dual-Purpose), Certificate Signing Requests (CSRs) with SAN extensions, full certificate chains, and PKCS#12 keystores.

Whether you are setting up a development environment, a home lab, or an internal network, this toolset provides a safe, standards-compliant workflow for managing your PKI.

## Features

*   **Root CA Creation**: Generate self-signed Root Certificate Authorities (trust anchors) with AES-256 key encryption enabled by default.
*   **Intermediate CA Creation**: Create Intermediate CAs signed by a Root CA or another Intermediate CA, with configurable `pathlen` constraints (defaults to `pathlen:0`).
*   **HTTPS/TLS Server Certificates**: Generate server certificates (`serverAuth`) with automatic IP detection, optional wildcard SANs, and full SAN management (DNS & IP).
*   **mTLS Certificates**: Specific support for mutual TLS (mTLS), allowing either **Client-only** (`clientAuth`) or **Dual-Purpose** (`serverAuth` + `clientAuth`) certificates.
*   **CSR Generation**: Create Certificate Signing Requests (CSRs) with properly embedded SAN and key-usage extensions (`req_ext`) for external CAs.
*   **Keystore & Chain Management**:
    *   Automatically resolves the full issuer chain from leaf up to the Root CA.
    *   Exports fullchains (`-fullchain.crt`) for Apache/Nginx (leaf + intermediates).
    *   Exports PKCS#12 keystores (`.p12`) for Tomcat/Java with the CA chain embedded.
*   **Certificate Expiry Checker**: Inspect live TLS endpoints (`host:port`) with SNI support and expiry warnings.
*   **Safe Updates & Backups**: Automatically backs up existing keys, certificates, and configs before overwriting, and preserves prior configuration when updating leaf certificates.
*   **Secure Defaults**:
    *   **Algorithm**: ECDSA (`secp384r1`) with RFC-compliant ECDSA `keyUsage` (`digitalSignature`).
    *   **Digest**: SHA-384 (matched to the 192-bit security level of `secp384r1`).
    *   **Encryption**: AES-256 enabled by default for CA private keys (`[Y/n]`), optional for server/leaf keys (`[y/N]`), created with `0600` file permissions.
    *   **Validity**: 3650 days (Root CA), 1825 days (Intermediate CA), 397 days (Leaf certificates, browser-compliant).

## Prerequisites

*   **Operating System**: Linux, macOS (Bash 3.2+ compatible), or WSL.
*   **Dependencies**:
    *   `openssl` must be installed and available in your `PATH`.
        *   Ubuntu/Debian: `sudo apt install openssl`
        *   RHEL/CentOS/Fedora: `sudo dnf install openssl`
        *   macOS: `brew install openssl` (or system LibreSSL/OpenSSL)
    *   `git` (optional, only required for the `update` command).

## Installation

1.  Clone the repository:
    ```bash
    git clone https://github.com/<your-username>/PKI_SwissKnife.git
    cd PKI_SwissKnife
    ```

2.  Make the script executable:
    ```bash
    chmod +x PKI_SwissKnife.sh
    ```

## Usage

### Interactive Mode

Run the script without arguments:

```bash
./PKI_SwissKnife.sh
```

An interactive menu guides you through the available tasks:

```text
------------------------------------------------
      PKI AUTOMATION TOOL - OPENSSL
------------------------------------------------
1) Create Root CA
2) Create Intermediate CA
3) Create HTTPS/TLS Cert (Server)
4) Create mTLS Cert (Client / Dual-Purpose)
5) Create CSR for External CA
6) Create Keystore (PKCS#12) & Fullchain
7) Check HTTPS Certificate Expiry (host:port)
8) Update Toolset
q) Quit
------------------------------------------------
```

### CLI Mode

You can also invoke utility commands directly:

```bash
# Check certificate expiry on localhost:443
./PKI_SwissKnife.sh https 443

# Check certificate expiry on a remote host
./PKI_SwissKnife.sh https 443 example.com
./PKI_SwissKnife.sh https example.com:443

# Update the toolset via git pull
./PKI_SwissKnife.sh update

# Show help and environment variable overrides
./PKI_SwissKnife.sh help
```

### Environment Variable Overrides

You can override defaults without editing the script:

```bash
DEFAULT_C="US" DEFAULT_O="AcmeCorp" LEAF_DAYS="365" ./PKI_SwissKnife.sh
```

Supported variables: `DEFAULT_C`, `DEFAULT_O`, `ROOT_DAYS`, `INTER_DAYS`, `LEAF_DAYS`.

### Directory Structure

The script organizes generated files into the following directories (created in the current working directory):

*   `certs/`: Contains public certificates (`.crt`), full chains (`-fullchain.crt`), and PKCS#12 keystores (`.p12`, mode `0600`).
*   `private/`: Contains private keys (`.key`, directory mode `0700`, file mode `0600`). CA keys are encrypted by default; leaf keys default to unencrypted for automated service startup.
*   `csr/`: Contains Certificate Signing Requests (`.csr`).
*   `config/`: Contains generated OpenSSL configuration files (`.cnf`) and CA serial tracking files (`.srl`).

## Workflow Example

1.  **Initialize the PKI**:
    *   Select option `1` to create your Root CA (e.g., `MyCompanyRoot`). You will be prompted for a password to encrypt the root key.

2.  **Establish an Intermediate CA**:
    *   Select option `2`. Provide a name (e.g., `MyCompanyInter`), select the Root CA created in step 1, and choose the `pathlen` constraint (default `0`).

3.  **Issue Certificates**:
    *   Select option `3` (for HTTPS/TLS servers) or `4` (for mTLS client or dual-purpose certificates).
    *   Enter the domain name or IP (e.g., `app.internal`), configure SANs, and sign it using the Intermediate CA from step 2.

4.  **Export Keystore & Chain**:
    *   Select option `6`, choose your leaf certificate, and confirm the auto-detected CA chain to generate both `certs/<name>-fullchain.crt` and `certs/<name>.p12`.

## License

This project is licensed under the GNU General Public License v3.0 (GPLv3). See the [LICENSE](LICENSE) file for details.
