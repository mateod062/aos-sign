# aos-sign

A secure file signing and verification tool built in Go, using Ed25519 signatures with Argon2id-encrypted private keys.

## Overview

**aos-sign** provides cryptographic digital signature capabilities for file integrity and authenticity verification. It generates detached signatures, making it suitable for any file type without modifying the original content.

### Features

- **Ed25519 Digital Signatures** - Fast, secure, and compact signatures
- **Argon2id Key Derivation** - Memory-hard protection against GPU/ASIC brute-force attacks
- **AES-256-GCM Encryption** - Authenticated encryption for private key protection
- **Streaming File Hashing** - Memory-efficient processing of large files
- **Atomic File Operations** - Safe file writes that prevent corruption
- **Secure Memory Handling** - Sensitive data is zeroed after use

## Installation

### Prerequisites

- Go 1.21 or later

### Build from Source

```bash
git clone https://github.com/mateod062/aos-sign.git
cd aos-sign
go build -o aos-sign ./cmd/aos-sign
```

### Run Tests

```bash
go test ./...
```

## Usage

### Generate a Keypair

Generate an Ed25519 keypair with an encrypted private key:

```bash
./aos-sign keygen
```

This will prompt you for a passphrase and create:
- `public.pem` - Your public key (share this)
- `private.aoskey` - Your encrypted private key (keep this secret)

#### Keygen Options

| Flag | Description | Default |
|------|-------------|---------|
| `-pub <path>` | Output path for public key | `public.pem` |
| `-priv <path>` | Output path for private key | `private.aoskey` |
| `-passphrase <text>` | Set passphrase directly (not recommended for production) | - |
| `-passphrase-stdin true` | Read passphrase from stdin | `false` |
| `-argon2-time <uint>` | Argon2 time parameter | `3` |
| `-argon2-memory <uint>` | Argon2 memory in KiB | `65536` |
| `-argon2-threads <uint>` | Argon2 parallelism | `4` |

### Sign a File

Create a detached signature for a file:

```bash
./aos-sign sign -key private.aoskey -in document.pdf -out document.pdf.sig
```

You will be prompted for your private key passphrase.

#### Sign Options

| Flag | Description | Required |
|------|-------------|----------|
| `-key <path>` | Path to encrypted private key | Yes |
| `-in <path>` | File to sign | Yes |
| `-out <path>` | Output signature file | Yes |
| `-passphrase <text>` | Passphrase for key | No |
| `-passphrase-stdin true` | Read passphrase from stdin | No |

### Verify a Signature

Verify a file against its signature:

```bash
./aos-sign verify -pub public.pem -in document.pdf -sig document.pdf.sig
```

#### Verify Options

| Flag | Description | Required |
|------|-------------|----------|
| `-pub <path>` | Path to public key | Yes |
| `-in <path>` | File to verify | Yes |
| `-sig <path>` | Signature file | Yes |

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success / Signature valid |
| `1` | Error (I/O, parsing, etc.) |
| `2` | Verification failed (invalid signature) |

## Examples

### Basic Workflow

```bash
# 1. Generate a keypair
./aos-sign keygen -pub mykey.pub -priv mykey.aoskey

# 2. Sign a file
./aos-sign sign -key mykey.aoskey -in release.tar.gz -out release.tar.gz.sig

# 3. Verify the signature
./aos-sign verify -pub mykey.pub -in release.tar.gz -sig release.tar.gz.sig
```

### Scripting / CI/CD Integration

```bash
# Using passphrase from environment variable
echo "$SIGNING_KEY_PASSPHRASE" | ./aos-sign sign \
  -key private.aoskey \
  -in artifact.zip \
  -out artifact.zip.sig \
  -passphrase-stdin true

# Check exit code for verification
if ./aos-sign verify -pub public.pem -in artifact.zip -sig artifact.zip.sig; then
  echo "Signature valid"
else
  echo "Signature verification failed!"
  exit 1
fi
```

### Custom Argon2 Parameters

For higher security (slower key derivation):

```bash
./aos-sign keygen \
  -argon2-time 4 \
  -argon2-memory 131072 \
  -argon2-threads 8
```

## File Formats

### Public Key (`*.pem`)

Standard PKIX-formatted X.509 public key in PEM encoding.

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA...
-----END PUBLIC KEY-----
```

### Private Key (`*.aoskey`)

Custom PEM format containing the Argon2 parameters, salt, nonce, and encrypted key material.

```
-----BEGIN AOS-KEY-V1-----
<base64-encoded encrypted key data>
-----END AOS-KEY-V1-----
```

### Signature File (`*.sig`)

JSON format with base64-encoded fields:

```json
{
  "version": "AOS-SIG-V1",
  "algorithm": "SHA-256",
  "file_hash": "<base64-encoded SHA-256 hash>",
  "signature": "<base64-encoded Ed25519 signature>"
}
```

## Security Considerations

### Cryptographic Algorithms

| Purpose | Algorithm |
|---------|-----------|
| Signing | Ed25519 |
| File Hashing | SHA-256 |
| Key Encryption | AES-256-GCM |
| Key Derivation | Argon2id |

### Best Practices

1. **Protect your private key** - Store `*.aoskey` files securely and never share them
2. **Use strong passphrases** - Choose long, random passphrases for key encryption
3. **Verify public keys** - Confirm public key authenticity through a trusted channel
4. **Keep backups** - Store encrypted private key backups securely offline
5. **Avoid `-passphrase` flag** - Use `-passphrase-stdin` or interactive input instead to prevent passphrase leakage in shell history

### Threat Model

- Private keys are encrypted at rest using AES-256-GCM
- Argon2id provides resistance against GPU/ASIC brute-force attacks
- Domain separators prevent signature reuse across different contexts
- Memory is zeroed after processing sensitive data

## Project Structure

```
aos-sign/
├── cmd/
│   └── aos-sign/
│       └── main.go           # Entry point
├── internal/
│   ├── cli/
│   │   ├── commands.go       # CLI command implementations
│   │   └── passphrase.go     # Secure passphrase handling
│   └── crypto/
│       ├── keys.go           # Key generation and encryption
│       ├── sign.go           # Signing and verification
│       └── crypto_test.go    # Unit tests
├── go.mod
├── go.sum
└── README.md
```

## Dependencies

| Package | Purpose |
|---------|---------|
| `golang.org/x/crypto` | Argon2id key derivation |
| `golang.org/x/term` | Secure terminal passphrase input |

All other cryptographic operations use Go's standard library (`crypto/ed25519`, `crypto/sha256`, `crypto/aes`, `crypto/cipher`).

