package cli

import (
	"flag"
	"fmt"
	"os"

	"github.com/mateod062/aos-sign/internal/crypto"
)

const (
	ExitOK           = 0
	ExitError        = 1
	ExitVerifyFailed = 2

	MaxKeyFileSize = 1 << 20
	MaxSigFileSize = 1 << 20
)

type KeygenOptions struct {
	PublicKeyPath  string
	PrivateKeyPath string
	Passphrase     string
	PassphraseFile string
	Argon2Time     uint
	Argon2Memory   uint
	Argon2Threads  uint
}

type SignOptions struct {
	KeyPath        string
	InputPath      string
	OutputPath     string
	Passphrase     string
	PassphraseFile string
}

type VerifyOptions struct {
	PublicKeyPath string
	InputPath     string
	SignaturePath string
}

func RunKeygen(args []string) int {
	opts := &KeygenOptions{}
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.StringVar(&opts.PublicKeyPath, "pub", "public.pem", "Path to write public key")
	fs.StringVar(&opts.PrivateKeyPath, "priv", "private.aoskey", "Path to write encrypted private key")
	fs.StringVar(&opts.Passphrase, "passphrase", "", "Passphrase for private key encryption")
	fs.StringVar(&opts.PassphraseFile, "passphrase-stdin", "", "Read passphrase from stdin (set to 'true' to enable)")
	fs.UintVar(&opts.Argon2Time, "argon2-time", uint(crypto.DefaultArgon2Time), "Argon2 time parameter")
	fs.UintVar(&opts.Argon2Memory, "argon2-memory", uint(crypto.DefaultArgon2Memory), "Argon2 memory parameter (KiB)")
	fs.UintVar(&opts.Argon2Threads, "argon2-threads", uint(crypto.DefaultArgon2Threads), "Argon2 parallelism parameter")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: aos-sign keygen [options]

Generate an Ed25519 keypair for signing files.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  aos-sign keygen
  aos-sign keygen -pub mykey.pem -priv mykey.aoskey
  aos-sign keygen -passphrase "mysecret"
  echo "mysecret" | aos-sign keygen -passphrase-stdin true
`)
	}

	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	var passphrase []byte
	var err error

	if opts.Passphrase != "" {
		passphrase = []byte(opts.Passphrase)
	} else if opts.PassphraseFile == "true" {
		passphrase, err = ReadPassphraseFromStdin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading passphrase: %v\n", err)
			return ExitError
		}
	} else {
		passphrase, err = ReadPassphraseWithConfirm("Enter passphrase: ", "Confirm passphrase: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return ExitError
		}
	}
	defer crypto.ZeroBytes(passphrase)

	if len(passphrase) == 0 {
		fmt.Fprintf(os.Stderr, "Error: passphrase cannot be empty\n")
		return ExitError
	}

	pubKey, privKey, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating keypair: %v\n", err)
		return ExitError
	}

	params := crypto.Argon2Params{
		Time:    uint32(opts.Argon2Time),
		Memory:  uint32(opts.Argon2Memory),
		Threads: uint8(opts.Argon2Threads),
	}

	encryptedKey, err := crypto.EncryptPrivateKey(privKey, passphrase, params)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error encrypting private key: %v\n", err)
		return ExitError
	}

	privPEM := crypto.EncodePrivateKeyPEM(encryptedKey)
	if err := crypto.WriteFileAtomic(opts.PrivateKeyPath, privPEM, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing private key: %v\n", err)
		return ExitError
	}

	pubPEM, err := crypto.EncodePublicKeyPEM(pubKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error encoding public key: %v\n", err)
		return ExitError
	}

	if err := crypto.WriteFileAtomic(opts.PublicKeyPath, pubPEM, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing public key: %v\n", err)
		return ExitError
	}

	fmt.Printf("Generated keypair:\n  Public key:  %s\n  Private key: %s\n", opts.PublicKeyPath, opts.PrivateKeyPath)
	return ExitOK
}

func RunSign(args []string) int {
	opts := &SignOptions{}
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.StringVar(&opts.KeyPath, "key", "", "Path to encrypted private key (required)")
	fs.StringVar(&opts.InputPath, "in", "", "Path to file to sign (required)")
	fs.StringVar(&opts.OutputPath, "out", "", "Path to write signature (required)")
	fs.StringVar(&opts.Passphrase, "passphrase", "", "Passphrase for private key decryption")
	fs.StringVar(&opts.PassphraseFile, "passphrase-stdin", "", "Read passphrase from stdin (set to 'true' to enable)")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: aos-sign sign [options]

Sign a file using Ed25519 and produce a detached signature.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  aos-sign sign -key private.aoskey -in document.pdf -out document.pdf.sig
  aos-sign sign -key private.aoskey -in data.bin -out data.bin.sig -passphrase "mysecret"
  echo "mysecret" | aos-sign sign -key private.aoskey -in file.txt -out file.txt.sig -passphrase-stdin true
`)
	}

	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	if opts.KeyPath == "" || opts.InputPath == "" || opts.OutputPath == "" {
		fmt.Fprintf(os.Stderr, "Error: -key, -in, and -out are required\n")
		fs.Usage()
		return ExitError
	}

	var passphrase []byte
	var err error

	if opts.Passphrase != "" {
		passphrase = []byte(opts.Passphrase)
	} else if opts.PassphraseFile == "true" {
		passphrase, err = ReadPassphraseFromStdin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading passphrase: %v\n", err)
			return ExitError
		}
	} else {
		passphrase, err = ReadPassphrase("Enter passphrase: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return ExitError
		}
	}
	defer crypto.ZeroBytes(passphrase)

	keyPEM, err := crypto.ReadFileLimited(opts.KeyPath, MaxKeyFileSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading private key: %v\n", err)
		return ExitError
	}

	encryptedKey, err := crypto.DecodePrivateKeyPEM(keyPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding private key: %v\n", err)
		return ExitError
	}

	privKey, err := crypto.DecryptPrivateKey(encryptedKey, passphrase)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decrypting private key: %v\n", err)
		return ExitError
	}

	sigFile, err := crypto.SignFile(privKey, opts.InputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error signing file: %v\n", err)
		return ExitError
	}

	sigData, err := sigFile.Marshal()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling signature: %v\n", err)
		return ExitError
	}

	if err := crypto.WriteFileAtomic(opts.OutputPath, sigData, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing signature: %v\n", err)
		return ExitError
	}

	fmt.Printf("Signed: %s -> %s\n", opts.InputPath, opts.OutputPath)
	return ExitOK
}

func RunVerify(args []string) int {
	opts := &VerifyOptions{}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.StringVar(&opts.PublicKeyPath, "pub", "", "Path to public key (required)")
	fs.StringVar(&opts.InputPath, "in", "", "Path to file to verify (required)")
	fs.StringVar(&opts.SignaturePath, "sig", "", "Path to signature file (required)")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: aos-sign verify [options]

Verify a file signature using Ed25519.

Exit codes:
  0: Verification successful (OK)
  1: Error (I/O, parse errors, etc.)
  2: Verification failed (bad signature)

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  aos-sign verify -pub public.pem -in document.pdf -sig document.pdf.sig
`)
	}

	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	if opts.PublicKeyPath == "" || opts.InputPath == "" || opts.SignaturePath == "" {
		fmt.Fprintf(os.Stderr, "Error: -pub, -in, and -sig are required\n")
		fs.Usage()
		return ExitError
	}

	pubPEM, err := crypto.ReadFileLimited(opts.PublicKeyPath, MaxKeyFileSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading public key: %v\n", err)
		return ExitError
	}

	pubKey, err := crypto.DecodePublicKeyPEM(pubPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error decoding public key: %v\n", err)
		return ExitError
	}

	sigData, err := crypto.ReadFileLimited(opts.SignaturePath, MaxSigFileSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading signature file: %v\n", err)
		return ExitError
	}

	sigFile, err := crypto.ParseSignatureFile(sigData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing signature file: %v\n", err)
		return ExitError
	}

	valid, err := crypto.VerifyFile(pubKey, opts.InputPath, sigFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error verifying file: %v\n", err)
		return ExitError
	}

	if valid {
		fmt.Println("OK")
		return ExitOK
	}

	fmt.Println("FAIL")
	return ExitVerifyFailed
}

func PrintUsage() {
	fmt.Fprintf(os.Stderr, `aos-sign - File signing and verification tool using Ed25519

Usage: aos-sign <command> [options]

Commands:
  keygen    Generate an Ed25519 keypair
  sign      Sign a file with a private key
  verify    Verify a file signature with a public key

Run 'aos-sign <command> -h' for more information on a command.

Examples:
  aos-sign keygen -pub mykey.pem -priv mykey.aoskey
  aos-sign sign -key mykey.aoskey -in file.txt -out file.txt.sig
  aos-sign verify -pub mykey.pem -in file.txt -sig file.txt.sig
`)
}
