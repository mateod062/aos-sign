package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	SignatureVersion = "AOS-SIG-V1"
	HashAlgorithm    = "SHA-256"
	DomainSeparator  = "AOS-SIG-V1\x00"
	MaxSigFileSize   = 1 << 20
)

var (
	ErrUnknownVersion   = errors.New("unknown signature version")
	ErrUnknownAlgorithm = errors.New("unknown hash algorithm")
	ErrInvalidSignature = errors.New("invalid signature")
	ErrInvalidBase64    = errors.New("invalid base64 encoding")
)

type SignatureFile struct {
	Version   string `json:"version"`
	Algorithm string `json:"algorithm"`
	FileHash  string `json:"file_hash"`
	Signature string `json:"signature"`
}

func HashFileStreaming(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("failed to hash file: %w", err)
	}

	return h.Sum(nil), nil
}

func buildSignedMessage(fileHash []byte) []byte {
	msg := make([]byte, 0, len(DomainSeparator)+len(fileHash))
	msg = append(msg, []byte(DomainSeparator)...)
	msg = append(msg, fileHash...)
	return msg
}

func SignFile(privateKey ed25519.PrivateKey, filePath string) (*SignatureFile, error) {
	fileHash, err := HashFileStreaming(filePath)
	if err != nil {
		return nil, err
	}

	msg := buildSignedMessage(fileHash)
	signature := ed25519.Sign(privateKey, msg)

	return &SignatureFile{
		Version:   SignatureVersion,
		Algorithm: HashAlgorithm,
		FileHash:  base64.StdEncoding.EncodeToString(fileHash),
		Signature: base64.StdEncoding.EncodeToString(signature),
	}, nil
}

func (sf *SignatureFile) Marshal() ([]byte, error) {
	return json.MarshalIndent(sf, "", "  ")
}

func ParseSignatureFile(data []byte) (*SignatureFile, error) {
	var sf SignatureFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("failed to parse signature file: %w", err)
	}

	if sf.Version != SignatureVersion {
		return nil, fmt.Errorf("%w: %s", ErrUnknownVersion, sf.Version)
	}

	if sf.Algorithm != HashAlgorithm {
		return nil, fmt.Errorf("%w: %s", ErrUnknownAlgorithm, sf.Algorithm)
	}

	if _, err := base64.StdEncoding.DecodeString(sf.FileHash); err != nil {
		return nil, fmt.Errorf("%w in file_hash: %v", ErrInvalidBase64, err)
	}

	if _, err := base64.StdEncoding.DecodeString(sf.Signature); err != nil {
		return nil, fmt.Errorf("%w in signature: %v", ErrInvalidBase64, err)
	}

	return &sf, nil
}

func VerifyFile(publicKey ed25519.PublicKey, filePath string, sigFile *SignatureFile) (bool, error) {
	fileHash, err := HashFileStreaming(filePath)
	if err != nil {
		return false, err
	}

	storedHash, err := base64.StdEncoding.DecodeString(sigFile.FileHash)
	if err != nil {
		return false, fmt.Errorf("%w in file_hash: %v", ErrInvalidBase64, err)
	}

	signature, err := base64.StdEncoding.DecodeString(sigFile.Signature)
	if err != nil {
		return false, fmt.Errorf("%w in signature: %v", ErrInvalidBase64, err)
	}

	if len(signature) != ed25519.SignatureSize {
		return false, nil
	}

	msg := buildSignedMessage(storedHash)

	if !ed25519.Verify(publicKey, msg, signature) {
		return false, nil
	}

	if len(fileHash) != len(storedHash) {
		return false, nil
	}

	for i := range fileHash {
		if fileHash[i] != storedHash[i] {
			return false, nil
		}
	}

	return true, nil
}
