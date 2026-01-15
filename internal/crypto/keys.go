package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/argon2"
)

const (
	DefaultArgon2Time    = 3
	DefaultArgon2Memory  = 64 * 1024
	DefaultArgon2Threads = 4
	Argon2KeyLen         = 32
	SaltLen              = 16
	NonceLen             = 12

	PrivateKeyMagic   = "AOS-KEY-V1"
	PrivateKeyPEMType = "AOS ENCRYPTED PRIVATE KEY"
	PublicKeyPEMType  = "PUBLIC KEY"
)

var (
	ErrInvalidKeyFormat = errors.New("invalid key format")
	ErrDecryptionFailed = errors.New("decryption failed: invalid passphrase or corrupted key")
	ErrInvalidMagic     = errors.New("invalid key file magic")
)

type Argon2Params struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}

func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Time:    DefaultArgon2Time,
		Memory:  DefaultArgon2Memory,
		Threads: DefaultArgon2Threads,
	}
}

func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func EncryptPrivateKey(privateKey ed25519.PrivateKey, passphrase []byte, params Argon2Params) ([]byte, error) {
	salt := make([]byte, SaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	derivedKey := argon2.IDKey(passphrase, salt, params.Time, params.Memory, params.Threads, Argon2KeyLen)
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, NonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	seed := privateKey.Seed()
	defer zeroBytes(seed)

	ciphertext := gcm.Seal(nil, nonce, seed, nil)

	magicBytes := []byte(PrivateKeyMagic)
	buf := make([]byte, 0, len(magicBytes)+4+4+1+SaltLen+NonceLen+len(ciphertext))
	buf = append(buf, magicBytes...)

	paramBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(paramBuf, params.Time)
	buf = append(buf, paramBuf...)

	binary.BigEndian.PutUint32(paramBuf, params.Memory)
	buf = append(buf, paramBuf...)

	buf = append(buf, params.Threads)
	buf = append(buf, salt...)
	buf = append(buf, nonce...)
	buf = append(buf, ciphertext...)

	return buf, nil
}

func DecryptPrivateKey(encryptedData, passphrase []byte) (ed25519.PrivateKey, error) {
	magic := []byte(PrivateKeyMagic)
	minLen := len(magic) + 4 + 4 + 1 + SaltLen + NonceLen + ed25519.SeedSize + 16

	if len(encryptedData) < minLen {
		return nil, ErrInvalidKeyFormat
	}

	if string(encryptedData[:len(magic)]) != PrivateKeyMagic {
		return nil, ErrInvalidMagic
	}

	offset := len(magic)

	time := binary.BigEndian.Uint32(encryptedData[offset:])
	offset += 4

	memory := binary.BigEndian.Uint32(encryptedData[offset:])
	offset += 4

	threads := encryptedData[offset]
	offset++

	salt := encryptedData[offset : offset+SaltLen]
	offset += SaltLen

	nonce := encryptedData[offset : offset+NonceLen]
	offset += NonceLen

	ciphertext := encryptedData[offset:]

	derivedKey := argon2.IDKey(passphrase, salt, time, memory, threads, Argon2KeyLen)
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	seed, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer zeroBytes(seed)

	if len(seed) != ed25519.SeedSize {
		return nil, ErrInvalidKeyFormat
	}

	return ed25519.NewKeyFromSeed(seed), nil
}

func EncodePrivateKeyPEM(encryptedKey []byte) []byte {
	block := &pem.Block{
		Type:  PrivateKeyPEMType,
		Bytes: encryptedKey,
	}
	return pem.EncodeToMemory(block)
}

func DecodePrivateKeyPEM(pemData []byte) ([]byte, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != PrivateKeyPEMType {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}
	return block.Bytes, nil
}

func EncodePublicKeyPEM(publicKey ed25519.PublicKey) ([]byte, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	block := &pem.Block{
		Type:  PublicKeyPEMType,
		Bytes: pkixBytes,
	}
	return pem.EncodeToMemory(block), nil
}

func DecodePublicKeyPEM(pemData []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != PublicKeyPEMType {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	ed25519Pub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("key is not an Ed25519 public key")
	}

	return ed25519Pub, nil
}

func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	tmpFile, err := os.CreateTemp(dir, base+".tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	success := false
	defer func() {
		if !success {
			tmpFile.Close()
			os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("failed to write data: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("failed to sync file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close file: %w", err)
	}

	if err := os.Chmod(tmpPath, perm); err != nil {
		if runtime.GOOS != "windows" {
			return fmt.Errorf("failed to set permissions: %w", err)
		}
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to rename file: %w", err)
	}

	success = true
	return nil
}

func ReadFileLimited(path string, maxSize int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	if info.Size() > maxSize {
		return nil, fmt.Errorf("file size %d exceeds maximum %d", info.Size(), maxSize)
	}

	return io.ReadAll(io.LimitReader(f, maxSize))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func ZeroBytes(b []byte) {
	zeroBytes(b)
}
