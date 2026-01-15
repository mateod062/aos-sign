package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyGeneration(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	if len(pub) != ed25519.PublicKeySize {
		t.Errorf("Public key size: got %d, want %d", len(pub), ed25519.PublicKeySize)
	}

	if len(priv) != ed25519.PrivateKeySize {
		t.Errorf("Private key size: got %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
}

func TestPrivateKeyEncryptDecrypt(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	passphrase := []byte("test-passphrase-123")
	params := Argon2Params{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
	}

	encrypted, err := EncryptPrivateKey(priv, passphrase, params)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	decrypted, err := DecryptPrivateKey(encrypted, passphrase)
	if err != nil {
		t.Fatalf("DecryptPrivateKey failed: %v", err)
	}

	if !priv.Equal(decrypted) {
		t.Error("Decrypted key does not match original")
	}
}

func TestPrivateKeyDecryptWrongPassphrase(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	passphrase := []byte("correct-passphrase")
	params := Argon2Params{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
	}

	encrypted, err := EncryptPrivateKey(priv, passphrase, params)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	_, err = DecryptPrivateKey(encrypted, []byte("wrong-passphrase"))
	if err == nil {
		t.Error("DecryptPrivateKey should fail with wrong passphrase")
	}
}

func TestPublicKeyPEMEncodeDecode(t *testing.T) {
	pub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	pemData, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}

	decoded, err := DecodePublicKeyPEM(pemData)
	if err != nil {
		t.Fatalf("DecodePublicKeyPEM failed: %v", err)
	}

	if !pub.Equal(decoded) {
		t.Error("Decoded public key does not match original")
	}
}

func TestPrivateKeyPEMEncodeDecode(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	passphrase := []byte("test-passphrase")
	params := Argon2Params{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
	}

	encrypted, err := EncryptPrivateKey(priv, passphrase, params)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	pemData := EncodePrivateKeyPEM(encrypted)

	decoded, err := DecodePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatalf("DecodePrivateKeyPEM failed: %v", err)
	}

	decrypted, err := DecryptPrivateKey(decoded, passphrase)
	if err != nil {
		t.Fatalf("DecryptPrivateKey failed: %v", err)
	}

	if !priv.Equal(decrypted) {
		t.Error("Decrypted key does not match original")
	}
}

func TestSignAndVerifyHappyPath(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "testfile.txt")
	content := []byte("Hello, World! This is a test file for signing.")
	if err := os.WriteFile(testFile, content, 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	sigFile, err := SignFile(priv, testFile)
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}

	if sigFile.Version != SignatureVersion {
		t.Errorf("Version: got %s, want %s", sigFile.Version, SignatureVersion)
	}

	if sigFile.Algorithm != HashAlgorithm {
		t.Errorf("Algorithm: got %s, want %s", sigFile.Algorithm, HashAlgorithm)
	}

	valid, err := VerifyFile(pub, testFile, sigFile)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}

	if !valid {
		t.Error("Signature verification should succeed")
	}
}

func TestVerifyFailsWithModifiedFile(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "testfile.txt")
	content := []byte("Original content")
	if err := os.WriteFile(testFile, content, 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	sigFile, err := SignFile(priv, testFile)
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}

	modifiedContent := []byte("Modified content")
	if err := os.WriteFile(testFile, modifiedContent, 0644); err != nil {
		t.Fatalf("Failed to modify test file: %v", err)
	}

	valid, err := VerifyFile(pub, testFile, sigFile)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}

	if valid {
		t.Error("Signature verification should fail for modified file")
	}
}

func TestVerifyFailsWithWrongPublicKey(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	wrongPub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "testfile.txt")
	content := []byte("Test content")
	if err := os.WriteFile(testFile, content, 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	sigFile, err := SignFile(priv, testFile)
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}

	valid, err := VerifyFile(wrongPub, testFile, sigFile)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}

	if valid {
		t.Error("Signature verification should fail with wrong public key")
	}
}

func TestVerifyFailsWithTamperedSignature(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "testfile.txt")
	content := []byte("Test content")
	if err := os.WriteFile(testFile, content, 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	sigFile, err := SignFile(priv, testFile)
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}

	sigBytes, _ := base64.StdEncoding.DecodeString(sigFile.Signature)
	sigBytes[0] ^= 0xFF
	sigFile.Signature = base64.StdEncoding.EncodeToString(sigBytes)

	valid, err := VerifyFile(pub, testFile, sigFile)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}

	if valid {
		t.Error("Signature verification should fail with tampered signature")
	}
}

func TestParseSignatureFileRejectsUnknownVersion(t *testing.T) {
	sigJSON := `{
		"version": "UNKNOWN-V2",
		"algorithm": "SHA-256",
		"file_hash": "AAAA",
		"signature": "BBBB"
	}`

	_, err := ParseSignatureFile([]byte(sigJSON))
	if err == nil {
		t.Error("ParseSignatureFile should reject unknown version")
	}
}

func TestParseSignatureFileRejectsUnknownAlgorithm(t *testing.T) {
	sigJSON := `{
		"version": "AOS-SIG-V1",
		"algorithm": "MD5",
		"file_hash": "AAAA",
		"signature": "BBBB"
	}`

	_, err := ParseSignatureFile([]byte(sigJSON))
	if err == nil {
		t.Error("ParseSignatureFile should reject unknown algorithm")
	}
}

func TestParseSignatureFileRejectsInvalidBase64(t *testing.T) {
	sigJSON := `{
		"version": "AOS-SIG-V1",
		"algorithm": "SHA-256",
		"file_hash": "not-valid-base64!!!",
		"signature": "BBBB"
	}`

	_, err := ParseSignatureFile([]byte(sigJSON))
	if err == nil {
		t.Error("ParseSignatureFile should reject invalid base64")
	}
}

func TestSignatureFileMarshalUnmarshal(t *testing.T) {
	sigFile := &SignatureFile{
		Version:   SignatureVersion,
		Algorithm: HashAlgorithm,
		FileHash:  base64.StdEncoding.EncodeToString([]byte("testhash")),
		Signature: base64.StdEncoding.EncodeToString([]byte("testsig")),
	}

	data, err := sigFile.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	parsed, err := ParseSignatureFile(data)
	if err != nil {
		t.Fatalf("ParseSignatureFile failed: %v", err)
	}

	if parsed.Version != sigFile.Version {
		t.Errorf("Version mismatch: got %s, want %s", parsed.Version, sigFile.Version)
	}

	if parsed.Algorithm != sigFile.Algorithm {
		t.Errorf("Algorithm mismatch: got %s, want %s", parsed.Algorithm, sigFile.Algorithm)
	}

	if parsed.FileHash != sigFile.FileHash {
		t.Errorf("FileHash mismatch: got %s, want %s", parsed.FileHash, sigFile.FileHash)
	}

	if parsed.Signature != sigFile.Signature {
		t.Errorf("Signature mismatch: got %s, want %s", parsed.Signature, sigFile.Signature)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "atomic-test.txt")
	content := []byte("atomic write test content")

	if err := WriteFileAtomic(testFile, content, 0644); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}

	read, err := os.ReadFile(testFile)
	if err != nil {
		t.Fatalf("Failed to read file: %v", err)
	}

	if string(read) != string(content) {
		t.Errorf("Content mismatch: got %q, want %q", string(read), string(content))
	}
}

func TestHashFileStreaming(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "hash-test.txt")
	content := []byte("content to hash")

	if err := os.WriteFile(testFile, content, 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	hash, err := HashFileStreaming(testFile)
	if err != nil {
		t.Fatalf("HashFileStreaming failed: %v", err)
	}

	if len(hash) != 32 {
		t.Errorf("Hash length: got %d, want 32", len(hash))
	}
}

func TestFullKeygenSignVerifyWorkflow(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	passphrase := []byte("workflow-test-passphrase")
	params := Argon2Params{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
	}

	encrypted, err := EncryptPrivateKey(priv, passphrase, params)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	privPEM := EncodePrivateKeyPEM(encrypted)

	pubPEM, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}

	tmpDir := t.TempDir()
	privKeyFile := filepath.Join(tmpDir, "private.aoskey")
	pubKeyFile := filepath.Join(tmpDir, "public.pem")
	testFile := filepath.Join(tmpDir, "document.txt")
	sigFile := filepath.Join(tmpDir, "document.txt.sig")

	if err := WriteFileAtomic(privKeyFile, privPEM, 0600); err != nil {
		t.Fatalf("Failed to write private key: %v", err)
	}

	if err := WriteFileAtomic(pubKeyFile, pubPEM, 0644); err != nil {
		t.Fatalf("Failed to write public key: %v", err)
	}

	documentContent := []byte("This is a test document for the full workflow test.")
	if err := os.WriteFile(testFile, documentContent, 0644); err != nil {
		t.Fatalf("Failed to write test document: %v", err)
	}

	loadedPrivPEM, err := ReadFileLimited(privKeyFile, 1<<20)
	if err != nil {
		t.Fatalf("Failed to read private key: %v", err)
	}

	loadedEncrypted, err := DecodePrivateKeyPEM(loadedPrivPEM)
	if err != nil {
		t.Fatalf("Failed to decode private key PEM: %v", err)
	}

	loadedPriv, err := DecryptPrivateKey(loadedEncrypted, passphrase)
	if err != nil {
		t.Fatalf("Failed to decrypt private key: %v", err)
	}

	signature, err := SignFile(loadedPriv, testFile)
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}

	sigData, err := signature.Marshal()
	if err != nil {
		t.Fatalf("Failed to marshal signature: %v", err)
	}

	if err := WriteFileAtomic(sigFile, sigData, 0644); err != nil {
		t.Fatalf("Failed to write signature: %v", err)
	}

	loadedPubPEM, err := ReadFileLimited(pubKeyFile, 1<<20)
	if err != nil {
		t.Fatalf("Failed to read public key: %v", err)
	}

	loadedPub, err := DecodePublicKeyPEM(loadedPubPEM)
	if err != nil {
		t.Fatalf("Failed to decode public key: %v", err)
	}

	loadedSigData, err := ReadFileLimited(sigFile, 1<<20)
	if err != nil {
		t.Fatalf("Failed to read signature file: %v", err)
	}

	loadedSig, err := ParseSignatureFile(loadedSigData)
	if err != nil {
		t.Fatalf("Failed to parse signature file: %v", err)
	}

	valid, err := VerifyFile(loadedPub, testFile, loadedSig)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}

	if !valid {
		t.Error("Full workflow verification should succeed")
	}
}
