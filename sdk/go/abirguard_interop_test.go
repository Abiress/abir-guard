package abirguard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type crossVectors struct {
	HashesNistAbc struct {
		InputASCII string `json:"input_ascii"`
		Sha256Hex  string `json:"sha256_hex"`
	} `json:"hashes_nist_abc"`
	CrossSdkEnvelope struct {
		SharedSecretHex string `json:"shared_secret_hex"`
		PlaintextASCII  string `json:"plaintext_ascii"`
		NonceB64        string `json:"nonce_b64"`
		CiphertextB64   string `json:"ciphertext_b64"`
		AuthTagB64      string `json:"auth_tag_b64"`
	} `json:"cross_sdk_envelope"`
}

func TestCrossLanguageVectorCompatibility(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "crypto_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vec crossVectors
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	sum := sha256.Sum256([]byte(vec.HashesNistAbc.InputASCII))
	if hex.EncodeToString(sum[:]) != vec.HashesNistAbc.Sha256Hex {
		t.Fatalf("SHA-256 KAT mismatch")
	}

	shared, err := hex.DecodeString(vec.CrossSdkEnvelope.SharedSecretHex)
	if err != nil {
		t.Fatalf("decode shared secret: %v", err)
	}

	v := NewVault()
	v.mu.Lock()
	v.keypairs["interop-key"] = &KeyPair{
		PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		SecretKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		SharedKey: shared,
	}
	v.secretKeys["interop-key"] = shared
	v.mu.Unlock()

	ct := Ciphertext{
		Nonce:      vec.CrossSdkEnvelope.NonceB64,
		Ciphertext: vec.CrossSdkEnvelope.CiphertextB64,
		AuthTag:    vec.CrossSdkEnvelope.AuthTagB64,
	}
	plain, err := v.Decrypt("interop-key", &ct)
	if err != nil {
		t.Fatalf("Go Decrypt failed on cross-SDK vector: %v", err)
	}
	if string(plain) != vec.CrossSdkEnvelope.PlaintextASCII {
		t.Fatalf("got %q, want %q", string(plain), vec.CrossSdkEnvelope.PlaintextASCII)
	}
}

func FuzzDecryptDoesNotPanic(f *testing.F) {
	f.Add("bad-nonce", "bad-ct", "bad-tag")
	v := NewVault()
	_, _ = v.GenerateKeypair("fuzz-key")
	f.Fuzz(func(t *testing.T, nonce, ct, tag string) {
		_, _ = v.Decrypt("fuzz-key", &Ciphertext{Nonce: nonce, Ciphertext: ct, AuthTag: tag})
	})
}
