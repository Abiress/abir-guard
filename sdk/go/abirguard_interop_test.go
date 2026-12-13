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
	HybridTranscriptKDF struct {
		MlSSHex      string `json:"ml_ss_hex"`
		XSSHex       string `json:"x_ss_hex"`
		MlPKASCII    string `json:"ml_pk_ascii"`
		XPKASCII     string `json:"x_pk_ascii"`
		MlCTASCII    string `json:"ml_ct_ascii"`
		XCTASCII     string `json:"x_ct_ascii"`
		ContextASCII string `json:"context_ascii"`
		DerivedHex   string `json:"derived_hex"`
	} `json:"hybrid_transcript_kdf"`
	MLDSA87FIPS204 struct {
		MessageASCII string `json:"message_ascii"`
		PKB64        string `json:"pk_b64"`
		SigB64       string `json:"sig_b64"`
	} `json:"mldsa87_fips204"`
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

	mlSS, err := hex.DecodeString(vec.HybridTranscriptKDF.MlSSHex)
	if err != nil {
		t.Fatalf("decode ml_ss_hex: %v", err)
	}
	xSS, err := hex.DecodeString(vec.HybridTranscriptKDF.XSSHex)
	if err != nil {
		t.Fatalf("decode x_ss_hex: %v", err)
	}
	derived, err := DeriveTranscriptKey(
		mlSS,
		xSS,
		[]byte(vec.HybridTranscriptKDF.MlPKASCII),
		[]byte(vec.HybridTranscriptKDF.XPKASCII),
		[]byte(vec.HybridTranscriptKDF.MlCTASCII),
		[]byte(vec.HybridTranscriptKDF.XCTASCII),
		[]byte(vec.HybridTranscriptKDF.ContextASCII),
	)
	if err != nil {
		t.Fatalf("DeriveTranscriptKey failed: %v", err)
	}
	if hex.EncodeToString(derived) != vec.HybridTranscriptKDF.DerivedHex {
		t.Fatalf("hybrid transcript KDF mismatch: got %s, want %s", hex.EncodeToString(derived), vec.HybridTranscriptKDF.DerivedHex)
	}

	dsaPK, err := base64.StdEncoding.DecodeString(vec.MLDSA87FIPS204.PKB64)
	if err != nil {
		t.Fatalf("decode mldsa87 pk: %v", err)
	}
	dsaSig, err := base64.StdEncoding.DecodeString(vec.MLDSA87FIPS204.SigB64)
	if err != nil {
		t.Fatalf("decode mldsa87 sig: %v", err)
	}
	if !VerifyMLDSA87(dsaPK, []byte(vec.MLDSA87FIPS204.MessageASCII), dsaSig) {
		t.Fatal("Go VerifyMLDSA87 failed on cross-SDK FIPS 204 vector")
	}
	if VerifyMLDSA87(dsaPK, []byte("tampered"), dsaSig) {
		t.Fatal("Go VerifyMLDSA87 accepted tampered cross-SDK message")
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
