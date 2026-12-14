package abirguard

import (
	"bytes"
	"testing"
)

func TestMLKEM768RoundTripAndRejection(t *testing.T) {
	kp, err := GenerateMLKEM768()
	if err != nil {
		t.Fatalf("GenerateMLKEM768: %v", err)
	}
	if len(kp.EncapsulationKey) != 1184 || len(kp.DecapsulationSeed) != 64 {
		t.Fatalf("unexpected ML-KEM-768 key lengths: pk=%d seed=%d", len(kp.EncapsulationKey), len(kp.DecapsulationSeed))
	}
	ct, ss1, err := EncapsulateMLKEM768(kp.EncapsulationKey)
	if err != nil {
		t.Fatalf("EncapsulateMLKEM768: %v", err)
	}
	if len(ct) != 1088 || len(ss1) != 32 {
		t.Fatalf("unexpected ML-KEM-768 ct/ss lengths: ct=%d ss=%d", len(ct), len(ss1))
	}
	ss2, err := DecapsulateMLKEM768(kp.DecapsulationSeed, ct)
	if err != nil {
		t.Fatalf("DecapsulateMLKEM768: %v", err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("ML-KEM-768 shared secret mismatch")
	}

	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xFF
	badSS, err := DecapsulateMLKEM768(kp.DecapsulationSeed, tampered)
	if err == nil && bytes.Equal(badSS, ss1) {
		t.Fatal("tampered ML-KEM-768 ciphertext yielded identical secret")
	}
}

func TestMLKEM1024RoundTripAndRejection(t *testing.T) {
	kp, err := GenerateMLKEM1024()
	if err != nil {
		t.Fatalf("GenerateMLKEM1024: %v", err)
	}
	if len(kp.EncapsulationKey) != 1568 || len(kp.DecapsulationSeed) != 64 {
		t.Fatalf("unexpected ML-KEM-1024 key lengths: pk=%d seed=%d", len(kp.EncapsulationKey), len(kp.DecapsulationSeed))
	}
	ct, ss1, err := EncapsulateMLKEM1024(kp.EncapsulationKey)
	if err != nil {
		t.Fatalf("EncapsulateMLKEM1024: %v", err)
	}
	if len(ct) != 1568 || len(ss1) != 32 {
		t.Fatalf("unexpected ML-KEM-1024 ct/ss lengths: ct=%d ss=%d", len(ct), len(ss1))
	}
	ss2, err := DecapsulateMLKEM1024(kp.DecapsulationSeed, ct)
	if err != nil {
		t.Fatalf("DecapsulateMLKEM1024: %v", err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("ML-KEM-1024 shared secret mismatch")
	}

	if _, err := DecapsulateMLKEM1024(kp.DecapsulationSeed, []byte("short")); err == nil {
		t.Fatal("expected error for malformed ML-KEM-1024 ciphertext")
	}
}

func TestHybridKEM1024X25519TranscriptBinding(t *testing.T) {
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("GenerateHybridKeyPair: %v", err)
	}
	ctx := []byte("aqdi-satcom-channel-1")
	ct, ssEnc, err := HybridEncapsulate(kp.MLKemPK, kp.X25519PK, ctx)
	if err != nil {
		t.Fatalf("HybridEncapsulate: %v", err)
	}
	ssDec, err := HybridDecapsulate(kp, ct, ctx)
	if err != nil {
		t.Fatalf("HybridDecapsulate: %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("HybridEncapsulate and HybridDecapsulate keys diverged")
	}

	wrongCtx, err := HybridDecapsulate(kp, ct, []byte("wrong-context"))
	if err != nil {
		t.Fatalf("HybridDecapsulate unexpected error: %v", err)
	}
	if bytes.Equal(ssEnc, wrongCtx) {
		t.Fatal("transcript context mismatch must yield distinct key")
	}
}

func TestHybridKEMFailsClosedOnShortSecrets(t *testing.T) {
	if _, err := DeriveTranscriptKey([]byte("short"), make([]byte, 32), nil, nil, nil, nil, nil); err == nil {
		t.Fatal("expected error on short mlSS")
	}
	if _, err := DeriveTranscriptKey(make([]byte, 32), []byte("short"), nil, nil, nil, nil, nil); err == nil {
		t.Fatal("expected error on short xSS")
	}
}

func TestPQCVaultPerMessageHybridAndVersionedRotation(t *testing.T) {
	v := NewPQCVault()
	if _, err := v.GenerateKeypair("agent-pqc"); err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	ct1, err := v.Encrypt("agent-pqc", []byte("secret-gen-1"))
	if err != nil {
		t.Fatalf("Encrypt v1: %v", err)
	}
	if ct1.KemCiphertext == "" || ct1.X25519EphPK == "" || ct1.KeyVersion != 1 {
		t.Fatalf("expected PQC hybrid envelope fields and KeyVersion=1, got ver=%d", ct1.KeyVersion)
	}

	// Rotate to version 2 while keeping historical version 1 decryptable
	if _, err := v.GenerateKeypair("agent-pqc"); err != nil {
		t.Fatalf("GenerateKeypair v2: %v", err)
	}
	ct2, err := v.Encrypt("agent-pqc", []byte("secret-gen-2"))
	if err != nil {
		t.Fatalf("Encrypt v2: %v", err)
	}
	if ct2.KeyVersion != 2 {
		t.Fatalf("expected KeyVersion=2, got %d", ct2.KeyVersion)
	}

	p1, err := v.Decrypt("agent-pqc", ct1)
	if err != nil || string(p1) != "secret-gen-1" {
		t.Fatalf("Decrypt v1 after rotation failed: %v (%q)", err, string(p1))
	}
	p2, err := v.Decrypt("agent-pqc", ct2)
	if err != nil || string(p2) != "secret-gen-2" {
		t.Fatalf("Decrypt v2 failed: %v (%q)", err, string(p2))
	}

	// Downgrade attempt (stripping KemCiphertext) must fail
	if _, err := v.Decrypt("agent-pqc", &Ciphertext{
		Nonce:      ct2.Nonce,
		Ciphertext: ct2.Ciphertext,
		AuthTag:    ct2.AuthTag,
	}); err == nil {
		t.Fatal("expected PQC vault to reject stripped non-PQ downgrade ciphertext")
	}
}

func TestMLDSA44And65And87Signatures(t *testing.T) {
	msg := []byte("ABIR-GUARD-FIPS204-SIGNATURE-TEST")

	kp44, err := GenerateMLDSA44()
	if err != nil {
		t.Fatalf("GenerateMLDSA44: %v", err)
	}
	sig44, err := SignMLDSA44(kp44.SecretKey, msg)
	if err != nil {
		t.Fatalf("SignMLDSA44: %v", err)
	}
	if !VerifyMLDSA44(kp44.PublicKey, msg, sig44) {
		t.Fatal("VerifyMLDSA44 valid signature failed")
	}
	if VerifyMLDSA44(kp44.PublicKey, []byte("tampered"), sig44) {
		t.Fatal("VerifyMLDSA44 accepted tampered message")
	}

	kp65, err := GenerateMLDSA65()
	if err != nil {
		t.Fatalf("GenerateMLDSA65: %v", err)
	}
	sig65, err := SignMLDSA65(kp65.SecretKey, msg)
	if err != nil {
		t.Fatalf("SignMLDSA65: %v", err)
	}
	if !VerifyMLDSA65(kp65.PublicKey, msg, sig65) {
		t.Fatal("VerifyMLDSA65 valid signature failed")
	}
	if VerifyMLDSA65(kp65.PublicKey, msg, append([]byte{sig65[0] ^ 1}, sig65[1:]...)) {
		t.Fatal("VerifyMLDSA65 accepted forged signature")
	}

	kp87, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	sig87, err := SignMLDSA87(kp87.SecretKey, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if !VerifyMLDSA87(kp87.PublicKey, msg, sig87) {
		t.Fatal("VerifyMLDSA87 valid signature failed")
	}
	if VerifyMLDSA87(kp87.PublicKey, msg, []byte("short-sig")) {
		t.Fatal("VerifyMLDSA87 accepted malformed short signature")
	}
}

func TestVaultDefensiveCopyAndRevocationRotationAndShamirBounds(t *testing.T) {
	v := NewVault()
	kp, err := v.GenerateKeypair("go-agent")
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if len(kp.SharedKey) > 0 {
		kp.SharedKey[0] ^= 0xFF
	}
	ct, err := v.Encrypt("go-agent", []byte("vault-intact"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := v.Decrypt("go-agent", ct)
	if err != nil || string(pt) != "vault-intact" {
		t.Fatalf("External SharedKey mutation corrupted vault: err=%v pt=%q", err, pt)
	}

	if err := v.RevokeKey("go-agent", "compromised", "test", ""); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if err := v.RotateKey("go-agent"); err == nil {
		t.Fatal("RotateKey must reject revoked key")
	}

	pqv := NewPQCVault()
	if _, err := pqv.GenerateKeypair("pq-v"); err != nil {
		t.Fatalf("PQ GenerateKeypair: %v", err)
	}
	pqCt, err := pqv.Encrypt("pq-v", []byte("hi"))
	if err != nil {
		t.Fatalf("PQ Encrypt: %v", err)
	}
	pqCt.KeyVersion = 999
	if _, err := pqv.Decrypt("pq-v", pqCt); err == nil {
		t.Fatal("Decrypt must fail closed on unknown non-zero KeyVersion")
	}

	if _, err := ShamirSplit(nil, 2, 3); err == nil {
		t.Fatal("ShamirSplit must reject empty secret")
	}
	shares, err := ShamirSplit([]byte("sec"), 2, 3)
	if err != nil {
		t.Fatalf("ShamirSplit: %v", err)
	}
	if _, err := ShamirReconstruct(shares[:1]); err == nil {
		t.Fatal("ShamirReconstruct must reject single share")
	}
	shares[0].Data[0] = 251
	if _, err := ShamirReconstruct(shares[:2]); err == nil {
		t.Fatal("ShamirReconstruct must reject GF(251) element >= 251")
	}
}
