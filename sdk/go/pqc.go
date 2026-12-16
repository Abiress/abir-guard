package abirguard

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

// MLKEMKeyPair holds serialized NIST FIPS 203 ML-KEM key material.
// EncapsulationKey is safe to publish; DecapsulationSeed (64 bytes) is secret.
type MLKEMKeyPair struct {
	ParameterSet      string `json:"parameter_set"`
	EncapsulationKey  []byte `json:"encapsulation_key"`
	DecapsulationSeed []byte `json:"decapsulation_seed"`
}

// GenerateMLKEM768 generates a NIST FIPS 203 ML-KEM-768 keypair.
func GenerateMLKEM768() (*MLKEMKeyPair, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("mlkem768 keygen: %w", err)
	}
	return &MLKEMKeyPair{
		ParameterSet:      "ML-KEM-768",
		EncapsulationKey:  dk.EncapsulationKey().Bytes(),
		DecapsulationSeed: dk.Bytes(),
	}, nil
}

// EncapsulateMLKEM768 encapsulates a 32-byte shared secret to an ML-KEM-768 public key.
func EncapsulateMLKEM768(encapsulationKey []byte) (ciphertext, sharedSecret []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapsulationKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", err)
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

// DecapsulateMLKEM768 recovers the 32-byte shared secret from an ML-KEM-768 ciphertext.
func DecapsulateMLKEM768(decapsulationSeed, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(decapsulationSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 decapsulation seed: %w", err)
	}
	ss, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem768 decapsulate: %w", err)
	}
	return ss, nil
}

// GenerateMLKEM1024 generates a NIST FIPS 203 ML-KEM-1024 keypair.
func GenerateMLKEM1024() (*MLKEMKeyPair, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("mlkem1024 keygen: %w", err)
	}
	return &MLKEMKeyPair{
		ParameterSet:      "ML-KEM-1024",
		EncapsulationKey:  dk.EncapsulationKey().Bytes(),
		DecapsulationSeed: dk.Bytes(),
	}, nil
}

// EncapsulateMLKEM1024 encapsulates a 32-byte shared secret to an ML-KEM-1024 public key.
func EncapsulateMLKEM1024(encapsulationKey []byte) (ciphertext, sharedSecret []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-KEM-1024 encapsulation key: %w", err)
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

// DecapsulateMLKEM1024 recovers the 32-byte shared secret from an ML-KEM-1024 ciphertext.
func DecapsulateMLKEM1024(decapsulationSeed, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(decapsulationSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 decapsulation seed: %w", err)
	}
	ss, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem1024 decapsulate: %w", err)
	}
	return ss, nil
}

// HybridKeyPair holds paired ML-KEM-1024 and X25519 keys.
type HybridKeyPair struct {
	MLKemPK    []byte
	X25519PK   []byte
	MLKemSeed  []byte
	X25519SK   []byte
}

// HybridCiphertext carries both post-quantum and classical encapsulation outputs.
type HybridCiphertext struct {
	MLKemCT           []byte
	X25519EphemeralPK []byte
}

// DeriveTranscriptKey combines ML-KEM and X25519 shared secrets via domain-separated
// transcript-bound HKDF-SHA384 (matching Python HybridKem.derive_transcript_key
// and Rust quantum_kernel::hybrid_transcript_combine).
func DeriveTranscriptKey(mlSS, xSS, mlPK, xPK, mlCT, xCT, context []byte) ([]byte, error) {
	if len(mlSS) < 16 || len(xSS) < 16 {
		return nil, errors.New("mandatory hybrid KEM secret missing or too short")
	}

	var transcript []byte
	transcript = append(transcript, []byte("Abir-Guard-Hybrid-Transcript-v1|")...)
	appendLenPrefixed(&transcript, context)
	appendLenPrefixed(&transcript, mlPK)
	appendLenPrefixed(&transcript, xPK)
	appendLenPrefixed(&transcript, mlCT)
	appendLenPrefixed(&transcript, xCT)

	ikm := make([]byte, 0, len(mlSS)+len(xSS))
	ikm = append(ikm, mlSS...)
	ikm = append(ikm, xSS...)
	defer clear(ikm)

	// HKDF-SHA384 Extract: PRK = HMAC-SHA384(salt="Abir-Guard-Hybrid-KEM-v1", IKM=ml_ss||x_ss)
	extract := hmac.New(sha512.New384, []byte("Abir-Guard-Hybrid-KEM-v1"))
	extract.Write(ikm)
	prk := extract.Sum(nil)
	defer clear(prk)

	// HKDF-SHA384 Expand (single 48-byte block truncated to 32 bytes)
	expand := hmac.New(sha512.New384, prk)
	expand.Write(transcript)
	expand.Write([]byte{0x01})
	okm := expand.Sum(nil)
	return append([]byte(nil), okm[:32]...), nil
}

func appendLenPrefixed(dst *[]byte, part []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(part)))
	*dst = append(*dst, hdr[:]...)
	*dst = append(*dst, part...)
}

// GenerateHybridKeyPair generates a composite ML-KEM-1024 + X25519 recipient keypair.
func GenerateHybridKeyPair() (*HybridKeyPair, error) {
	mlKP, err := GenerateMLKEM1024()
	if err != nil {
		return nil, err
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	return &HybridKeyPair{
		MLKemPK:   mlKP.EncapsulationKey,
		X25519PK:  xPriv.PublicKey().Bytes(),
		MLKemSeed: mlKP.DecapsulationSeed,
		X25519SK:  xPriv.Bytes(),
	}, nil
}

// HybridEncapsulate performs transcript-bound X25519 + ML-KEM-1024 key establishment.
func HybridEncapsulate(mlPK, xPK, context []byte) (*HybridCiphertext, []byte, error) {
	mlCT, mlSS, err := EncapsulateMLKEM1024(mlPK)
	if err != nil {
		return nil, nil, err
	}
	defer clear(mlSS)
	peerX, err := ecdh.X25519().NewPublicKey(xPK)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 ephemeral keygen: %w", err)
	}
	xSS, err := ephX.ECDH(peerX)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 exchange: %w", err)
	}
	defer clear(xSS)
	xCT := ephX.PublicKey().Bytes()

	combined, err := DeriveTranscriptKey(mlSS, xSS, mlPK, xPK, mlCT, xCT, context)
	if err != nil {
		return nil, nil, err
	}
	return &HybridCiphertext{MLKemCT: mlCT, X25519EphemeralPK: xCT}, combined, nil
}

// HybridDecapsulate recovers the transcript-bound X25519 + ML-KEM-1024 shared key.
func HybridDecapsulate(kp *HybridKeyPair, ct *HybridCiphertext, context []byte) ([]byte, error) {
	if kp == nil || ct == nil {
		return nil, errors.New("nil hybrid keypair or ciphertext")
	}
	if len(kp.MLKemPK) != mlkem.EncapsulationKeySize1024 || len(kp.X25519PK) != 32 {
		return nil, errors.New("invalid recipient hybrid public keys")
	}
	mlSS, err := DecapsulateMLKEM1024(kp.MLKemSeed, ct.MLKemCT)
	if err != nil {
		return nil, err
	}
	defer clear(mlSS)
	xPriv, err := ecdh.X25519().NewPrivateKey(kp.X25519SK)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 private key: %w", err)
	}
	xEphPub, err := ecdh.X25519().NewPublicKey(ct.X25519EphemeralPK)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 ephemeral key: %w", err)
	}
	xSS, err := xPriv.ECDH(xEphPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 exchange: %w", err)
	}
	defer clear(xSS)
	return DeriveTranscriptKey(
		mlSS,
		xSS,
		kp.MLKemPK,
		kp.X25519PK,
		ct.MLKemCT,
		ct.X25519EphemeralPK,
		context,
	)
}
