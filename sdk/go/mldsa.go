package abirguard

import (
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// MLDSAKeyPair holds serialized NIST FIPS 204 ML-DSA key material.
type MLDSAKeyPair struct {
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"public_key"`
	SecretKey []byte `json:"secret_key"`
}

// GenerateMLDSA44 generates a NIST FIPS 204 ML-DSA-44 (Security Category 2) keypair.
func GenerateMLDSA44() (*MLDSAKeyPair, error) {
	pk, sk, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mldsa44 keygen: %w", err)
	}
	return &MLDSAKeyPair{
		Algorithm: "ML-DSA-44",
		PublicKey: pk.Bytes(),
		SecretKey: sk.Bytes(),
	}, nil
}

// SignMLDSA44 signs msg using ML-DSA-44 (empty FIPS 204 context, matching pqcrypto/fips204).
func SignMLDSA44(secretKey, msg []byte) ([]byte, error) {
	var sk mldsa44.PrivateKey
	if err := sk.UnmarshalBinary(secretKey); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-44 private key: %w", err)
	}
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(&sk, msg, nil, false, sig); err != nil {
		return nil, fmt.Errorf("mldsa44 sign: %w", err)
	}
	return sig, nil
}

// VerifyMLDSA44 verifies an ML-DSA-44 signature over msg. Returns false on invalid keys or tamper.
func VerifyMLDSA44(publicKey, msg, sig []byte) bool {
	if len(sig) != mldsa44.SignatureSize {
		return false
	}
	var pk mldsa44.PublicKey
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return false
	}
	return mldsa44.Verify(&pk, msg, nil, sig)
}

// GenerateMLDSA65 generates a NIST FIPS 204 ML-DSA-65 (Security Category 3) keypair.
func GenerateMLDSA65() (*MLDSAKeyPair, error) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mldsa65 keygen: %w", err)
	}
	return &MLDSAKeyPair{
		Algorithm: "ML-DSA-65",
		PublicKey: pk.Bytes(),
		SecretKey: sk.Bytes(),
	}, nil
}

// SignMLDSA65 signs msg using ML-DSA-65.
func SignMLDSA65(secretKey, msg []byte) ([]byte, error) {
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(secretKey); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 private key: %w", err)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, msg, nil, false, sig); err != nil {
		return nil, fmt.Errorf("mldsa65 sign: %w", err)
	}
	return sig, nil
}

// VerifyMLDSA65 verifies an ML-DSA-65 signature over msg.
func VerifyMLDSA65(publicKey, msg, sig []byte) bool {
	if len(sig) != mldsa65.SignatureSize {
		return false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return false
	}
	return mldsa65.Verify(&pk, msg, nil, sig)
}

// GenerateMLDSA87 generates a NIST FIPS 204 ML-DSA-87 (Security Category 5, CNSA 2.0) keypair.
func GenerateMLDSA87() (*MLDSAKeyPair, error) {
	pk, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mldsa87 keygen: %w", err)
	}
	return &MLDSAKeyPair{
		Algorithm: "ML-DSA-87",
		PublicKey: pk.Bytes(),
		SecretKey: sk.Bytes(),
	}, nil
}

// SignMLDSA87 signs msg using ML-DSA-87.
func SignMLDSA87(secretKey, msg []byte) ([]byte, error) {
	var sk mldsa87.PrivateKey
	if err := sk.UnmarshalBinary(secretKey); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 private key: %w", err)
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(&sk, msg, nil, false, sig); err != nil {
		return nil, fmt.Errorf("mldsa87 sign: %w", err)
	}
	return sig, nil
}

// VerifyMLDSA87 verifies an ML-DSA-87 signature over msg.
func VerifyMLDSA87(publicKey, msg, sig []byte) bool {
	if len(sig) != mldsa87.SignatureSize {
		return false
	}
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return false
	}
	return mldsa87.Verify(&pk, msg, nil, sig)
}
