// Package abirguard provides a Go SDK for the Abir-Guard vault.
//
// This Go SDK provides:
// - NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 key encapsulation (`crypto/mlkem`)
// - Transcript-bound Hybrid X25519 + ML-KEM-1024 key establishment (`HKDF-SHA384`)
// - AES-256-GCM envelope encryption (HKDF-SHA256 key derivation, cross-compatible with Python/Rust/JS)
// - Asymmetric X25519 keypair metadata with isolated envelope shared secrets
// - Key management (generate, store, retrieve, rotate)
// - Key revocation (CRL-style blacklist)
// - Automatic key rotation tracking (time-based and usage-based)
// - Audit logging
//
// Example:
//
//	vault := abirguard.NewVault()
//	vault.GenerateKeypair("agent-1")
//	ct, err := vault.Encrypt("agent-1", []byte("secret data"))
//	plain, err := vault.Decrypt("agent-1", ct)
package abirguard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// Version of the Abir-Guard Go SDK.
const Version = "4.3.3"

// Ciphertext represents encrypted data with its nonce, authentication tag,
// and optional per-message Hybrid ML-KEM-1024 + X25519 encapsulation fields.
type Ciphertext struct {
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
	AuthTag       string `json:"auth_tag"`
	KemCiphertext string `json:"kem_ciphertext,omitempty"`
	X25519EphPK   string `json:"x25519_eph_pk,omitempty"`
	KeyVersion    int    `json:"key_version,omitempty"`
}

// KeyPair holds the public and secret key material.
type KeyPair struct {
	PublicKey string `json:"public_key"`
	SecretKey string `json:"secret_key"`
	SharedKey []byte `json:"-"`
}

// KeyMetadata tracks key lifecycle information.
type KeyMetadata struct {
	KeyID         string        `json:"key_id"`
	CreatedAt     time.Time     `json:"created_at"`
	LastUsedAt    time.Time     `json:"last_used_at"`
	EncryptCount  int           `json:"encrypt_count"`
	DecryptCount  int           `json:"decrypt_count"`
	MaxLifetime   time.Duration `json:"max_lifetime"`
	MaxOperations int           `json:"max_operations"`
	IsExpired     bool          `json:"is_expired"`
	RotatedTo     string        `json:"rotated_to"`
}

// RevocationEntry represents a revoked key in the CRL.
type RevocationEntry struct {
	KeyID     string    `json:"key_id"`
	Reason    string    `json:"reason"`
	Timestamp time.Time `json:"timestamp"`
	RevokedBy string    `json:"revoked_by"`
	Details   string    `json:"details"`
}

// Vault is the main encryption vault with quantum-resilient properties.
type Vault struct {
	mu             sync.RWMutex
	usePQ          bool
	keypairs       map[string]*KeyPair
	secretKeys     map[string][]byte
	hybridKeys     map[string]*HybridKeyPair
	hybridVersions map[string]map[int]*HybridKeyPair
	activeVersion  map[string]int
	metadata       map[string]*KeyMetadata
	revoked        map[string]*RevocationEntry
	auditLog       []AuditEntry
	domain         []byte
}

// AuditEntry represents a logged operation.
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	KeyID     string    `json:"key_id"`
	Success   bool      `json:"success"`
	Details   string    `json:"details"`
}

// NewVault creates a classical AES-256-GCM + X25519 vault instance.
func NewVault() *Vault {
	return &Vault{
		keypairs:       make(map[string]*KeyPair),
		secretKeys:     make(map[string][]byte),
		hybridKeys:     make(map[string]*HybridKeyPair),
		hybridVersions: make(map[string]map[int]*HybridKeyPair),
		activeVersion:  make(map[string]int),
		metadata:       make(map[string]*KeyMetadata),
		revoked:        make(map[string]*RevocationEntry),
		auditLog:       make([]AuditEntry, 0),
		domain:         []byte("Abir-Guard-Hybrid-2026"),
	}
}

// NewPQCVault creates a post-quantum Hybrid ML-KEM-1024 + X25519 vault instance.
// Every Encrypt call performs fresh ephemeral hybrid encapsulation and Decrypt refuses
// non-PQ downgrade ciphertexts.
func NewPQCVault() *Vault {
	v := NewVault()
	v.usePQ = true
	return v
}

// GenerateKeypair generates a new keypair for the given key ID.
func (v *Vault) GenerateKeypair(keyID string) (*KeyPair, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.generateKeypairLocked(keyID)
}

func (v *Vault) generateKeypairLocked(keyID string) (*KeyPair, error) {
	if v.isRevoked(keyID) {
		return nil, fmt.Errorf("key %s is revoked", keyID)
	}
	if meta := v.metadata[keyID]; meta != nil && meta.IsExpired {
		return nil, fmt.Errorf("key %s is expired", keyID)
	}

	if v.usePQ {
		hkp, err := GenerateHybridKeyPair()
		if err != nil {
			return nil, fmt.Errorf("failed to generate Hybrid ML-KEM-1024 keypair: %w", err)
		}
		ver := v.activeVersion[keyID] + 1
		v.activeVersion[keyID] = ver
		if v.hybridVersions[keyID] == nil {
			v.hybridVersions[keyID] = make(map[int]*HybridKeyPair)
		}
		v.hybridVersions[keyID][ver] = hkp
		v.hybridKeys[keyID] = hkp

		kp := &KeyPair{
			PublicKey: base64.StdEncoding.EncodeToString(append(append([]byte(nil), hkp.MLKemPK...), hkp.X25519PK...)),
			SecretKey: base64.StdEncoding.EncodeToString(append(append([]byte(nil), hkp.MLKemSeed...), hkp.X25519SK...)),
		}
		v.keypairs[keyID] = kp
		v.secretKeys[keyID] = hkp.X25519SK
		v.metadata[keyID] = &KeyMetadata{
			KeyID:     keyID,
			CreatedAt: time.Now(),
		}
		v.log("keygen", keyID, true, fmt.Sprintf("pqc_hybrid_v%d", ver))
		return &KeyPair{PublicKey: kp.PublicKey, SecretKey: kp.SecretKey}, nil
	}

	ecdhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate X25519 keypair: %w", err)
	}

	sharedSecret := make([]byte, 32)
	if _, err := rand.Read(sharedSecret); err != nil {
		return nil, fmt.Errorf("failed to generate random bytes: %w", err)
	}

	kp := &KeyPair{
		PublicKey: base64.StdEncoding.EncodeToString(ecdhPriv.PublicKey().Bytes()),
		SecretKey: base64.StdEncoding.EncodeToString(ecdhPriv.Bytes()),
		SharedKey: sharedSecret,
	}

	v.keypairs[keyID] = kp
	v.secretKeys[keyID] = sharedSecret
	v.metadata[keyID] = &KeyMetadata{
		KeyID:     keyID,
		CreatedAt: time.Now(),
	}

	v.log("keygen", keyID, true, "")
	return &KeyPair{
		PublicKey: kp.PublicKey,
		SecretKey: kp.SecretKey,
		SharedKey: append([]byte(nil), sharedSecret...),
	}, nil
}

// Encrypt encrypts plaintext with the specified key.
func (v *Vault) Encrypt(keyID string, plaintext []byte) (*Ciphertext, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isRevoked(keyID) {
		return nil, fmt.Errorf("key %s is revoked", keyID)
	}
	if meta := v.metadata[keyID]; meta != nil && meta.IsExpired {
		return nil, fmt.Errorf("key %s is expired", keyID)
	}

	if _, ok := v.keypairs[keyID]; !ok {
		if _, err := v.generateKeypairLocked(keyID); err != nil {
			return nil, err
		}
	}

	var aesKey []byte
	var kemCTB64, xEphPKB64 string
	var keyVersion int
	if v.usePQ {
		hkp, hOk := v.hybridKeys[keyID]
		if !hOk || hkp == nil {
			return nil, fmt.Errorf("no hybrid PQC keypair for %s", keyID)
		}
		hct, sharedKey, err := HybridEncapsulate(hkp.MLKemPK, hkp.X25519PK, []byte(keyID))
		if err != nil {
			return nil, fmt.Errorf("hybrid encapsulation failed: %w", err)
		}
		aesKey = sharedKey
		kemCTB64 = base64.StdEncoding.EncodeToString(hct.MLKemCT)
		xEphPKB64 = base64.StdEncoding.EncodeToString(hct.X25519EphemeralPK)
		keyVersion = v.activeVersion[keyID]
	} else {
		aesKey = deriveKey(v.keypairs[keyID].SharedKey, v.domain)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	sealed := aesGCM.Seal(nil, nonce, plaintext, nil)

	// Split ciphertext and auth tag
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]

	if v.metadata[keyID] != nil {
		v.metadata[keyID].EncryptCount++
		v.metadata[keyID].LastUsedAt = time.Now()
	}

	v.log("encrypt", keyID, true, "")
	return &Ciphertext{
		Nonce:         base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:    base64.StdEncoding.EncodeToString(ct),
		AuthTag:       base64.StdEncoding.EncodeToString(tag),
		KemCiphertext: kemCTB64,
		X25519EphPK:   xEphPKB64,
		KeyVersion:    keyVersion,
	}, nil
}

// Decrypt decrypts ciphertext with the specified key.
func (v *Vault) Decrypt(keyID string, ct *Ciphertext) ([]byte, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, err
	}
	if ct == nil {
		return nil, fmt.Errorf("ciphertext cannot be nil")
	}
	if len(ct.Nonce) > 32 {
		return nil, fmt.Errorf("invalid nonce length")
	}
	nonce, err := base64.StdEncoding.DecodeString(ct.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("invalid nonce length: got %d, want 12", len(nonce))
	}

	if len(ct.AuthTag) > 32 {
		return nil, fmt.Errorf("invalid auth tag length")
	}
	authTag, err := base64.StdEncoding.DecodeString(ct.AuthTag)
	if err != nil {
		return nil, fmt.Errorf("invalid auth tag: %w", err)
	}
	if len(authTag) != 16 {
		return nil, fmt.Errorf("invalid auth tag length: got %d, want 16", len(authTag))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(ct.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext: %w", err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	secretKey, ok := v.secretKeys[keyID]
	if !ok {
		return nil, fmt.Errorf("no keypair for %s", keyID)
	}

	if v.isRevoked(keyID) {
		return nil, fmt.Errorf("key %s is revoked", keyID)
	}

	var aesKey []byte
	if v.usePQ || ct.KemCiphertext != "" || ct.X25519EphPK != "" {
		if ct.KemCiphertext == "" || ct.X25519EphPK == "" {
			return nil, fmt.Errorf("downgrade rejected: PQC vault requires hybrid kem_ciphertext and x25519_eph_pk")
		}
		kemCT, err := base64.StdEncoding.DecodeString(ct.KemCiphertext)
		if err != nil {
			return nil, fmt.Errorf("invalid kem_ciphertext: %w", err)
		}
		xEphPK, err := base64.StdEncoding.DecodeString(ct.X25519EphPK)
		if err != nil {
			return nil, fmt.Errorf("invalid x25519_eph_pk: %w", err)
		}
		ver := ct.KeyVersion
		if ver == 0 {
			return nil, fmt.Errorf("ciphertexts in PQC vault require non-zero key_version")
		}
		var hkp *HybridKeyPair
		if vers, hasVers := v.hybridVersions[keyID]; hasVers {
			hkp = vers[ver]
		}
		if hkp == nil {
			return nil, fmt.Errorf("no hybrid key version %d for %s", ver, keyID)
		}
		aesKey, err = HybridDecapsulate(
			hkp,
			&HybridCiphertext{MLKemCT: kemCT, X25519EphemeralPK: xEphPK},
			[]byte(keyID),
		)
		if err != nil {
			return nil, fmt.Errorf("hybrid decapsulation failed: %w", err)
		}
	} else {
		aesKey = deriveKey(secretKey, v.domain)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Reconstruct full ciphertext (ct + tag) without mutating decoded ciphertext backing array
	sealed := make([]byte, 0, len(ciphertext)+len(authTag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, authTag...)

	plaintext, err := aesGCM.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	if v.metadata[keyID] != nil {
		v.metadata[keyID].DecryptCount++
		v.metadata[keyID].LastUsedAt = time.Now()
	}

	v.log("decrypt", keyID, true, "")
	return plaintext, nil
}

// RevokeKey marks a key as revoked.
func (v *Vault) RevokeKey(keyID, reason, revokedBy, details string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if _, ok := v.keypairs[keyID]; !ok {
		return fmt.Errorf("key %s not found", keyID)
	}

	v.revoked[keyID] = &RevocationEntry{
		KeyID:     keyID,
		Reason:    reason,
		Timestamp: time.Now(),
		RevokedBy: revokedBy,
		Details:   details,
	}
	if kp := v.keypairs[keyID]; kp != nil {
		clear(kp.SharedKey)
	}
	if hkp := v.hybridKeys[keyID]; hkp != nil {
		clear(hkp.MLKemSeed)
		clear(hkp.X25519SK)
	}
	for _, vhkp := range v.hybridVersions[keyID] {
		if vhkp != nil {
			clear(vhkp.MLKemSeed)
			clear(vhkp.X25519SK)
		}
	}
	delete(v.keypairs, keyID)
	delete(v.hybridKeys, keyID)
	delete(v.hybridVersions, keyID)

	v.log("revoke", keyID, true, reason)
	return nil
}

// IsRevoked checks if a key is revoked.
func (v *Vault) IsRevoked(keyID string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.isRevoked(keyID)
}

func (v *Vault) isRevoked(keyID string) bool {
	_, ok := v.revoked[keyID]
	return ok
}

// NeedsRotation checks if a key should be rotated based on policy.
func (v *Vault) NeedsRotation(keyID string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	meta, ok := v.metadata[keyID]
	if !ok {
		return false
	}

	if meta.MaxOperations > 0 && (meta.EncryptCount+meta.DecryptCount) >= meta.MaxOperations {
		return true
	}

	if meta.MaxLifetime > 0 && time.Since(meta.CreatedAt) > meta.MaxLifetime {
		return true
	}

	return false
}

// RotateKey generates a new keypair and marks the old one as expired.
func (v *Vault) RotateKey(keyID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isRevoked(keyID) {
		return fmt.Errorf("key %s is revoked and cannot be rotated", keyID)
	}
	if _, ok := v.keypairs[keyID]; !ok {
		return fmt.Errorf("key %s not found", keyID)
	}

	newID := fmt.Sprintf("%s_rotated_%d", keyID, time.Now().UnixNano())
	if len(newID) > 64 {
		newID = fmt.Sprintf("rot_%d", time.Now().UnixNano())
	}

	if v.metadata[keyID] != nil {
		v.metadata[keyID].IsExpired = true
		v.metadata[keyID].RotatedTo = newID
	}

	if _, err := v.generateKeypairLocked(newID); err != nil {
		return err
	}

	v.log("rotate", keyID, true, "rotated to "+newID)
	return nil
}

// ListKeys returns all active (non-revoked, non-expired) key IDs.
func (v *Vault) ListKeys() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	keys := make([]string, 0)
	for keyID := range v.keypairs {
		if _, revoked := v.revoked[keyID]; revoked {
			continue
		}
		if meta, ok := v.metadata[keyID]; ok && meta.IsExpired {
			continue
		}
		keys = append(keys, keyID)
	}
	return keys
}

// RemoveKeypair deletes a keypair from the vault and wipes retained secrets.
func (v *Vault) RemoveKeypair(keyID string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if sk, ok := v.secretKeys[keyID]; ok {
		clear(sk)
	}
	if kp, ok := v.keypairs[keyID]; ok && kp != nil {
		clear(kp.SharedKey)
	}
	for _, hkp := range v.hybridVersions[keyID] {
		if hkp != nil {
			clear(hkp.MLKemSeed)
			clear(hkp.X25519SK)
		}
	}
	if hkp, ok := v.hybridKeys[keyID]; ok && hkp != nil {
		clear(hkp.MLKemSeed)
		clear(hkp.X25519SK)
	}
	delete(v.keypairs, keyID)
	delete(v.secretKeys, keyID)
	delete(v.hybridKeys, keyID)
	delete(v.hybridVersions, keyID)
	delete(v.activeVersion, keyID)
	delete(v.metadata, keyID)
	v.log("delete_key", keyID, true, "")
}

// GetAuditLog returns the audit log entries.
func (v *Vault) GetAuditLog() []AuditEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()

	result := make([]AuditEntry, len(v.auditLog))
	copy(result, v.auditLog)
	return result
}

// GetMetadata returns a defensive copy of metadata for a key.
func (v *Vault) GetMetadata(keyID string) (*KeyMetadata, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	meta, ok := v.metadata[keyID]
	if !ok {
		return nil, fmt.Errorf("no metadata for %s", keyID)
	}
	copyMeta := *meta
	return &copyMeta, nil
}

func (v *Vault) log(action, keyID string, success bool, details string) {
	v.auditLog = append(v.auditLog, AuditEntry{
		Timestamp: time.Now(),
		Action:    action,
		KeyID:     keyID,
		Success:   success,
		Details:   details,
	})
}

// deriveKey derives an AES-256 key using RFC 5869 HKDF-SHA256 (compatible with Python SDK).
func deriveKey(sharedSecret, domain []byte) []byte {
	// Extract: PRK = HMAC-SHA256(salt=domain, IKM=sharedSecret)
	extractMac := hmac.New(sha256.New, domain)
	extractMac.Write(sharedSecret)
	prk := extractMac.Sum(nil)

	// Expand (single 32-byte block): T(1) = HMAC-SHA256(PRK, info || 0x01)
	expandMac := hmac.New(sha256.New, prk)
	expandMac.Write([]byte("aes-key"))
	expandMac.Write([]byte{0x01})
	return expandMac.Sum(nil)
}

// validateKeyID validates a key ID.
func validateKeyID(keyID string) error {
	if keyID == "" {
		return fmt.Errorf("key_id cannot be empty")
	}
	if len(keyID) > 64 {
		return fmt.Errorf("key_id too long (max 64 chars)")
	}
	for _, c := range keyID {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return fmt.Errorf("key_id must be alphanumeric, hyphens, or underscores only")
		}
	}
	if len(keyID) >= 2 && keyID[0:2] == "__" {
		return fmt.Errorf("key_id cannot start with __ (reserved for system)")
	}
	return nil
}
