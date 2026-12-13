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
const Version = "3.7.0"

// Ciphertext represents encrypted data with its nonce and authentication tag.
type Ciphertext struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	AuthTag    string `json:"auth_tag"`
}

// KeyPair holds the public and secret key material.
type KeyPair struct {
	PublicKey  string `json:"public_key"`
	SecretKey  string `json:"secret_key"`
	SharedKey  []byte `json:"-"`
}

// KeyMetadata tracks key lifecycle information.
type KeyMetadata struct {
	KeyID             string    `json:"key_id"`
	CreatedAt         time.Time `json:"created_at"`
	LastUsedAt        time.Time `json:"last_used_at"`
	EncryptCount      int       `json:"encrypt_count"`
	DecryptCount      int       `json:"decrypt_count"`
	MaxLifetime       time.Duration `json:"max_lifetime"`
	MaxOperations     int       `json:"max_operations"`
	IsExpired         bool      `json:"is_expired"`
	RotatedTo         string    `json:"rotated_to"`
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
	mu          sync.RWMutex
	keypairs    map[string]*KeyPair
	secretKeys  map[string][]byte
	metadata    map[string]*KeyMetadata
	revoked     map[string]*RevocationEntry
	auditLog    []AuditEntry
	domain      []byte
}

// AuditEntry represents a logged operation.
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	KeyID     string    `json:"key_id"`
	Success   bool      `json:"success"`
	Details   string    `json:"details"`
}

// NewVault creates a new vault instance.
func NewVault() *Vault {
	return &Vault{
		keypairs:   make(map[string]*KeyPair),
		secretKeys: make(map[string][]byte),
		metadata:   make(map[string]*KeyMetadata),
		revoked:    make(map[string]*RevocationEntry),
		auditLog:   make([]AuditEntry, 0),
		domain:     []byte("Abir-Guard-Hybrid-2026"),
	}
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
	return kp, nil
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

	if _, ok := v.keypairs[keyID]; !ok {
		if _, err := v.generateKeypairLocked(keyID); err != nil {
			return nil, err
		}
	}

	aesKey := deriveKey(v.keypairs[keyID].SharedKey, v.domain)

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
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
		AuthTag:    base64.StdEncoding.EncodeToString(tag),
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

	v.mu.Lock()
	defer v.mu.Unlock()

	secretKey, ok := v.secretKeys[keyID]
	if !ok {
		return nil, fmt.Errorf("no keypair for %s", keyID)
	}

	if v.isRevoked(keyID) {
		return nil, fmt.Errorf("key %s is revoked", keyID)
	}

	nonce, err := base64.StdEncoding.DecodeString(ct.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("invalid nonce length: got %d, want 12", len(nonce))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(ct.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext: %w", err)
	}

	authTag, err := base64.StdEncoding.DecodeString(ct.AuthTag)
	if err != nil {
		return nil, fmt.Errorf("invalid auth tag: %w", err)
	}
	if len(authTag) != 16 {
		return nil, fmt.Errorf("invalid auth tag length: got %d, want 16", len(authTag))
	}

	aesKey := deriveKey(secretKey, v.domain)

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

// RemoveKeypair deletes a keypair from the vault.
func (v *Vault) RemoveKeypair(keyID string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	delete(v.keypairs, keyID)
	delete(v.secretKeys, keyID)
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
