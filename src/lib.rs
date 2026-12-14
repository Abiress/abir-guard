//! Abir-Guard: Quantum-Resilient Agentic Vault
//!
//! A lightweight, quantum-resistant vault for AI Agent memory.
//! Uses ML-KEM-1024 (FIPS 203), ML-DSA-65 (FIPS 204), SHAMIR, and Argon2id for post-quantum security.
//!
//! # Zero-Copy Memory Policy
//!
//! Core Philosophy: *Never store the raw key and the plaintext data in the same memory page.*
//!
//! - Sensitive data passed by reference (`&[u8]`), not cloned
//! - Stack-allocated AES keys naturally zeroized on function return
//! - Secret keys stored in `Mutex` — accessed via guard, not copied
//! - Cache stores encrypted data only, never plaintext
//!
//! # Modules
//!
//! ## Core Vault & Memory Protection
//! - `quantum_kernel` — ML-KEM-1024 Key Encapsulation + AES-256-GCM encryption
//! - `entropy_inject` — CPU jitter-based entropy collection
//! - `zero_copy` — Zero-copy vault with LRU-encrypted cache
//! - `mcp_gateway` — MCP JSON-RPC server for AI agent tools
//!
//! ## Persistence, KDF & Threshold Sharing
//! - `persistent_vault` — Encrypted file-based key persistence (Argon2id)
//! - `kdf` — Argon2id key derivation (OWASP recommended)
//! - `shamir` — SHAMIR Secret Sharing (t, n) threshold scheme
//! - `advanced_secret_sharing` — VSS commitments and zero-constant polynomial proactive refresh
//! - `ml_dsa` — ML-DSA signatures (NIST FIPS 204)
//!
//! ## Domain & Infrastructure Cryptography
//! - `space_satcom` — CCSDS SDLS-PQC framing, NatSatCom beam handover, GF(256) erasure FEC, Merkle-OTS
//! - `energy_grid` — IEC 62351 substation guard, DER private aggregation, black-start quorum
//! - `critical_domains` — PQ Double Ratchet, 5G/6G SUCI-PQC, TESLA broadcast auth, AEAD agility
//! - `revocation` — Key revocation/blacklist (CRL-style mechanism)
//! - `rotation` — Automatic key rotation (time/usage-based)
//! - `differential_privacy` — Differential privacy for entropy collection

pub mod advanced_secret_sharing;
pub mod audit;
pub mod blockchain;
pub mod confidential_computing;
pub mod critical_domains;
pub mod differential_privacy;
pub mod energy_grid;
pub mod entropy_inject;
pub mod hashing;
pub mod interop;
pub mod kdf;
pub mod mcp_gateway;
pub mod ml_dsa;
pub mod performance;
pub mod persistent_vault;
pub mod pqc_signatures;
pub mod profiles;
pub mod qkd;
pub mod quantum_kernel;
pub mod revocation;
pub mod rotation;
pub mod shamir;
pub mod space_satcom;
pub mod zero_copy;

pub use advanced_secret_sharing::{
    authenticate_share, create_commitments, verify_authenticated_share, verify_reshare_plan,
    verify_share, AdvancedSharingError, AuthenticatedShare, ParticipantShare, ProactiveRefresher,
    RefreshProof, ResharePlan, VerifiedShare, VssCommitment,
};
pub use audit::{
    AuditEntry, AuditError, AuditLog, ComplianceError, ComplianceReport, ComplianceRule,
    ComplianceViolation, Severity,
};
pub use blockchain::{
    AnchorRegistry, ContractError, DecentralizedPki, DpkiEntry, DpkiError, KeyAnchor,
    KeyAnchorError, OnChainVerificationResult, SimulatedContractAnchor, SmartContractAnchor,
};
pub use critical_domains::{
    AeadAlgorithm, AgileEnvelope, CipherAgilityEngine, ConcealedSuci, ConcealedSuciPq,
    CoreKeyHierarchy, CriticalDomainError, N32RoamingEnvelope, PqDoubleRatchet, RatchetEnvelope,
    SbaServiceToken, TelecomCoreNetworkGuard, TelecomSuciPq, TeslaBroadcastAuth, TeslaPacket,
};
pub use differential_privacy::{DifferentialEntropyCollector, SpectreMeltdownDefender};
pub use energy_grid::{
    BlindedMeterReport, DerPrivateAggregator, DispatchApproval, EnergyGridError, GooseSvFrame,
    GooseSvFrameGuard, Iec62351SubstationGuard, MicrogridQuorumGuard, SubstationFrame,
};
pub use entropy_inject::EntropyCollector;
pub use hashing::{
    digest, domain_separated_digest, hkdf_derive, hmac_auth, pbkdf2_derive, HashAlgorithm,
    HashMetadata, HashingError,
};
pub use interop::{
    DidDocument, DidError, JwkError, PqcAlgorithm, PqcJwk, VerificationMethod,
    VerificationRelationship,
};
pub use kdf::{derive_key, derive_key_with_salt};
pub use mcp_gateway::{McpRequest, McpResponse, McpServer};
pub use ml_dsa::{
    generate_keypair as mldsa_generate_keypair, sign as mldsa_sign, verify as mldsa_verify,
    MldsaKeypair,
};
pub use performance::{
    batch_sign, batch_verify, BatchOpsError, BatchSignResult, BatchVerifyResult, CacheError,
    CacheStats, DerivedKeyCache, SignRequest, VerifyRequest,
};
pub use pqc_signatures::{PqcSignatureAlg, PqcSignatureError, PqcSignatureKeypair};
pub use profiles::{validate_negotiation, CryptoProfile, ProfileError, ProfileId};
pub use qkd::{
    Bb84Simulator, EntropySource, QkdError, QkdParameters, QkdSessionReport, QuantumChannel,
    XorShift64,
};
pub use quantum_kernel::{
    hybrid_transcript_combine, ml_kem_decapsulate_param, ml_kem_encapsulate_param,
    ml_kem_keygen_param, Ciphertext, HybridEncryptor, KeyPair, MlKemParameterSet, Vault,
};
pub use revocation::{RevocationList, RevocationReason};
pub use rotation::{KeyMetadata, KeyRotationManager};
pub use shamir::{reconstruct as shamir_reconstruct, split as shamir_split, Share};
#[allow(deprecated)]
pub use space_satcom::{
    BeamHandoverManager, BeamHandoverTicket, ErasureShard, Gf256ErasureCodec, HssKeypair,
    HssSignature, LmsKeypair, LmsSignature, MerkleOtsKeypair, MerkleOtsSignature, SdlsFrame,
    SdlsFrameSealer, SpaceSatComError, XmssKeypair, XmssSignature, LMOTS_SHA256_N32_W4,
    LMOTS_SHA256_N32_W8, LMS_SHA256_M32_H10, LMS_SHA256_M32_H5, XMSS_SHA2_10_256, XMSS_SHA2_5_256,
};
pub use zero_copy::ZeroCopyVault;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault() {
        let vault = Vault::new();
        let (_, _) = vault.generate_keypair("test");

        let ct = vault.store(b"test", b"secret").unwrap();
        let plain = vault.retrieve(b"test", &ct).unwrap();

        assert_eq!(plain, b"secret");
    }
}
