use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use p256::ecdsa::VerifyingKey;
use p256::PublicKey;

/// Unique identifier for a wallet
pub type WalletId = String;

/// Unique identifier for an import session
pub type SessionId = String;


/// Import envelope containing encrypted wallet material
#[derive(Debug, Clone)]
pub struct ImportEnvelope {
    /// Encrypted wallet material
    pub encrypted_material: Vec<u8>,
    /// ECDH ephemeral public key. Any subsequent request for the envelope assigned that session-id from
    /// KMS should be signed by secret key counterpart of ephemeral_pubkey
    pub signing_pub_session_key: VerifyingKey,
}

/// Import session state
#[derive(Debug, Clone)]
pub struct ImportSession {
    pub session_id: SessionId,
    pub session_pubkey: VerifyingKey,
    pub session_ciphertext: Vec<u8>, // Encrypted under TEE master key

}

/// Wallet data structure
#[derive(Debug, Clone)]
pub struct Wallet {
    pub wallet_id: WalletId,
    pub encrypted_wallet: Vec<u8>,
    pub verifying_key: VerifyingKey, // Encrypted under TEE master key

}

/// Response for finishing an import
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinishImportResponse {
    pub wallet_id: WalletId,
}

/// Request to export a wallet
#[derive(Debug, Clone)]
pub struct ExportWalletRequest {
    pub wallet_id: WalletId,
    pub recipient_pubkey: PublicKey,
}

/// Response for exporting a wallet
#[derive(Debug, Clone)]
pub struct ExportWalletResponse {
    pub encrypted_wallet: Vec<u8>,
}

/// KMS service state (encrypted under TEE master key)
#[derive(Debug, Clone)]
pub struct KmsState {
    pub wallets: HashMap<WalletId, Wallet>,
    pub sessions: HashMap<SessionId, ImportSession>,
}

impl KmsState {
    pub fn new() -> Self {
        Self {
            wallets: HashMap::new(),
            sessions: HashMap::new(),
        }
    }
}

// Error types for the KMS service
// #[derive(Debug, thiserror::Error)]
// pub enum KmsError {
//     #[error("Session not found: {0}")]
//     SessionNotFound(SessionId),
//
//     #[error("Session expired: {0}")]
//     SessionExpired(SessionId),
//
//     #[error("Wallet not found: {0}")]
//     WalletNotFound(WalletId),
//
//     #[error("Invalid public key")]
//     InvalidPublicKey,
//
//     #[error("Decryption failed")]
//     DecryptionFailed,
//
//     #[error("Encryption failed")]
//     EncryptionFailed,
//
//     #[error("Invalid import envelope")]
//     InvalidImportEnvelope,
//
//     #[error("Crypto operation failed: {0}")]
//     CryptoError(String),
//
//     #[error("Serialization error: {0}")]
//     SerializationError(String),
//
//     #[error("Serialization error")]
//     Invalidsignature,
// }
