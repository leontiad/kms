use p256::ecdsa::{Signature, VerifyingKey};
use p256::ecdsa::signature::Verifier;
use crate::types::{ImportSession, KmsState, FinishImportResponse,
                   Wallet, WalletId,
};
use crate::tee_interface::{HttpTEEHelpers, TEEHelpers};
use crate::database::Database;
use uuid::Uuid;
use crate::ExportWalletResponse;

/// Main KMS service implementation that works with the HTTP TEE server
pub struct KmsService {
    pub helpers: HttpTEEHelpers,
    state: KmsState,
    pub database: Database,
}

impl KmsService {
    /// Create a new KMS service instance
    pub async fn new(base_url: String, database_url: String) -> Result<Self, String> {
        let database = Database::new(&database_url)
            .await
            .map_err(|e| format!("Failed to initialize database: {}", e))?;

        Ok(Self {
            helpers: HttpTEEHelpers::new(base_url),
            state: KmsState::new(),
            database,
        })
    }

    pub async fn new_with_cert(base_url: String, cert_path: &std::path::Path, database_url: String) -> Result<Self, String> {
        let database = Database::new(&database_url)
            .await
            .map_err(|e| format!("Failed to initialize database: {}", e))?;

        Ok(Self {
            helpers: HttpTEEHelpers::new_with_cert(base_url, cert_path)?,
            state: KmsState::new(),
            database,
        })
    }

    pub async fn new_insecure(base_url: String, database_url: String) -> Result<Self, String> {
        let database = Database::new(&database_url)
            .await
            .map_err(|e| format!("Failed to initialize database: {}", e))?;

        Ok(Self {
            helpers: HttpTEEHelpers::new_insecure(base_url),
            state: KmsState::new(),
            database,
        })
    }


    /// Start an import session
    pub async fn start_import(&mut self, data: &Vec<u8>) -> Result<ImportSession, String> {

        //split at signature size(64)
        let (signature, message_to_sign) = data.split_at(64);

        let (pubkey, ciphertext) = message_to_sign.split_at(65);


        //verify signature
        let verifying_key = VerifyingKey::from_sec1_bytes(pubkey).unwrap(); // Serialize with `::to_encoded_point()`
        let signature = Signature::try_from(signature).map_err(|_| "Invalid signature format".to_string())?;
        verifying_key.verify(message_to_sign, &signature).map_err(|_| "Signature verification failed".to_string())?;

        //create a session id
        let session_id = Uuid::new_v4().to_string();

        // Store session in state (encrypted under TEE master key)
        let session = ImportSession {
            session_id: session_id.clone(),
            session_pubkey: verifying_key, // Reuse the already parsed verifying key
            session_ciphertext: Vec::from(ciphertext), // Store encrypted in TEE
        };
        self.state.sessions.insert(session_id.clone(), session.clone());

        Ok(session)
    }

    /// Finish an import operation
    pub async fn finish_import(&mut self, data: &Vec<u8>) -> Result<FinishImportResponse, String> {
        let (signature, session_id) = data.split_at(64);

        //find session or return error
        let session_id_str = String::from_utf8_lossy(session_id).to_string();
        let session = self.state.sessions.get(&session_id_str).ok_or_else(|| format!("Session not found: {}", session_id_str))?;

        //verify signature or return error
        let verifying_key = session.session_pubkey; // Serialize with `::to_encoded_point()`
        let signature = Signature::try_from(signature).map_err(|_| "Invalid signature format".to_string())?;
        verifying_key.verify(session_id, &signature).map_err(|_| "Signature verification failed".to_string())?;


        let wallet_id = Uuid::new_v4().to_string();

        //TODO that should run inside TEE mockup and should be signed by KMS. TEE should verify
        // We can easily expose a unified ts function at MockupTEE which decrypts and encrypts at once and returns
        // only the ciphertext.
        // It is tedious :)
        let wallet_material = self.helpers.p256_decrypt(&session.session_ciphertext).await?;
        println!("wallet_material = {:?}", wallet_material);
        println!("wallet_material = {:?}", b"wallet-secret-key");


        // Encrypt wallet material under TEE master key
        // TODO: it is better to derive new aes key for each wallet encrypt it with masterkey and store the pair
        // encrpted_wallet,encrypted_key
        let encrypted_material = self.helpers.encrypt(&wallet_material).await?;

        let response = FinishImportResponse { wallet_id: wallet_id.clone() };

        // Create wallet object
        let wallet = Wallet {
            wallet_id: response.wallet_id.clone(),
            encrypted_wallet: encrypted_material,
            verifying_key: verifying_key, // Store encrypted in TEE
        };

        // Store wallet in PostgreSQL database
        self.database.store_wallet(&wallet)
            .await
            .map_err(|e| format!("Failed to store wallet in database: {}", e))?;

        // Also keep in memory state for backward compatibility
        self.state.wallets.insert(response.wallet_id.clone(), wallet);

        // Remove the session
        self.state.sessions.remove(&session_id_str);

        Ok(response)
    }

    // Export a wallet encrypted for a specific recipient
    pub async fn export_wallet(&mut self, data: &Vec<u8>) -> Result<ExportWalletResponse, String> {

        //decode data: signature || pk_length || pk_to_encrypt || wallet-id ||
        let (signature, pk_length_wallet_id) = data.split_at(64);

        let (pk_length_bytes, pk_wallet_id) = pk_length_wallet_id.split_at(2);
        let pk_length = u16::from_be_bytes(pk_length_bytes.try_into().map_err(|_| "Invalid pk length format".to_string())?) as usize;

        let (pk, wallet_id) = pk_wallet_id.split_at(pk_length);
        let wallet_id_str = String::from_utf8_lossy(wallet_id).to_string();

        // Try to get wallet from database first, fallback to memory state
        let wallet = match self.database.get_wallet(&wallet_id_str).await {
            Ok(Some(wallet)) => wallet,
            Ok(None) => {
                // Fallback to memory state for backward compatibility
                self.state
                    .wallets
                    .get(&wallet_id_str)
                    .ok_or_else(|| format!("Wallet not found: {}", wallet_id_str))?
                    .clone()
            }
            Err(e) => return Err(format!("Database error: {}", e)),
        };

        //verify signature or return error
        let signature = Signature::try_from(signature).map_err(|_| "Invalid signature format".to_string())?;
        wallet.verifying_key.verify(wallet_id, &signature).map_err(|_| "Signature verification failed".to_string())?;


        // Decrypt wallet with TEE master key
        // TODO: That should happen internally. That is to demonstrate correctness in integration test
        // We can easily expose a unified ts function at MockupTEE which decrypts and p256_encrypt_with_pk.
        // It is tedious :)
        let decrypted_wallet = self.helpers.decrypt(&wallet.encrypted_wallet).await?;

        println!("Deleting wallet id={:?}", self.delete_wallet(&wallet_id_str).await.unwrap());
        // Encrypt wallet material for the recipient using P-256 ECIES
        let re_encrypted_wallet = self.helpers.p256_encrypt_with_pk(&pk, &decrypted_wallet).await?;

        Ok(ExportWalletResponse { encrypted_wallet: re_encrypted_wallet })
    }

    /// Get a list of all wallet IDs
    pub async fn list_wallets(&self) -> Result<Vec<WalletId>, String> {
        self.database.list_wallets()
            .await
            .map_err(|e| format!("Failed to list wallets: {}", e))
    }

    /// Delete a wallet
    pub async fn delete_wallet(&mut self, wallet_id: &WalletId) -> Result<bool, String> {
        // Remove from memory state
        self.state.wallets.remove(wallet_id.as_str());

        // Remove from database
        self.database.delete_wallet(&wallet_id)
            .await
            .map_err(|e| format!("Failed to delete wallet from database: {}", e))
    }
}

// #[cfg(test)]
// mod tests {
//     use super::*;
//
//     #[tokio::test]
//     async fn test_import_export_flow() {
//         let mut kms = KmsService::new("http://localhost:3000".to_string());
//
//         // Start import session
//         let start_response = kms.start_import().await.unwrap();
//         assert!(!start_response.session_id.is_empty());
//         assert_eq!(start_response.session_pubkey.0.len(), 33);
//
//         // Create a mock import envelope
//         let import_envelope = ImportEnvelope {
//             encrypted_material: crate::types::EncryptedData {
//                 ciphertext: vec![0; 64],
//                 nonce: vec![0; 12],
//                 tag: vec![0; 16],
//             },
//             signing_pub_session_key: PublicKey(vec![0; 33]),
//         };
//
//         // Finish import
//         let finish_request = FinishImportRequest {
//             session_id: start_response.session_id,
//             import_envelope,
//         };
//
//         let finish_response = kms.finish_import(finish_request).await.unwrap();
//         assert!(!finish_response.wallet_id.is_empty());
//
//         // Export wallet
//         let export_request = ExportWalletRequest {
//             wallet_id: finish_response.wallet_id,
//             recipient_pubkey: PublicKey(vec![0; 33]),
//         };
//
//         let export_response = kms.export_wallet(export_request).await.unwrap();
//         assert!(!export_response.encrypted_wallet.ciphertext.is_empty());
//     }
// }