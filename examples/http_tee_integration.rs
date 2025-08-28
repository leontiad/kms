use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::ecdsa::signature::Signer;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use rand::rngs::OsRng;
use phantom_kms::{KmsService, types::*, crypto};
use phantom_kms::tee_interface::TEEHelpers;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting HTTP TEE Integration Example");

    // Create KMS service pointing to the Node.js server
    // Use HTTPS with self-signed certificate acceptance for development
    // let mut kms = KmsService::new_with_cert("https://localhost:3030".to_string(), "./certs/cert.pem".as_ref()).unwrap() ;
    let mut kms = KmsService::new_insecure("https://localhost:3030".to_string(), "postgresql://kms:kms@localhost:5432/kms".to_string()).await?;

    //client side<>KMS
    // Start an import session
    // At import an end user needs to import her secret wallet key which is only decryptable inside the TEE
    // It is async process so we should not block that here - rather use async
    // Depending on the KMS server further async programming we can launch different threads per request and choosing
    // #threads from a pool after some tests with the #cores
    println!("\nStarting import session");
    //===========================================start session===========================================
    //crete a session keypair to encrypt the wallet_data to be imported
    let encrypt_ecdsa_keypair_dh = crypto::EnvelopeCipher::new();

    //get the pubkey of tee to derive a symmetric key to encrypt the wallet
    let tee_pubkey = kms.helpers.p256_encrypt_public_key().await?;
    let tee_pubkey = p256::PublicKey::from_public_key_der(tee_pubkey.as_slice()).unwrap();

    //encrypt the wallet with tee_pubkey^ev.secret
    let c = encrypt_ecdsa_keypair_dh.encrypt(b"wallet-secret-key", &tee_pubkey);

    //sign the request. The KMS should register that pubkey with that session-id
    //and accept follow up requests on that session-id only from valid signatures


    //crete a session keypair to encrypt the wallet_data to be imported
    let signing_key = SigningKey::random(&mut OsRng); // Serialize with `::to_bytes()`
    let import_envelope = ImportEnvelope {
        encrypted_material: c.unwrap(), // Mock encrypted wallet material
        signing_pub_session_key: VerifyingKey::from(&signing_key), // Mock ephemeral public key
    };
    let mut message_to_sign = Vec::new();

    //message_sign = signing_pub_session_key || encrypted_material
    message_to_sign.extend_from_slice(import_envelope.signing_pub_session_key.to_sec1_bytes().as_ref());
    message_to_sign.extend_from_slice(import_envelope.encrypted_material.as_slice());
    let signature: Signature = signing_key.sign(&message_to_sign);
    let mut data = Vec::new();

    //signature||message
    data.extend_from_slice(&signature.to_bytes());
    data.extend_from_slice(&message_to_sign);


    //TODO: responses from KMS/TEE are not signed. Client cannot authenticate the request
    let start_response = kms.start_import(&data).await?;

    println!("  Import session started");
    println!("  Session ID: {}", start_response.session_id);
    //===========================================finish session===========================================

    //We need to finish the import session
    //The client calls the finish_import on input the signed session id
    //The KMS verifies the signature with the public key from session id in KMS.state
    //If verification is success forwards the p256.encrypted ciphertext to TEE which decrypts rencrypts with master
    //and sends the result to KMS to store it
    println!("\nFinishing import");

    //sign session-id from start_import
    let signature: Signature = signing_key.sign(&start_response.session_id.as_bytes());
    let mut data = Vec::new();
    data.extend_from_slice(signature.to_bytes().as_ref());
    data.extend_from_slice(start_response.session_id.as_bytes());

    //TODO: final response from KMS/TEE is not signed. Client cannot authenticate the request
    let finish_response = kms.finish_import(&data).await?;

    println!("Import finished successfully");
    println!("Wallet ID: {}", finish_response.wallet_id);

    // Export the wallet for a recipient
    println!("\nExporting wallet");
    //A valid export requires:
    //1. A valid wallet-id
    //2. A valid signature on the wallet-id which is only verified with the PK that has been registered for that wallet
    //3. A public encryption key the TEE should use to DH derive a symmetric key and encrypt the wallet to export with the user defined key

    let mut data = Vec::new();

    let signature: Signature = signing_key.sign(&finish_response.wallet_id.as_bytes());
    let encrypt_ecdsa_keypair_dh = crypto::EnvelopeCipher::new();

    //signature || pk_length || pk || id
    data.extend_from_slice(&signature.to_bytes().as_ref());
    let pk_der = encrypt_ecdsa_keypair_dh.ecdh.pubkey.to_public_key_der().unwrap();
    let pk_len = pk_der.as_ref().len() as u16;
    data.extend_from_slice(&pk_len.to_be_bytes());
    data.extend_from_slice(pk_der.as_ref());
    data.extend_from_slice(&finish_response.wallet_id.as_bytes());
    println!("{:?}", kms.database.list_wallets().await);

    //TODO client should verify the response from TEE long term signature key
    let export_response = kms.export_wallet(&data).await?;
    println!("{:?}", kms.database.list_wallets().await);

    //decrypt to see if it has been encrypted as expected
    //derive from dh with other_pk inside ciphertext
    println!("wallet_material{:?}",encrypt_ecdsa_keypair_dh.decrypt(export_response.encrypted_wallet));


    Ok(())
} 