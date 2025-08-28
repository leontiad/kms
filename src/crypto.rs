use p256::{PublicKey, ecdh::EphemeralSecret};
use rand::rngs::OsRng;
use aes_gcm::{
    aead::{AeadCore, KeyInit},
    Aes256Gcm, Key, // Or `Aes128Gcm`
};
use aes_gcm::aead::{AeadMutInPlace, Nonce, Tag};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Sha256, Digest};

#[derive(Debug)]
pub struct Error;


pub struct DiffieHellman {
    pub pubkey: PublicKey,
    secret: EphemeralSecret,
}

impl DiffieHellman {
    pub fn new() -> Self {
        let secret = EphemeralSecret::random(&mut OsRng);
        // let pubkey = EncodedPoint::from(secret.public_key()).;
        Self {
            pubkey: secret.public_key(),
            secret,
        }
    }
    pub fn from_secret(secret: EphemeralSecret) -> Self {
        Self {
            pubkey: secret.public_key(),
            secret,
        }
    }
}

pub struct EnvelopeCipher {
    pub ecdh: DiffieHellman,
    // other_pub: PublicKey,
}

// private static readonly KEY_SIZE = 32; // 256‑bit key
// private static readonly IV_SIZE = 24;  // 192‑bit nonce for AES‑GCM
// private static readonly TAG_SIZE = 16; // 128‑bit authentication tag
impl EnvelopeCipher {
    // ([lenBuf, ephPubDer, iv, ciphertext, tag]);
    pub fn new() -> Self {
        Self {
            ecdh: DiffieHellman::new()
        }
    }
    pub fn from_secret(secret: EphemeralSecret) -> Self {
        Self {
            ecdh: DiffieHellman::from_secret(secret)
        }
    }

    pub fn derive_aes_from_dh(&self, other_pubkey: &PublicKey) -> Key::<Aes256Gcm> {
        let shared_secret = self.ecdh.secret.diffie_hellman(other_pubkey);

        //derive aes-256 key
        let mut hasher = Sha256::new();
        hasher.update(shared_secret.raw_secret_bytes());
        let key = hasher.finalize();
        *Key::<Aes256Gcm>::from_slice(key.as_slice())
    }
    //derive an aes key from  a dh shared secret on input the dh.pubkey of the receiver
    pub fn encrypt(self, plaintext: &[u8], other_pubkey: &PublicKey) -> Result<Vec<u8>, Error> {
        //TODO: check key size
        //TODO: Zeroize

        // let my_dh = DiffieHellman::new();
        // let shared_secret = my_dh.secret.diffie_hellman(dh_pubkey);
        //
        // //derive aes-256 key
        // let mut hasher = Sha256::new();
        // hasher.update(shared_secret.raw_secret_bytes());
        // let key = hasher.finalize();
        // let key = Key::<Aes256Gcm>::from_slice(key.as_slice());

        let key = self.derive_aes_from_dh(other_pubkey);
        println!("encryption key={:?}", key.to_vec());

        let mut cipher = Aes256Gcm::new(&key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        println!("nonce size={}", nonce.len()); // 96-bits; unique per message

        //buffer size = 2B for length of session pubket+ 12B for IV/Nonce + 16B for tag+ size of plaintext
        let size_buff = 2 + 12 + 16 + plaintext.len();

        let mut buffer: Vec<u8> = Vec::with_capacity(plaintext.len()); // Note: buffer needs 16-bytes overhead for auth tag

        buffer.extend_from_slice(plaintext);

        // Encrypt `buffer` in-place, replacing the plaintext contents with ciphertext
        let tag = cipher.encrypt_in_place_detached(&nonce, b"", &mut buffer).map_err(|_| Error)?;
        let mut result: Vec<u8> = Vec::with_capacity(size_buff);

        let pub_len = self.ecdh.pubkey.to_public_key_der().unwrap().as_ref().to_vec().len() as u16;

        //2 bytes for pubkey length
        result.extend_from_slice(&pub_len.to_be_bytes());
        //pubkey
        result.extend_from_slice(self.ecdh.pubkey.to_public_key_der().unwrap().as_ref());
        //IV=Nonce
        println!("encryption nonce={:?}", nonce.to_vec());

        result.extend_from_slice(&nonce);
        //ciphertext
        println!("encryption ciphertext={:?}", buffer);

        result.extend_from_slice(buffer.as_slice());
        //tag
        // println!("tag size = {}", tag.len());
        // println!("encryption tag={:?}", tag.to_vec());

        result.extend_from_slice(&tag);
        Ok(result)
    }
    pub fn decrypt(self, mut data: Vec<u8>) -> Result<Vec<u8>, Error> {
        //TODO: check key size
        //TODO: Zeroize
        //get the public that dh run to derive aes key

        //TODO: check sizes

        let pub_key_length = u16::from_be_bytes(
            data[..2].try_into().map_err(|_| Error)?,
        ) as usize;

        let (pub_key, iv_ciphertext_tag) = data[2..].split_at_mut(pub_key_length);

        let pub_key = PublicKey::from_public_key_der(pub_key).unwrap();
        let (iv, ciphertext_tag) = iv_ciphertext_tag.split_at_mut(12);
        // println!("dectyption nonce={:?}", iv.to_vec());


        // println!("size={}", ciphertext_tag.len());
        let (ciphertext, tag) = ciphertext_tag.split_at_mut(ciphertext_tag.len() - 16);
        // println!("decryption ciphertext={:?}", ciphertext);

        // println!("decryption tag={:?}", tag.to_vec());

        let key = self.derive_aes_from_dh(&pub_key);
        // println!("decryption key={:?}", key.to_vec());

        let mut cipher = Aes256Gcm::new(&key);

        cipher.decrypt_in_place_detached(
            Nonce::<Aes256Gcm>::from_slice(iv),
            b"",
            ciphertext,
            Tag::<Aes256Gcm>::from_slice(tag),
        )
            .map_err(|_| Error)?;


        Ok(ciphertext.to_vec())


        // cipher.decrypt_in_place(&nonce, b"", &mut buffer)?;
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_diffie_hellman() {
        let alice = DiffieHellman::new();
        let bob = DiffieHellman::new();
        let alice_shared_secret = alice.secret.diffie_hellman(&bob.pubkey);
        let bob_shared_secret = bob.secret.diffie_hellman(&alice.pubkey);
        assert_eq!(alice_shared_secret.raw_secret_bytes(), bob_shared_secret.raw_secret_bytes());
    }
    #[test]
    fn test_encrypt() {
        //receiver dh:other
        let dh = DiffieHellman::new();
        //sender dh:  mine
        let ev = EnvelopeCipher::new();
        let dec_env = EnvelopeCipher::from_secret(dh.secret);

        let c = ev.encrypt(b"123456", &dh.pubkey);
        let p = dec_env.decrypt(c.unwrap());
        assert_eq!(p.unwrap(), b"123456");
    }
    #[test]
    fn test_sign() {
        use p256::{
            ecdsa::{SigningKey, Signature, signature::Signer},
        };
        use rand_core::OsRng; // requires 'getrandom' feature

        // Signing
        let signing_key = SigningKey::random(&mut OsRng); // Serialize with `::to_bytes()`
        let message = b"ECDSA proves knowledge of a secret number in the context of a single message";
        let signature: Signature = signing_key.sign(message);

        // Verification
        use p256::ecdsa::{VerifyingKey, signature::Verifier};

        let verifying_key = VerifyingKey::from(&signing_key);
        println!("size={:?}", &verifying_key.to_sec1_bytes().as_ref().len());
        let b = VerifyingKey::from_sec1_bytes(verifying_key.to_sec1_bytes().as_ref()).unwrap();

        assert!(b.verify(message, &signature).is_ok());
        println!("signature size={:?}", signature.to_bytes().len());

        assert!(verifying_key.verify(message, &signature).is_ok());
    }
}