use std::fs;
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use reqwest::{Client, ClientBuilder};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

/// Simplified TEE helpers interface for the KMS service
pub trait TEEHelpers {
    /// Encrypt data using AES-GCM
    fn encrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Decrypt data using AES-GCM
    fn decrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Generate random bytes
    fn random<'a>(&'a self, size: usize) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Compute HMAC-SHA256
    fn hmac<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Sign data using P-256 ECDSA
    fn p256_sign<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Verify P-256 ECDSA signature
    fn p256_verify<'a>(&'a self, signature: &'a [u8], data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<bool, String>> + Send + 'a>>;

    /// Encrypt data using P-256 ECIES
    fn p256_encrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;
    fn p256_encrypt_with_pk<'a>(&'a self, pk: &'a [u8], data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Decrypt data using P-256 ECIES
    fn p256_decrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Get P-256 encryption public key
    fn p256_encrypt_public_key<'a>(&'a self) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;

    /// Get P-256 signing public key
    fn p256_sign_public_key<'a>(&'a self) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>>;
}

pub struct HttpTEEHelpers {
    client: Arc<Client>,
    base_url: Arc<String>,
}

impl HttpTEEHelpers {
    pub fn new(base_url: String) -> Self {
        Self {
            client: Arc::new(Client::new()),
            base_url: Arc::new(base_url),
        }
    }

    pub fn new_with_cert(base_url: String, cert_path: &Path) -> Result<Self, String> {
        let cert_data = fs::read(cert_path)
            .map_err(|e| format!("Failed to read certificate file: {}", e))?;

        let client = ClientBuilder::new()
            .add_root_certificate(reqwest::Certificate::from_pem(&cert_data)
                .map_err(|e| format!("Failed to parse certificate: {}", e))?)
            .build()
            .map_err(|e| format!("Failed to build HTTPS client: {}", e))?;

        Ok(Self {
            client: Arc::new(client),
            base_url: Arc::new(base_url),
        })
    }


    pub fn new_insecure(base_url: String) -> Self {
        let client = ClientBuilder::new()
            .danger_accept_invalid_certs(true)
            .https_only(true)
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client: Arc::new(client),
            base_url: Arc::new(base_url),
        }
    }
}

#[derive(Serialize)]
struct EncryptRequest {
    data: String,
}
#[derive(Serialize)]
struct EncryptRequestWithPK {
    pk: String,
    data: String,
}

#[derive(Deserialize)]
struct EncryptResponse {
    success: bool,
    encrypted: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct DecryptResponse {
    success: bool,
    decrypted: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct RandomResponse {
    success: bool,
    random: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct HmacResponse {
    success: bool,
    hmac: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct SignatureResponse {
    success: bool,
    signature: String,
    error: Option<String>,
}

#[derive(Serialize)]
struct VerifyRequest {
    signature: String,
    data: String,
}

#[derive(Deserialize)]
struct VerifyResponse {
    success: bool,
    valid: bool,
    error: Option<String>,
}

#[derive(Deserialize)]
struct PublicKeyResponse {
    success: bool,
    #[serde(rename = "publicKey")]
    public_key: String,
    error: Option<String>,
}

impl TEEHelpers for HttpTEEHelpers {
    fn encrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/encrypt", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: EncryptResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.encrypted)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn decrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/decrypt", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: DecryptResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.decrypted)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn random<'a>(&'a self, size: usize) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/random", self.base_url);

        #[derive(Serialize)]
        struct RandomRequest {
            size: usize,
        }

        Box::pin(async move {
            let request = RandomRequest { size };
            let response: RandomResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.random)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn hmac<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/hmac", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: HmacResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.hmac)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn p256_sign<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-sign", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: SignatureResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.signature)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn p256_verify<'a>(&'a self, signature: &'a [u8], data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<bool, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-verify", self.base_url);
        let signature_b64 = BASE64.encode(signature);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = VerifyRequest {
                signature: signature_b64,
                data: data_b64,
            };

            let response: VerifyResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            Ok(response.valid)
        })
    }

    fn p256_encrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-encrypt", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: EncryptResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.encrypted)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }
    fn p256_encrypt_with_pk<'a>(&'a self, pk: &'a [u8], data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-encrypt-with-pk", self.base_url);
        let pk_b64 = BASE64.encode(pk);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequestWithPK { pk:pk_b64,data: data_b64 };
            let response: EncryptResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.encrypted)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn p256_decrypt<'a>(&'a self, data: &'a [u8]) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-decrypt", self.base_url);
        let data_b64 = BASE64.encode(data);

        Box::pin(async move {
            let request = EncryptRequest { data: data_b64 };
            let response: DecryptResponse = client
                .post(&url)
                .json(&request)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.decrypted)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn p256_encrypt_public_key<'a>(&'a self) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-encrypt-public-key", self.base_url);

        Box::pin(async move {
            let response: PublicKeyResponse = client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.public_key)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }

    fn p256_sign_public_key<'a>(&'a self) -> Pin<Box<dyn Future<Output=Result<Vec<u8>, String>> + Send + 'a>> {
        let client = self.client.clone();
        let url = format!("{}/tee/p256-sign-public-key", self.base_url);

        Box::pin(async move {
            let response: PublicKeyResponse = client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?
                .json()
                .await
                .map_err(|e| format!("JSON parsing failed: {}", e))?;

            if !response.success {
                return Err(response.error.unwrap_or_else(|| "Unknown error".to_string()));
            }

            BASE64.decode(response.public_key)
                .map_err(|e| format!("Base64 decoding failed: {}", e))
        })
    }
}


