use sqlx::{PgPool};
use sqlx::postgres::PgPoolOptions;
use crate::types::{Wallet, WalletId};
use p256::ecdsa::VerifyingKey;
use std::error::Error;
use sqlx::Row;
pub struct Database {
    pool: PgPool,
}

impl Database {
    pub async fn new(database_url: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(database_url)
            .await?;
        
        // Initialize the database schema
        Self::init_schema(&pool).await?;
        
        Ok(Database { pool })
    }

    async fn init_schema(pool: &PgPool) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Execute each statement separately
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS wallets (
                wallet_id VARCHAR(255) PRIMARY KEY,
                encrypted_wallet BYTEA NOT NULL,
                verifying_key BYTEA NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            )
            "#
        )
        .execute(pool)
        .await?;
        
        sqlx::query(
            r#"
            CREATE INDEX IF NOT EXISTS idx_wallets_wallet_id ON wallets(wallet_id)
            "#
        )
        .execute(pool)
        .await?;
        
        Ok(())
    }

    pub async fn store_wallet(&self, wallet: &Wallet) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Convert VerifyingKey to bytes for storage
        let verifying_key_bytes = wallet.verifying_key.to_encoded_point(false).as_bytes().to_vec();
        
        sqlx::query(
            r#"
            INSERT INTO wallets (wallet_id, encrypted_wallet, verifying_key)
            VALUES ($1, $2, $3)
            ON CONFLICT (wallet_id) DO UPDATE SET
                encrypted_wallet = EXCLUDED.encrypted_wallet,
                verifying_key = EXCLUDED.verifying_key,
                created_at = CURRENT_TIMESTAMP
            "#
        )
        .bind(&wallet.wallet_id)
        .bind(&wallet.encrypted_wallet)
        .bind(&verifying_key_bytes)
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }

    pub async fn get_wallet(&self, wallet_id: &WalletId) -> Result<Option<Wallet>, Box<dyn Error + Send + Sync>> {
        let row = sqlx::query(
            r#"
            SELECT wallet_id, encrypted_wallet, verifying_key
            FROM wallets
            WHERE wallet_id = $1
            "#
        )
        .bind(wallet_id)
        .fetch_optional(&self.pool)
        .await?;

        let wallet = if let Some(row) = row {
            Some(Wallet {
                wallet_id: row.get::<String, _>("wallet_id"),
                encrypted_wallet: row.get::<Vec<u8>, _>("encrypted_wallet"),
                verifying_key: VerifyingKey::from_encoded_point(
                    &p256::EncodedPoint::from_bytes(&row.get::<Vec<u8>, _>("verifying_key"))
                        .map_err(|_| "Invalid verifying key bytes")?
                )
                .map_err(|_| "Failed to create verifying key")?,
            })
        } else {
            None
        };

        Ok(wallet)
    }

    pub async fn delete_wallet(&mut self, wallet_id: &WalletId) -> Result<bool, Box<dyn Error + Send + Sync>> {
        let result = sqlx::query(
            r#"
            DELETE FROM wallets
            WHERE wallet_id = $1
            "#
        )
        .bind(wallet_id)
        .execute(&self.pool)
        .await?;
        
        Ok(result.rows_affected() > 0)
    }

    pub async fn list_wallets(&self) -> Result<Vec<WalletId>, Box<dyn Error + Send + Sync>> {
        let rows = sqlx::query(
            r#"
            SELECT wallet_id
            FROM wallets
            ORDER BY created_at DESC
            "#
        )
        .fetch_all(&self.pool)
        .await?;
        
        let wallet_ids: Vec<WalletId> = rows
            .iter()
            .map(|row| row.get::<String, _>("wallet_id"))
            .collect();

        Ok(wallet_ids)
    }
}
//
// #[derive(sqlx::FromRow)]
// struct WalletRow {
//     wallet_id: String,
//     encrypted_wallet: Vec<u8>,
//     verifying_key: Vec<u8>,
// }