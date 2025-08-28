-- Initialize the KMS database
-- CREATE DATABASE IF NOT EXISTS kms;

-- Connect to the kms database
\c kms;

-- Create the wallets table with proper indexing
CREATE TABLE IF NOT EXISTS wallets (
    wallet_id VARCHAR(255) PRIMARY KEY,
    encrypted_wallet BYTEA NOT NULL,
    verifying_key BYTEA NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create index on wallet_id for fast lookups
CREATE INDEX IF NOT EXISTS idx_wallets_wallet_id ON wallets(wallet_id);

-- Create index on created_at for sorting and time-based queries
CREATE INDEX IF NOT EXISTS idx_wallets_created_at ON wallets(created_at);

-- Grant permissions to the kms user
GRANT ALL PRIVILEGES ON TABLE wallets TO kms;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO kms;
