import express from 'express';
import https from 'https';
import fs from 'fs';
import crypto from 'crypto';
import {
    createECDH,
    generateKeyPairSync,
    createPrivateKey,
    createPublicKey,
    createSign,
    createVerify,
    createCipheriv,
    createDecipheriv,
    createHmac
} from 'crypto';
import {Buffer} from 'buffer';

interface TEEHelpers {
    encrypt: (data: Uint8Array) => Promise<Uint8Array>;
    decrypt: (data: Uint8Array) => Promise<Uint8Array>;
    random: (size: number) => Uint8Array;
    hmac: (data: Uint8Array) => Promise<Uint8Array>;
    p256Sign: (data: Uint8Array) => Promise<Uint8Array>;
    p256Verify: (signature: Uint8Array, data: Uint8Array) => boolean;
    p256Encrypt: (data: Uint8Array) => Promise<Uint8Array>;
    p256Decrypt: (data: Uint8Array) => Promise<Uint8Array>;
    p256EncryptPublicKey: () => Uint8Array;
    p256SignPublicKey: () => Uint8Array;
    p256EncryptWithGivenPK: (pk: Uint8Array, data: Uint8Array) => Promise<Uint8Array>;

}

interface SecureRuntime {
    trustedEnvExec<T, R>(
        context: T,
        exec: (context: T, helpers: TEEHelpers) => R
    ): R;
}

class MockSecureRuntime implements SecureRuntime {
    /** 256‑bit (32‑byte) master seed */
    private masterSeed: Buffer;
    /** Derived AES key */
    private aesKey: Buffer;
    /** P-256 signing key pair */
    private signingKeyPair: {
        privateKey: Buffer;
        publicKey: Buffer;
        derKey: any;
    };
    private encryptionKeyPair: {
        privateKey: Buffer;
        publicKey: Buffer;
        derKey: any;
    };
    private static readonly KEY_SIZE = 32; // 256‑bit key
    private static readonly IV_SIZE = 24; // 192‑bit nonce for AES‑GCM
    private static readonly TAG_SIZE = 16; // 128‑bit authentication tag

    constructor() {
        this.masterSeed = crypto.randomBytes(MockSecureRuntime.KEY_SIZE);
        this.aesKey = this.deriveAESKey();
        this.signingKeyPair = this.deriveP256Key('signing');
        this.encryptionKeyPair = this.deriveP256Key('encryption');
    }

    private deriveAESKey(): Buffer {
        const salt = Buffer.from('aes-key-derivation-salt', 'utf8');
        return crypto.pbkdf2Sync(this.masterSeed, salt, 100000, MockSecureRuntime.KEY_SIZE, 'sha256');
    }

    private deriveP256Key(saltStr: string): { privateKey: Buffer; publicKey: Buffer; derKey: any } {
        const salt = Buffer.from(saltStr, 'utf8');
        crypto.pbkdf2Sync(this.masterSeed, salt, 100000, 32, 'sha256');

        const {privateKey, publicKey} = generateKeyPairSync('ec', {
            namedCurve: 'prime256v1',
            privateKeyEncoding: {
                type: 'pkcs8',
                format: 'der'
            },
            publicKeyEncoding: {
                type: 'spki',
                format: 'der'
            }
        });

        const ecdh = createECDH('prime256v1');
        ecdh.generateKeys();

        return {
            privateKey: privateKey as Buffer,
            publicKey: publicKey as Buffer,
            derKey: createPrivateKey({
                key: privateKey as Buffer,
                format: 'der',
                type: 'pkcs8'
            })
        };
    }

    public trustedEnvExec<T, R>(
        context: T,
        exec: (context: T, helpers: TEEHelpers) => R
    ): R {
        const helpers: TEEHelpers = {
            encrypt: async (plain: Uint8Array): Promise<Uint8Array> => {
                const iv = crypto.randomBytes(MockSecureRuntime.IV_SIZE);
                const cipher = createCipheriv("aes-256-gcm", this.aesKey as Buffer, iv);
                const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
                const tag = cipher.getAuthTag();
                return Buffer.concat([iv, ciphertext, tag]);
            },

            decrypt: async (enc: Uint8Array): Promise<Uint8Array> => {
                const buf = Buffer.from(enc);
                const iv = buf.subarray(0, MockSecureRuntime.IV_SIZE);
                const tag = buf.subarray(buf.length - MockSecureRuntime.TAG_SIZE);
                const ciphertext = buf.subarray(
                    MockSecureRuntime.IV_SIZE,
                    buf.length - MockSecureRuntime.TAG_SIZE
                );
                const decipher = createDecipheriv("aes-256-gcm", this.aesKey as Buffer, iv);
                decipher.setAuthTag(tag);
                const plaintext = Buffer.concat([
                    decipher.update(ciphertext),
                    decipher.final()
                ]);
                return plaintext;
            },

            random: (size: number): Uint8Array => crypto.randomBytes(size),

            hmac: async (data: Uint8Array): Promise<Uint8Array> => {
                const hmac = createHmac("sha256", this.aesKey as Buffer);
                hmac.update(data);
                return hmac.digest();
            },

            p256Verify: (signature: Uint8Array, data: Uint8Array): boolean => {
                const publicKey = createPublicKey({
                    key: this.signingKeyPair.publicKey,
                    format: 'der',
                    type: 'spki'
                });
                const verify = createVerify('SHA256');
                verify.update(data);
                return verify.verify(publicKey, signature);
            },

            p256Sign: async (data: Uint8Array): Promise<Uint8Array> => {
                const sign = createSign('SHA256');
                sign.update(data);
                return sign.sign(this.signingKeyPair.derKey);
            },

            p256Encrypt: async (data: Uint8Array): Promise<Uint8Array> => {
                const {privateKey: ephPrivKey, publicKey: ephPubKey} = generateKeyPairSync(
                    "ec",
                    {namedCurve: "prime256v1"}
                );

                const sharedSecret = crypto.diffieHellman({
                    privateKey: ephPrivKey,
                    publicKey: createPublicKey({
                        key: this.encryptionKeyPair.publicKey,
                        format: "der",
                        type: "spki",
                    }),
                });

                const aesKey = crypto.createHash("sha256").update(sharedSecret).digest().subarray(0, 32);
                const iv = crypto.randomBytes(12);
                const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
                const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
                const tag = cipher.getAuthTag();

                const ephPubDer = ephPubKey.export({format: "der", type: "spki"}) as Buffer;
                const lenBuf = Buffer.alloc(2);
                lenBuf.writeUInt16BE(ephPubDer.length);
                return Buffer.concat([lenBuf, ephPubDer, iv, ciphertext, tag]);
            },
            p256EncryptWithGivenPK: async (pk: Uint8Array, data: Uint8Array): Promise<Uint8Array> => {
                console.log("computed p256EncryptWithGivenPK");

                let otherPublicKey: crypto.KeyObject;
                try {
                    otherPublicKey = createPublicKey({
                        key: pk as Buffer,
                        format: "der",
                        type: "spki",
                    });
       
                } catch (error) {
                    console.error("   TEE: Public key creation failed:", error);
                    throw new Error(`Public key creation failed: ${error instanceof Error ? error.message : String(error)}`);
                }

                // Compute shared secret
                let sharedSecret: Buffer;
                try {
                    sharedSecret = crypto.diffieHellman({
                        privateKey: this.encryptionKeyPair.derKey,
                        publicKey: otherPublicKey,
                    });
                } catch (error) {
                    console.error("   TEE: Diffie-Hellman computation failed:", error);
                    throw new Error(`Diffie-Hellman computation failed: ${error instanceof Error ? error.message : String(error)}`);
                }



                const aesKey = crypto.createHash("sha256").update(sharedSecret).digest().subarray(0, 32);
                const iv = crypto.randomBytes(12);
                const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
                const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
                const tag = cipher.getAuthTag();
                console.log("encrypt aes");


                // const ephPubDer = createPublicKey({
                //     key: this.encryptionKeyPair.publicKey,
                //     format: "der",
                //     type: "spki",
                // }).export({format: "der", type: "spki"}) as Buffer;
                const ephPubDer = this.encryptionKeyPair.publicKey as Buffer;
                const lenBuf = Buffer.alloc(2);
                lenBuf.writeUInt16BE(ephPubDer.length);
                return Buffer.concat([lenBuf, ephPubDer, iv, ciphertext, tag]);
            },

            p256Decrypt: async (encryptedData: Uint8Array): Promise<Uint8Array> => {
                const buf = Buffer.from(encryptedData);
                const ephLen = buf.readUInt16BE(0);
                const ephPubDer = buf.subarray(2, 2 + ephLen);
                const iv = buf.subarray(2 + ephLen, 2 + ephLen + 12);
                const tag = buf.subarray(buf.length - 16);
                const ciphertext = buf.subarray(2 + ephLen + 12, buf.length - 16);

                let ephPubKeyObj: crypto.KeyObject;
                try {
                    ephPubKeyObj = createPublicKey({
                        key: ephPubDer,
                        format: "der",
                        type: "spki",
                    });
                    
                    if (!ephPubKeyObj) {
                        throw new Error("Failed to create ephemeral public key object");
                    }
                } catch (error) {
                    console.error("   TEE: Ephemeral public key creation failed:", error);
                    throw new Error(`Invalid ephemeral public key format: ${error instanceof Error ? error.message : String(error)}`);
                }

                let sharedSecret: Buffer;
                try {
                    sharedSecret = crypto.diffieHellman({
                        privateKey: this.encryptionKeyPair.derKey,
                        publicKey: ephPubKeyObj,
                    });
                } catch (error) {
                    console.error("   TEE: Diffie-Hellman computation failed:", error);
                    throw new Error(`Diffie-Hellman computation failed: ${error instanceof Error ? error.message : String(error)}`);
                }

                const aesKey = crypto.createHash("sha256").update(sharedSecret).digest().subarray(0, 32);
                const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
                decipher.setAuthTag(tag);
                return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
            },

            p256EncryptPublicKey: (): Uint8Array => {
                return this.encryptionKeyPair.publicKey;
            },

            p256SignPublicKey: (): Uint8Array => {
                return this.signingKeyPair.publicKey;
            }
        } as const;

        return exec(context, helpers);
    }
}

// Create Express server
const app = express();
const PORT = process.env.PORT || 3030;

// Middleware
app.use(express.json({limit: '10mb'}));
app.use(express.raw({type: 'application/octet-stream', limit: '10mb'}));

// Create TEE runtime instance
const teeRuntime = new MockSecureRuntime();

// Helper function to convert base64 to Uint8Array
function base64ToUint8Array(base64: string): Uint8Array {
    return Buffer.from(base64, 'base64');
}

// Helper function to convert Uint8Array to base64
function uint8ArrayToBase64(data: Uint8Array): string {
    return Buffer.from(data).toString('base64');
}

// HTTP endpoints for TEE operations

// Encrypt data
app.post('/tee/encrypt', async (req, res) => {
    console.log(` [ENCRYPT] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.encrypt(ctx.data);
            }
        );

        const response = {
            success: true,
            encrypted: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// Decrypt data
app.post('/tee/decrypt', async (req, res) => {
    console.log(` [DECRYPT] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.decrypt(ctx.data);
            }
        );

        const response = {
            success: true,
            decrypted: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// Generate random bytes
app.post('/tee/random', (req, res) => {
    console.log(` [RANDOM] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {size} = req.body;

        const result = teeRuntime.trustedEnvExec(
            {size},
            (ctx, helpers) => {
                return helpers.random(ctx.size);
            }
        );

        const response = {
            success: true,
            random: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// HMAC
app.post('/tee/hmac', async (req, res) => {
    console.log(`[HMAC] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.hmac(ctx.data);
            }
        );

        const response = {
            success: true,
            hmac: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// P-256 Sign
app.post('/tee/p256-sign', async (req, res) => {
    console.log(` [P256-SIGN] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.p256Sign(ctx.data);
            }
        );

        const response = {
            success: true,
            signature: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// P-256 Verify
app.post('/tee/p256-verify', (req, res) => {
    console.log(` [P256-VERIFY] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {signature, data} = req.body;
        const signatureBuffer = base64ToUint8Array(signature);
        const dataBuffer = base64ToUint8Array(data);

        const result = teeRuntime.trustedEnvExec(
            {signature: signatureBuffer, data: dataBuffer},
            (ctx, helpers) => {
                return helpers.p256Verify(ctx.signature, ctx.data);
            }
        );

        const response = {
            success: true,
            valid: result
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// P-256 Encrypt
app.post('/tee/p256-encrypt', async (req, res) => {
    console.log(` [P256-ENCRYPT] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.p256Encrypt(ctx.data);
            }
        );

        const response = {
            success: true,
            encrypted: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// P-256 Encrypt with Hardcoded PK
app.post('/tee/p256-encrypt-with-pk', async (req, res) => {
    console.log(` [P256-ENCRYPT-WITH-PK] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {pk, data} = req.body;
        const pkBuffer = base64ToUint8Array(pk);
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {pk: pkBuffer, data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.p256EncryptWithGivenPK(ctx.pk, ctx.data);
            }
        );

        const response = {
            success: true,
            encrypted: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// P-256 Decrypt
app.post('/tee/p256-decrypt', async (req, res) => {
    console.log(` [P256-DECRYPT] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Request body:`, JSON.stringify(req.body, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const {data} = req.body;
        const dataBuffer = base64ToUint8Array(data);

        const result = await teeRuntime.trustedEnvExec(
            {data: dataBuffer},
            async (ctx, helpers) => {
                return await helpers.p256Decrypt(ctx.data);
            }
        );

        const response = {
            success: true,
            decrypted: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// Get P-256 Encryption Public Key
app.get('/tee/p256-encrypt-public-key', (req, res) => {
    console.log(` [P256-ENCRYPT-PUBKEY] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Query params:`, JSON.stringify(req.query, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const result = teeRuntime.trustedEnvExec(
            {},
            (ctx, helpers) => {
                return helpers.p256EncryptPublicKey();
            }
        );

        const response = {
            success: true,
            publicKey: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// Get P-256 Signing Public Key
app.get('/tee/p256-sign-public-key', (req, res) => {
    console.log(` [P256-SIGN-PUBKEY] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Query params:`, JSON.stringify(req.query, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    try {
        const result = teeRuntime.trustedEnvExec(
            {},
            (ctx, helpers) => {
                return helpers.p256SignPublicKey();
            }
        );

        const response = {
            success: true,
            publicKey: uint8ArrayToBase64(result)
        };

        console.log(`   Response:`, JSON.stringify(response, null, 2));
        res.json(response);
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        });
    }
});

// Health check endpoint
app.get('/health', (req, res) => {
    console.log(` [HEALTH] Called by ${req.ip || 'unknown'} at ${new Date().toISOString()}`);
    console.log(`   Query params:`, JSON.stringify(req.query, null, 2));
    console.log(`   Headers:`, JSON.stringify(req.headers, null, 2));

    const response = {
        status: 'healthy',
        service: 'TEE Server (HTTPS)',
        timestamp: new Date().toISOString()
    };

    console.log(`   Response:`, JSON.stringify(response, null, 2));
    res.json(response);
});

// Check if certificates exist
const certPath = './certs/cert.pem';
const keyPath = './certs/private-key.pem';

if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    console.error('Certificate  not found');
    process.exit(1);
}

// Create HTTPS server
const httpsOptions = {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath)
};

const server = https.createServer(httpsOptions, app);

// Start server
server.listen(PORT, () => {
    console.log(`TEE Server (HTTPS) running on port ${PORT}`);
    console.log(`Health check: https://localhost:${PORT}/health`);
    console.log(`Available endpoints:`);
    console.log(`  POST /tee/encrypt`);
    console.log(`  POST /tee/decrypt`);
    console.log(`  POST /tee/random`);
    console.log(`  POST /tee/hmac`);
    console.log(`  POST /tee/p256-sign`);
    console.log(`  POST /tee/p256-verify`);
    console.log(`  POST /tee/p256-encrypt`);
    console.log(`  POST /tee/p256-encrypt-with-pk`);
    console.log(`  POST /tee/p256-decrypt`);
    console.log(`  GET  /tee/p256-encrypt-public-key`);
    console.log(`  GET  /tee/p256-sign-public-key`);
});

export {MockSecureRuntime, TEEHelpers, SecureRuntime};
