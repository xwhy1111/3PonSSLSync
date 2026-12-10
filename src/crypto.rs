use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, TimeZone, Utc};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use fips203::ml_kem_768::{self, CipherText as KemCipherText, DecapsKey, EncapsKey, KG as KemKg};
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;

type HmacSha256 = Hmac<Sha256>;

pub const ENVELOPE_VERSION: u8 = 1;
pub const MAX_CLOCK_SKEW_MS: i64 = 120_000;
const ML_DSA_CONTEXT: &[u8] = b"3PonSSLSync-MLDSA65-v1";

/// Dual Post-Quantum + Classical Public Key Bundle:
/// - Key Encapsulation: ML-KEM-768 (FIPS 203) + X25519
/// - Digital Signature: ML-DSA-65 (FIPS 204) + Ed25519
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKeyBundle {
    pub ml_kem_ek: String,
    pub x25519_pk: String,
    pub ml_dsa_pk: String,
    pub ed25519_vk: String,
}

/// Complete local keypair bundle (private keys never leave the node/creator).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPairBundle {
    pub public: PublicKeyBundle,
    pub ml_kem_dk: String,
    pub x25519_sk: String,
    pub ml_dsa_sk: String,
    pub ed25519_sk: String,
}

/// Dual-authenticated, dual-encapsulated post-quantum envelope transmitted over plain HTTP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqEnvelope {
    pub version: u8,
    pub group_id: String,
    pub sender_node_id: String,
    pub recipient_node_id: String,
    pub timestamp_ms: i64,
    pub nonce_id: String,
    pub x25519_ephemeral_pk: String,
    pub ml_kem_ciphertext: String,
    pub aes_nonce: String,
    pub ciphertext: String,
    /// Classical Ed25519 signature over canonical envelope header + ciphertext
    pub ed25519_sig: String,
    /// Post-quantum FIPS 204 ML-DSA-65 signature over canonical envelope header + ciphertext
    pub ml_dsa_sig: String,
    /// Embedded on initial group join requests before the recipient knows the sender
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_public_key: Option<PublicKeyBundle>,
}

/// Dual signature bundle for standalone signed manifests (e.g. certificate metadata in Mesh gossip).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DualSignature {
    pub ed25519_sig: String,
    pub ml_dsa_sig: String,
}

#[derive(Debug, Clone)]
pub struct HybridEncapsulation {
    pub x25519_ephemeral_pk_b64: String,
    pub ml_kem_ciphertext_b64: String,
    pub aes256_key: [u8; 32],
}

impl PublicKeyBundle {
    /// Short colon-separated hex fingerprint across all four public keys.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"3PonSSLSync-DualPQ-PK-v1:");
        hasher.update(self.ml_kem_ek.as_bytes());
        hasher.update(b":");
        hasher.update(self.x25519_pk.as_bytes());
        hasher.update(b":");
        hasher.update(self.ml_dsa_pk.as_bytes());
        hasher.update(b":");
        hasher.update(self.ed25519_vk.as_bytes());
        let digest = hasher.finalize();
        digest[..12]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn derive_id(&self, prefix: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"3PonSSLSync-DualPQ-ID-v1:");
        hasher.update(self.ml_dsa_pk.as_bytes());
        hasher.update(self.ed25519_vk.as_bytes());
        hasher.update(self.ml_kem_ek.as_bytes());
        let digest = hasher.finalize();
        format!("{}_{}", prefix, hex::encode(&digest[..8]))
    }

    pub fn ml_kem_encaps_key(&self) -> Result<EncapsKey> {
        let bytes = B64.decode(&self.ml_kem_ek).context("invalid base64 ml_kem_ek")?;
        let arr: [u8; ml_kem_768::EK_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-KEM-768 EK length"))?;
        EncapsKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-KEM-768 EK: {e}"))
    }

    pub fn x25519_public_key(&self) -> Result<X25519PublicKey> {
        let bytes = B64.decode(&self.x25519_pk).context("invalid base64 x25519_pk")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid X25519 public key length"))?;
        Ok(X25519PublicKey::from(arr))
    }

    pub fn ml_dsa_public_key(&self) -> Result<ml_dsa_65::PublicKey> {
        let bytes = B64.decode(&self.ml_dsa_pk).context("invalid base64 ml_dsa_pk")?;
        let arr: [u8; ml_dsa_65::PK_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 public key length"))?;
        ml_dsa_65::PublicKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-DSA-65 PK: {e}"))
    }

    pub fn ed25519_verifying_key(&self) -> Result<EdVerifyingKey> {
        let bytes = B64.decode(&self.ed25519_vk).context("invalid base64 ed25519_vk")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 verifying key length"))?;
        EdVerifyingKey::from_bytes(&arr).context("invalid Ed25519 verifying key")
    }

    /// Verify BOTH Ed25519 AND ML-DSA-65 signatures; both MUST pass.
    pub fn verify_dual_signature(&self, message: &[u8], sig: &DualSignature) -> Result<()> {
        // 1. Classical Ed25519
        let ed_vk = self.ed25519_verifying_key()?;
        let ed_bytes = B64
            .decode(&sig.ed25519_sig)
            .context("invalid base64 ed25519_sig")?;
        let ed_arr: [u8; 64] = ed_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
        ed_vk
            .verify(message, &EdSignature::from_bytes(&ed_arr))
            .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;

        // 2. Post-Quantum FIPS 204 ML-DSA-65
        let dsa_pk = self.ml_dsa_public_key()?;
        let dsa_bytes = B64
            .decode(&sig.ml_dsa_sig)
            .context("invalid base64 ml_dsa_sig")?;
        let dsa_arr: [u8; ml_dsa_65::SIG_LEN] = dsa_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
        if !dsa_pk.verify(message, &dsa_arr, ML_DSA_CONTEXT) {
            return Err(anyhow!("ML-DSA-65 signature verification failed"));
        }

        Ok(())
    }
}

impl KeyPairBundle {
    pub fn generate() -> Result<Self> {
        let (kem_ek, kem_dk) =
            KemKg::try_keygen().map_err(|e| anyhow!("ML-KEM-768 keygen failed: {e}"))?;

        let x_sk = X25519StaticSecret::random_from_rng(OsRng);
        let x_pk = X25519PublicKey::from(&x_sk);

        let (dsa_pk, dsa_sk) =
            ml_dsa_65::try_keygen().map_err(|e| anyhow!("ML-DSA-65 keygen failed: {e}"))?;

        let ed_sk = EdSigningKey::generate(&mut OsRng);
        let ed_vk = ed_sk.verifying_key();

        Ok(Self {
            public: PublicKeyBundle {
                ml_kem_ek: B64.encode(kem_ek.into_bytes()),
                x25519_pk: B64.encode(x_pk.as_bytes()),
                ml_dsa_pk: B64.encode(dsa_pk.into_bytes()),
                ed25519_vk: B64.encode(ed_vk.as_bytes()),
            },
            ml_kem_dk: B64.encode(kem_dk.into_bytes()),
            x25519_sk: B64.encode(x_sk.to_bytes()),
            ml_dsa_sk: B64.encode(dsa_sk.into_bytes()),
            ed25519_sk: B64.encode(ed_sk.to_bytes()),
        })
    }

    pub fn ml_kem_decaps_key(&self) -> Result<DecapsKey> {
        let bytes = B64.decode(&self.ml_kem_dk).context("invalid base64 ml_kem_dk")?;
        let arr: [u8; ml_kem_768::DK_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-KEM-768 DK length"))?;
        DecapsKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-KEM-768 DK: {e}"))
    }

    pub fn x25519_static_secret(&self) -> Result<X25519StaticSecret> {
        let bytes = B64.decode(&self.x25519_sk).context("invalid base64 x25519_sk")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid X25519 secret key length"))?;
        Ok(X25519StaticSecret::from(arr))
    }

    pub fn ml_dsa_private_key(&self) -> Result<ml_dsa_65::PrivateKey> {
        let bytes = B64.decode(&self.ml_dsa_sk).context("invalid base64 ml_dsa_sk")?;
        let arr: [u8; ml_dsa_65::SK_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 private key length"))?;
        ml_dsa_65::PrivateKey::try_from_bytes(arr)
            .map_err(|e| anyhow!("invalid ML-DSA-65 SK: {e}"))
    }

    pub fn ed25519_signing_key(&self) -> Result<EdSigningKey> {
        let bytes = B64.decode(&self.ed25519_sk).context("invalid base64 ed25519_sk")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 signing key length"))?;
        Ok(EdSigningKey::from_bytes(&arr))
    }

    /// Produce BOTH Ed25519 and ML-DSA-65 signatures over `message`.
    pub fn sign_dual(&self, message: &[u8]) -> Result<DualSignature> {
        let ed_sig = self.ed25519_signing_key()?.sign(message);
        let dsa_sig = self
            .ml_dsa_private_key()?
            .try_sign(message, ML_DSA_CONTEXT)
            .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;
        Ok(DualSignature {
            ed25519_sig: B64.encode(ed_sig.to_bytes()),
            ml_dsa_sig: B64.encode(dsa_sig),
        })
    }
}

/// Hybrid ML-KEM-768 + X25519 key encapsulation combined via HKDF-SHA256.
pub fn hybrid_encapsulate(
    recipient: &PublicKeyBundle,
    salt_context: &[u8],
) -> Result<HybridEncapsulation> {
    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let recipient_x_pk = recipient.x25519_public_key()?;
    let x_ss = eph_secret.diffie_hellman(&recipient_x_pk);

    let recipient_ek = recipient.ml_kem_encaps_key()?;
    let (pq_ss, pq_ct) = recipient_ek
        .try_encaps()
        .map_err(|e| anyhow!("ML-KEM-768 encapsulation failed: {e}"))?;

    let aes256_key = derive_hybrid_key(
        x_ss.as_bytes(),
        &pq_ss.into_bytes(),
        eph_public.as_bytes(),
        recipient_x_pk.as_bytes(),
        salt_context,
    )?;

    Ok(HybridEncapsulation {
        x25519_ephemeral_pk_b64: B64.encode(eph_public.as_bytes()),
        ml_kem_ciphertext_b64: B64.encode(pq_ct.into_bytes()),
        aes256_key,
    })
}

/// Hybrid ML-KEM-768 + X25519 key decapsulation.
pub fn hybrid_decapsulate(
    recipient_keys: &KeyPairBundle,
    x25519_ephemeral_pk_b64: &str,
    ml_kem_ciphertext_b64: &str,
    salt_context: &[u8],
) -> Result<[u8; 32]> {
    let eph_bytes = B64
        .decode(x25519_ephemeral_pk_b64)
        .context("invalid base64 x25519_ephemeral_pk")?;
    let eph_arr: [u8; 32] = eph_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid X25519 ephemeral PK length"))?;
    let eph_pk = X25519PublicKey::from(eph_arr);

    let x_sk = recipient_keys.x25519_static_secret()?;
    let recipient_x_pk = X25519PublicKey::from(&x_sk);
    let x_ss = x_sk.diffie_hellman(&eph_pk);

    let ct_bytes = B64
        .decode(ml_kem_ciphertext_b64)
        .context("invalid base64 ml_kem_ciphertext")?;
    let ct_arr: [u8; ml_kem_768::CT_LEN] = ct_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length"))?;
    let ct = KemCipherText::try_from_bytes(ct_arr)
        .map_err(|e| anyhow!("invalid ML-KEM-768 ciphertext: {e}"))?;

    let dk = recipient_keys.ml_kem_decaps_key()?;
    let pq_ss = dk
        .try_decaps(&ct)
        .map_err(|e| anyhow!("ML-KEM-768 decapsulation failed: {e}"))?;

    derive_hybrid_key(
        x_ss.as_bytes(),
        &pq_ss.into_bytes(),
        eph_pk.as_bytes(),
        recipient_x_pk.as_bytes(),
        salt_context,
    )
}

fn derive_hybrid_key(
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_x_pk: &[u8; 32],
    salt_context: &[u8],
) -> Result<[u8; 32]> {
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(eph_pk);
    ikm.extend_from_slice(recipient_x_pk);

    let hk = Hkdf::<Sha256>::new(Some(salt_context), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"3PonSSLSync-DualPQ-MLKEM768-X25519-AES256GCM-v1", &mut okm)
        .map_err(|_| anyhow!("HKDF expansion failed"))?;
    Ok(okm)
}

/// Replay protection cache tracking recent envelope nonces within ±120s.
#[derive(Default)]
pub struct ReplayGuard {
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&self, nonce_id: &str, timestamp_ms: i64) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        if (now - timestamp_ms).abs() > MAX_CLOCK_SKEW_MS {
            return Err(anyhow!(
                "envelope timestamp outside acceptable ±120s window (skew={}ms)",
                now - timestamp_ms
            ));
        }
        let mut map = self.seen.lock().map_err(|_| anyhow!("replay guard poisoned"))?;
        if map.len() > 4096 {
            let cutoff = now - MAX_CLOCK_SKEW_MS * 2;
            map.retain(|_, ts| *ts >= cutoff);
        }
        if map.contains_key(nonce_id) {
            return Err(anyhow!("replayed envelope nonce rejected"));
        }
        map.insert(nonce_id.to_string(), timestamp_ms);
        Ok(())
    }
}

fn canonical_aad(
    version: u8,
    group_id: &str,
    sender_node_id: &str,
    recipient_node_id: &str,
    timestamp_ms: i64,
    nonce_id: &str,
) -> Vec<u8> {
    format!(
        "3PonSSLSync|v{version}|{group_id}|{sender_node_id}|{recipient_node_id}|{timestamp_ms}|{nonce_id}"
    )
    .into_bytes()
}

fn canonical_signing_bytes(env: &PqEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(2048);
    out.extend_from_slice(b"3PonSSLSync-DUALSIG-v1|");
    out.extend_from_slice(&canonical_aad(
        env.version,
        &env.group_id,
        &env.sender_node_id,
        &env.recipient_node_id,
        env.timestamp_ms,
        &env.nonce_id,
    ));
    out.push(b'|');
    out.extend_from_slice(env.x25519_ephemeral_pk.as_bytes());
    out.push(b'|');
    out.extend_from_slice(env.ml_kem_ciphertext.as_bytes());
    out.push(b'|');
    out.extend_from_slice(env.aes_nonce.as_bytes());
    out.push(b'|');
    out.extend_from_slice(env.ciphertext.as_bytes());
    out
}

/// Seal a payload into a dual-encrypted (ML-KEM-768 + X25519 + AES-256-GCM) and
/// dual-signed (ML-DSA-65 + Ed25519) envelope for plain HTTP transmission.
pub fn seal_envelope<T: Serialize>(
    group_id: &str,
    sender_node_id: &str,
    sender_keys: &KeyPairBundle,
    recipient_node_id: &str,
    recipient_public: &PublicKeyBundle,
    payload: &T,
    include_sender_public: bool,
) -> Result<PqEnvelope> {
    let plaintext = serde_json::to_vec(payload).context("serialize envelope payload")?;
    let timestamp_ms = Utc::now().timestamp_millis();
    let nonce_id = random_hex(16);

    let aad = canonical_aad(
        ENVELOPE_VERSION,
        group_id,
        sender_node_id,
        recipient_node_id,
        timestamp_ms,
        &nonce_id,
    );

    let enc = hybrid_encapsulate(recipient_public, &aad)?;
    let cipher = Aes256Gcm::new_from_slice(&enc.aes256_key)
        .map_err(|_| anyhow!("AES-256-GCM init failed"))?;

    let mut aes_nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut aes_nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&aes_nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    let mut env = PqEnvelope {
        version: ENVELOPE_VERSION,
        group_id: group_id.to_string(),
        sender_node_id: sender_node_id.to_string(),
        recipient_node_id: recipient_node_id.to_string(),
        timestamp_ms,
        nonce_id,
        x25519_ephemeral_pk: enc.x25519_ephemeral_pk_b64,
        ml_kem_ciphertext: enc.ml_kem_ciphertext_b64,
        aes_nonce: B64.encode(aes_nonce_bytes),
        ciphertext: B64.encode(ct),
        ed25519_sig: String::new(),
        ml_dsa_sig: String::new(),
        sender_public_key: if include_sender_public {
            Some(sender_keys.public.clone())
        } else {
            None
        },
    };

    let sig_bytes = canonical_signing_bytes(&env);
    let dual_sig = sender_keys.sign_dual(&sig_bytes)?;
    env.ed25519_sig = dual_sig.ed25519_sig;
    env.ml_dsa_sig = dual_sig.ml_dsa_sig;
    Ok(env)
}

/// Verify replay window, verify BOTH Ed25519 and ML-DSA-65 signatures, hybrid-decapsulate, and decrypt.
pub fn open_envelope<T: DeserializeOwned>(
    env: &PqEnvelope,
    recipient_keys: &KeyPairBundle,
    expected_sender_public: &PublicKeyBundle,
    replay_guard: Option<&ReplayGuard>,
) -> Result<T> {
    if env.version != ENVELOPE_VERSION {
        return Err(anyhow!("unsupported envelope version {}", env.version));
    }
    if let Some(guard) = replay_guard {
        guard.check_and_record(&env.nonce_id, env.timestamp_ms)?;
    }

    // 1. Verify BOTH Ed25519 and ML-DSA-65 signatures before any decryption
    let sig_bytes = canonical_signing_bytes(env);
    expected_sender_public.verify_dual_signature(
        &sig_bytes,
        &DualSignature {
            ed25519_sig: env.ed25519_sig.clone(),
            ml_dsa_sig: env.ml_dsa_sig.clone(),
        },
    )?;

    // 2. Hybrid ML-KEM-768 + X25519 decapsulation
    let aad = canonical_aad(
        env.version,
        &env.group_id,
        &env.sender_node_id,
        &env.recipient_node_id,
        env.timestamp_ms,
        &env.nonce_id,
    );
    let aes_key = hybrid_decapsulate(
        recipient_keys,
        &env.x25519_ephemeral_pk,
        &env.ml_kem_ciphertext,
        &aad,
    )?;

    // 3. Authenticated AES-256-GCM decryption
    let nonce_bytes = B64.decode(&env.aes_nonce).context("invalid base64 aes_nonce")?;
    if nonce_bytes.len() != 12 {
        return Err(anyhow!("invalid AES-256-GCM nonce length"));
    }
    let ct_bytes = B64.decode(&env.ciphertext).context("invalid base64 ciphertext")?;
    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| anyhow!("AES-256-GCM init failed"))?;

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM decryption or AAD verification failed"))?;

    serde_json::from_slice(&plaintext).context("deserialize decrypted envelope payload")
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn compute_invite_mac(secret_hex: &str, group_id: &str, node_id: &str) -> Result<String> {
    let key = hex::decode(secret_hex).context("invalid invite secret hex")?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(group_id.as_bytes());
    mac.update(b":");
    mac.update(node_id.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_invite_mac(
    secret_hex: &str,
    group_id: &str,
    node_id: &str,
    provided_mac_hex: &str,
) -> Result<()> {
    let key = hex::decode(secret_hex).context("invalid invite secret hex")?;
    let provided = hex::decode(provided_mac_hex).context("invalid invite mac hex")?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(group_id.as_bytes());
    mac.update(b":");
    mac.update(node_id.as_bytes());
    mac.verify_slice(&provided)
        .map_err(|_| anyhow!("invite HMAC verification failed"))
}

// ---------------------------------------------------------------------------
// X.509 Certificate Parsing, Chain Splitting & Domain Matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedCertInfo {
    pub primary_domain: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub serial_hex: String,
    pub sha256_fingerprint: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub leaf_pem: String,
    pub chain_pem: String,
    pub fullchain_pem: String,
}

pub fn parse_pem_chain(fullchain_pem: &str) -> Result<ParsedCertInfo> {
    let blocks = ::pem::parse_many(fullchain_pem.as_bytes()).context("parse PEM blocks")?;
    let cert_blocks: Vec<&::pem::Pem> = blocks
        .iter()
        .filter(|b| b.tag().contains("CERTIFICATE"))
        .collect();
    if cert_blocks.is_empty() {
        return Err(anyhow!("no CERTIFICATE blocks found in PEM"));
    }

    let leaf_der = cert_blocks[0].contents();
    let (_, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| anyhow!("parse X.509 leaf certificate: {e}"))?;

    let mut sans_set = BTreeSet::new();
    let mut cn_opt = None;

    for cn in cert.subject().iter_common_name() {
        if let Ok(val) = cn.as_str() {
            let trimmed = val.trim().to_lowercase();
            if !trimmed.is_empty() && !trimmed.contains(' ') {
                cn_opt = Some(trimmed.clone());
                sans_set.insert(trimmed);
            }
        }
    }

    let mut dns_sans = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::DNSName(dns) = name {
                    let trimmed = dns.trim().to_lowercase();
                    if !trimmed.is_empty() {
                        dns_sans.push(trimmed.clone());
                        sans_set.insert(trimmed);
                    }
                }
            }
        }
    }

    let sans: Vec<String> = sans_set.into_iter().collect();
    let primary_domain = dns_sans
        .first()
        .cloned()
        .or(cn_opt)
        .or_else(|| sans.first().cloned())
        .unwrap_or_else(|| "unknown".to_string());

    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| cert.issuer().to_string());

    let serial_hex = cert.raw_serial_as_string().to_uppercase();

    let mut hasher = Sha256::new();
    hasher.update(leaf_der);
    let sha256_fingerprint = hex::encode_upper(hasher.finalize());

    let not_before = Utc
        .timestamp_opt(cert.validity().not_before.timestamp(), 0)
        .single()
        .unwrap_or_else(Utc::now);
    let not_after = Utc
        .timestamp_opt(cert.validity().not_after.timestamp(), 0)
        .single()
        .unwrap_or_else(Utc::now);

    let leaf_pem = ::pem::encode(cert_blocks[0]);
    let chain_pem = cert_blocks[1..]
        .iter()
        .map(|b| ::pem::encode(b))
        .collect::<Vec<_>>()
        .join("\n");
    let normalized_fullchain = cert_blocks
        .iter()
        .map(|b| ::pem::encode(b))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(ParsedCertInfo {
        primary_domain,
        sans,
        issuer,
        serial_hex,
        sha256_fingerprint,
        not_before,
        not_after,
        leaf_pem,
        chain_pem,
        fullchain_pem: normalized_fullchain,
    })
}

pub fn validate_private_key_pem(private_key_pem: &str) -> Result<()> {
    let block = ::pem::parse(private_key_pem.as_bytes()).context("invalid private key PEM")?;
    if !block.tag().contains("PRIVATE KEY") {
        return Err(anyhow!("unexpected PEM tag for private key: {}", block.tag()));
    }
    if block.contents().len() < 32 {
        return Err(anyhow!("private key DER payload is too short"));
    }
    Ok(())
}

/// Strictly verify whether an existing local certificate matches an incoming remote certificate.
pub fn domains_match(
    local_primary: &str,
    local_sans: &[String],
    remote_primary: &str,
    remote_sans: &[String],
) -> bool {
    let lp = local_primary.trim().to_lowercase();
    let rp = remote_primary.trim().to_lowercase();
    if !lp.is_empty() && lp == rp {
        return true;
    }

    let local_set: BTreeSet<String> = local_sans
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .chain(std::iter::once(lp).filter(|s| !s.is_empty()))
        .collect();
    let remote_set: BTreeSet<String> = remote_sans
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .chain(std::iter::once(rp).filter(|s| !s.is_empty()))
        .collect();

    if local_set.is_empty() || remote_set.is_empty() {
        return false;
    }

    local_set.iter().all(|d| remote_set.contains(d))
}

pub fn generate_self_signed_cert(domains: &[String]) -> Result<(String, String)> {
    let mut params = rcgen::CertificateParams::new(domains.to_vec())
        .map_err(|e| anyhow!("rcgen params error: {e}"))?;
    if let Some(first) = domains.first() {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, first.clone());
    }
    let key_pair = rcgen::KeyPair::generate().map_err(|e| anyhow!("rcgen keypair error: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("rcgen self_signed error: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct DummyPayload {
        domain: String,
        pem: String,
    }

    #[test]
    fn dual_pq_envelope_roundtrip_and_security_properties() {
        let sender = KeyPairBundle::generate().expect("sender keygen");
        let recipient = KeyPairBundle::generate().expect("recipient keygen");
        let guard = ReplayGuard::new();

        let payload = DummyPayload {
            domain: "*.example.com".into(),
            pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".into(),
        };

        let env = seal_envelope(
            "grp_test",
            "node_master",
            &sender,
            "node_nas",
            &recipient.public,
            &payload,
            false,
        )
        .expect("seal");

        let opened: DummyPayload =
            open_envelope(&env, &recipient, &sender.public, Some(&guard)).expect("open");
        assert_eq!(opened, payload);

        // Replay rejected
        assert!(open_envelope::<DummyPayload>(&env, &recipient, &sender.public, Some(&guard)).is_err());

        // Tampering Ed25519 signature rejected even when ML-DSA-65 is valid
        let mut bad_ed = env.clone();
        bad_ed.ed25519_sig = B64.encode([0u8; 64]);
        assert!(open_envelope::<DummyPayload>(&bad_ed, &recipient, &sender.public, None).is_err());

        // Tampering ML-DSA-65 signature rejected even when Ed25519 is valid
        let mut bad_dsa = env.clone();
        bad_dsa.ml_dsa_sig = B64.encode([0u8; ml_dsa_65::SIG_LEN]);
        assert!(open_envelope::<DummyPayload>(&bad_dsa, &recipient, &sender.public, None).is_err());

        // Wrong recipient rejected
        let intruder = KeyPairBundle::generate().expect("intruder");
        assert!(open_envelope::<DummyPayload>(&env, &intruder, &sender.public, None).is_err());
    }

    #[test]
    fn x509_parse_and_domain_matching() {
        let (cert_pem, key_pem) =
            generate_self_signed_cert(&["nas.example.com".into(), "*.example.com".into()]).unwrap();
        validate_private_key_pem(&key_pem).unwrap();
        let parsed = parse_pem_chain(&cert_pem).unwrap();
        assert!(domains_match(
            "*.example.com",
            &["nas.example.com".into()],
            &parsed.primary_domain,
            &parsed.sans
        ));
        assert!(!domains_match(
            "unrelated.net",
            &["unrelated.net".into()],
            &parsed.primary_domain,
            &parsed.sans
        ));
    }
}
