use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::adapter::{build_adapter, AdapterHealth, CertAdapter, CertMaterial, LocalCertSummary};
use crate::auth::{LoginRateLimiter, PendingTotpSetup};
use crate::config::{AppConfig, NodeRole, RuntimePaths};
use crate::crypto::{
    compute_invite_mac, domains_match, open_envelope, parse_pem_chain, random_hex, seal_envelope,
    verify_invite_mac, DualSignature, KeyPairBundle, PqEnvelope, PublicKeyBundle, ReplayGuard,
};
use crate::store::{
    CertBindingRecord, GroupInviteRecord, NodeIdentity, PeerRecord, RemoteCertRecord,
    ShareGroupRecord, Store,
};

pub const INVITE_SCHEME: &str = "3ponsslsync://";
pub const INVITE_LEGACY_PREFIX: &str = "3PON-INV1-";

/// Shared application state used by both Axum HTTP handlers and background Mesh tasks.
pub struct AppState {
    pub paths: RuntimePaths,
    pub config: RwLock<AppConfig>,
    pub store: Store,
    pub identity: NodeIdentity,
    pub adapter: RwLock<Box<dyn CertAdapter>>,
    pub replay_guard: ReplayGuard,
    pub login_limiter: LoginRateLimiter,
    pub http: reqwest::Client,
    /// Temporary TOTP secret held in memory during first-time setup or TOTP re-binding
    pub pending_totp: RwLock<Option<PendingTotpSetup>>,
}

impl AppState {
    pub fn init(paths: RuntimePaths, config: AppConfig) -> Result<Arc<Self>> {
        let store = Store::open(&paths.db_file)?;
        let identity = store.load_or_create_identity()?;
        let adapter = build_adapter(&config, &paths.data_dir);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .context("build HTTP client")?;

        Ok(Arc::new(Self {
            paths,
            config: RwLock::new(config),
            store,
            identity,
            adapter: RwLock::new(adapter),
            replay_guard: ReplayGuard::new(),
            login_limiter: LoginRateLimiter::new(),
            http,
            pending_totp: RwLock::new(None),
        }))
    }

    pub fn current_config(&self) -> AppConfig {
        self.config.read().unwrap().clone()
    }

    pub fn update_config(&self, next: AppConfig) -> Result<()> {
        next.save(&self.paths.config_file)?;
        let new_adapter = build_adapter(&next, &self.paths.data_dir);
        *self.config.write().unwrap() = next;
        *self.adapter.write().unwrap() = new_adapter;
        Ok(())
    }

    pub fn adapter_health(&self) -> AdapterHealth {
        self.adapter.read().unwrap().health()
    }

    pub fn list_local_certs(&self) -> Result<Vec<LocalCertSummary>> {
        self.adapter.read().unwrap().list_certs()
    }

    pub fn read_local_material(&self, local_id: &str) -> Result<CertMaterial> {
        self.adapter.read().unwrap().read_material(local_id)
    }

    pub fn apply_local_cert(&self, local_id: &str, material: &CertMaterial) -> Result<String> {
        self.adapter
            .read()
            .unwrap()
            .apply_cert(local_id, material, &self.paths.backups_dir)
    }
}

// ---------------------------------------------------------------------------
// Mesh Wire Protocol DTOs (All transmitted inside PqEnvelope over plain HTTP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteTokenPayload {
    pub version: u8,
    pub group_id: String,
    pub group_name: String,
    pub creator_node_id: String,
    pub creator_public: PublicKeyBundle,
    pub group_public: PublicKeyBundle,
    pub seed_endpoint: String,
    pub invite_id: String,
    pub secret_hex: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerWireInfo {
    pub node_id: String,
    pub node_name: String,
    pub role: String,
    pub endpoint: String,
    pub public_key: PublicKeyBundle,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCertManifest {
    pub group_id: String,
    pub cert_key: String,
    pub source_node_id: String,
    pub primary_domain: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub sha256: String,
    pub not_before: i64,
    pub not_after: i64,
    pub revision: i64,
    pub updated_at: i64,
    pub signature: DualSignature,
}

impl SignedCertManifest {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "3PonSSLSync-MANIFEST-v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.group_id,
            self.cert_key,
            self.source_node_id,
            self.primary_domain,
            self.sans.join(","),
            self.sha256,
            self.not_before,
            self.not_after,
            self.revision
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequestPayload {
    pub invite_id: String,
    pub invite_mac: String,
    pub node_name: String,
    pub role: String,
    pub endpoint: String,
    pub public_key: PublicKeyBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponsePayload {
    pub group_id: String,
    pub group_name: String,
    pub creator_node_id: String,
    pub group_public: PublicKeyBundle,
    pub peers: Vec<PeerWireInfo>,
    pub manifests: Vec<SignedCertManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipPayload {
    pub sender: PeerWireInfo,
    pub peers: Vec<PeerWireInfo>,
    pub manifests: Vec<SignedCertManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertPullRequest {
    pub cert_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertTransferPayload {
    pub manifest: SignedCertManifest,
    pub fullchain_pem: String,
    pub private_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertPushAck {
    pub status: String,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Core Mesh Operations
// ---------------------------------------------------------------------------

fn percent_encode_fragment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Encode invite into a VLESS-style `3ponsslsync://` share URI:
/// `3ponsslsync://<group_id>@<host>:<port>?token=<base64url>#<group_name>`
pub fn encode_invite_token(payload: &InviteTokenPayload) -> Result<String> {
    let json = serde_json::to_vec(payload)?;
    let b64 = B64URL.encode(json);
    let authority = payload
        .seed_endpoint
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let host_port = if authority.is_empty() {
        "127.0.0.1:8048"
    } else {
        authority
    };
    let remark = percent_encode_fragment(&payload.group_name);
    Ok(format!(
        "{INVITE_SCHEME}{}@{}?token={}#{}",
        payload.group_id, host_port, b64, remark
    ))
}

/// Decode a `3ponsslsync://` share URI (or legacy `3PON-INV1-` token).
/// If the user edited the `@host:port` inside the `3ponsslsync://` URI, honor that endpoint automatically.
pub fn decode_invite_token(raw: &str) -> Result<InviteTokenPayload> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(INVITE_SCHEME) {
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (auth_part, query_part) = without_frag
            .split_once('?')
            .ok_or_else(|| anyhow!("3ponsslsync:// 链接缺少 ?token= 参数"))?;

        let mut token_b64: Option<&str> = None;
        for pair in query_part.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" {
                    token_b64 = Some(v);
                    break;
                }
            }
        }
        let b64 = token_b64.ok_or_else(|| anyhow!("3ponsslsync:// 链接未找到 token 参数"))?;
        let bytes = B64URL
            .decode(b64)
            .context("3ponsslsync:// 链接 token 解码失败")?;
        let mut parsed: InviteTokenPayload =
            serde_json::from_slice(&bytes).context("3ponsslsync:// 链接内容解析失败")?;
        if parsed.version != 1 {
            return Err(anyhow!("不支持的共享组连接版本: {}", parsed.version));
        }

        // Honor host:port from `3ponsslsync://<group_id>@<host:port>` if present
        if let Some((_, host_port)) = auth_part.split_once('@') {
            let hp = host_port.trim().trim_end_matches('/');
            if !hp.is_empty() {
                parsed.seed_endpoint = if hp.starts_with("http://") || hp.starts_with("https://") {
                    hp.to_string()
                } else {
                    format!("http://{hp}")
                };
            }
        }
        return Ok(parsed);
    }

    if let Some(stripped) = trimmed.strip_prefix(INVITE_LEGACY_PREFIX) {
        let bytes = B64URL
            .decode(stripped)
            .context("邀请令牌 Base64 解码失败")?;
        let parsed: InviteTokenPayload =
            serde_json::from_slice(&bytes).context("邀请令牌 JSON 解析失败")?;
        if parsed.version != 1 {
            return Err(anyhow!("不支持的邀请令牌版本: {}", parsed.version));
        }
        return Ok(parsed);
    }

    Err(anyhow!(
        "连接格式无效（必须以 {INVITE_SCHEME} 开头）"
    ))
}

/// Create a new Share Group with its own fresh Dual-PQ keypair.
pub fn create_share_group(state: &AppState, name: &str) -> Result<ShareGroupRecord> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(anyhow!("共享组名称不能为空"));
    }

    let group_kp = KeyPairBundle::generate()?;
    let group_id = group_kp.public.derive_id("grp");
    let now = Utc::now().timestamp();
    let cfg = state.current_config();

    let rec = ShareGroupRecord {
        group_id: group_id.clone(),
        name: clean_name.to_string(),
        creator_node_id: state.identity.node_id.clone(),
        group_public: group_kp.public.clone(),
        group_keypair: Some(group_kp),
        is_owner: true,
        created_at: now,
    };
    state.store.insert_share_group(&rec)?;

    // Register self as peer in this group
    state.store.upsert_peer(&PeerRecord {
        group_id,
        node_id: state.identity.node_id.clone(),
        node_name: cfg.node_name,
        role: cfg.role.as_str().to_string(),
        endpoint: cfg.advertise_url,
        public_key: state.identity.keypair.public.clone(),
        last_seen_ms: Utc::now().timestamp_millis(),
        latency_ms: Some(0),
        status: "online".to_string(),
    })?;

    Ok(rec)
}

/// Build a `3ponsslsync://` universal share link for a group owned by this node.
/// Reuses existing active invite unless `rotate` is true, requiring zero user input.
pub fn get_or_create_group_share_link(
    state: &AppState,
    group_id: &str,
    rotate: bool,
) -> Result<(GroupInviteRecord, String)> {
    let group = state
        .store
        .get_share_group(group_id)?
        .ok_or_else(|| anyhow!("共享组不存在"))?;
    if !group.is_owner {
        return Err(anyhow!("仅共享组创建节点可生成共享组连接"));
    }

    if rotate {
        let _ = state.store.revoke_group_invites(group_id);
    }

    let invite = if let Some(existing) = state.store.get_latest_active_invite(group_id)? {
        existing
    } else {
        let now = Utc::now().timestamp();
        let inv = GroupInviteRecord {
            invite_id: format!("inv_{}", random_hex(6)),
            group_id: group.group_id.clone(),
            secret_hex: random_hex(32),
            expires_at: now + 10 * 365 * 86400, // 10-year universal link until rotated
            max_uses: 100_000,
            used_count: 0,
            created_at: now,
        };
        state.store.create_invite(&inv)?;
        inv
    };

    let cfg = state.current_config();
    let seed_endpoint = cfg.advertise_url.trim_end_matches('/').to_string();

    let payload = InviteTokenPayload {
        version: 1,
        group_id: group.group_id,
        group_name: group.name,
        creator_node_id: state.identity.node_id.clone(),
        creator_public: state.identity.keypair.public.clone(),
        group_public: group.group_public,
        seed_endpoint,
        invite_id: invite.invite_id.clone(),
        secret_hex: invite.secret_hex.clone(),
        expires_at: invite.expires_at,
    };

    let link = encode_invite_token(&payload)?;
    Ok((invite, link))
}

/// Generate a time-limited invite token for a group owned by this node.
pub fn generate_group_invite(
    state: &AppState,
    group_id: &str,
    ttl_hours: i64,
    max_uses: i64,
    override_endpoint: Option<String>,
) -> Result<(GroupInviteRecord, String)> {
    let group = state
        .store
        .get_share_group(group_id)?
        .ok_or_else(|| anyhow!("共享组不存在"))?;
    if !group.is_owner {
        return Err(anyhow!("仅共享组创建节点可生成邀请令牌"));
    }

    let now = Utc::now().timestamp();
    let ttl_secs = ttl_hours.clamp(1, 10 * 365 * 24) * 3600;
    let invite = GroupInviteRecord {
        invite_id: format!("inv_{}", random_hex(6)),
        group_id: group.group_id.clone(),
        secret_hex: random_hex(32),
        expires_at: now + ttl_secs,
        max_uses: max_uses.clamp(1, 100_000),
        used_count: 0,
        created_at: now,
    };
    state.store.create_invite(&invite)?;

    let cfg = state.current_config();
    let seed_endpoint = override_endpoint
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.advertise_url)
        .trim_end_matches('/')
        .to_string();

    let payload = InviteTokenPayload {
        version: 1,
        group_id: group.group_id,
        group_name: group.name,
        creator_node_id: state.identity.node_id.clone(),
        creator_public: state.identity.keypair.public.clone(),
        group_public: group.group_public,
        seed_endpoint,
        invite_id: invite.invite_id.clone(),
        secret_hex: invite.secret_hex.clone(),
        expires_at: invite.expires_at,
    };

    let token = encode_invite_token(&payload)?;
    Ok((invite, token))
}

/// Build all signed certificate manifests that this node can serve for a given Share Group.
pub fn build_group_manifests(state: &AppState, group_id: &str) -> Result<Vec<SignedCertManifest>> {
    let mut manifests = Vec::new();

    // 1. Locally published Master certs
    let published = state.store.list_published_certs(Some(group_id))?;
    for p in published {
        let mut m = SignedCertManifest {
            group_id: p.group_id.clone(),
            cert_key: format!("{}:{}", state.identity.node_id, p.local_cert_id),
            source_node_id: state.identity.node_id.clone(),
            primary_domain: p.primary_domain,
            sans: p.sans,
            issuer: p.issuer,
            sha256: p.sha256,
            not_before: p.not_before,
            not_after: p.not_after,
            revision: p.revision,
            updated_at: p.updated_at,
            signature: DualSignature {
                ed25519_sig: String::new(),
                ml_dsa_sig: String::new(),
            },
        };
        m.signature = state.identity.keypair.sign_dual(&m.canonical_bytes())?;
        manifests.push(m);
    }

    // 2. Previously verified remote manifests (Mesh gossip relay!)
    let remotes = state.store.list_remote_certs(Some(group_id))?;
    for r in remotes {
        if !manifests.iter().any(|m| m.cert_key == r.cert_key) {
            manifests.push(SignedCertManifest {
                group_id: r.group_id,
                cert_key: r.cert_key,
                source_node_id: r.source_node_id,
                primary_domain: r.primary_domain,
                sans: r.sans,
                issuer: r.issuer,
                sha256: r.sha256,
                not_before: r.not_before,
                not_after: r.not_after,
                revision: r.revision,
                updated_at: r.updated_at,
                signature: r.signature,
            });
        }
    }

    Ok(manifests)
}

fn self_peer_wire(state: &AppState) -> PeerWireInfo {
    let cfg = state.current_config();
    PeerWireInfo {
        node_id: state.identity.node_id.clone(),
        node_name: cfg.node_name,
        role: cfg.role.as_str().to_string(),
        endpoint: cfg.advertise_url,
        public_key: state.identity.keypair.public.clone(),
        last_seen_ms: Utc::now().timestamp_millis(),
    }
}

fn store_peers_wire(state: &AppState, group_id: &str) -> Result<Vec<PeerWireInfo>> {
    let mut list: Vec<PeerWireInfo> = state
        .store
        .list_peers(Some(group_id))?
        .into_iter()
        .map(|p| PeerWireInfo {
            node_id: p.node_id,
            node_name: p.node_name,
            role: p.role,
            endpoint: p.endpoint,
            public_key: p.public_key,
            last_seen_ms: p.last_seen_ms,
        })
        .collect();
    let me = self_peer_wire(state);
    if !list.iter().any(|p| p.node_id == me.node_id) {
        list.push(me);
    }
    Ok(list)
}

fn ingest_peers_and_manifests(
    state: &AppState,
    group_id: &str,
    peers: Vec<PeerWireInfo>,
    manifests: Vec<SignedCertManifest>,
) -> Result<()> {
    for p in peers {
        if p.public_key.derive_id("node") != p.node_id {
            warn!("skip peer with mismatched node_id: {}", p.node_id);
            continue;
        }
        state.store.upsert_peer(&PeerRecord {
            group_id: group_id.to_string(),
            node_id: p.node_id,
            node_name: p.node_name,
            role: p.role,
            endpoint: p.endpoint,
            public_key: p.public_key,
            last_seen_ms: p.last_seen_ms,
            latency_ms: None,
            status: "online".to_string(),
        })?;
    }

    for m in manifests {
        if m.group_id != group_id || m.source_node_id == state.identity.node_id {
            continue;
        }
        // Verify BOTH Ed25519 + ML-DSA-65 signatures against the source Master's known public key!
        if let Some(source_peer) = state.store.get_peer(group_id, &m.source_node_id)? {
            if source_peer
                .public_key
                .verify_dual_signature(&m.canonical_bytes(), &m.signature)
                .is_ok()
            {
                state.store.upsert_remote_cert(&RemoteCertRecord {
                    group_id: m.group_id,
                    cert_key: m.cert_key,
                    source_node_id: m.source_node_id,
                    primary_domain: m.primary_domain,
                    sans: m.sans,
                    issuer: m.issuer,
                    sha256: m.sha256,
                    not_before: m.not_before,
                    not_after: m.not_after,
                    revision: m.revision,
                    signature: m.signature,
                    updated_at: m.updated_at,
                })?;
            } else {
                warn!("rejected manifest {} with invalid dual signature", m.cert_key);
            }
        }
    }
    Ok(())
}

/// Server-side handler for `/mesh/v1/join`.
pub fn handle_mesh_join(state: &AppState, env: PqEnvelope) -> Result<PqEnvelope> {
    let group = state
        .store
        .get_share_group(&env.group_id)?
        .ok_or_else(|| anyhow!("unknown share group"))?;
    let group_kp = group
        .group_keypair
        .as_ref()
        .ok_or_else(|| anyhow!("this node is not a group owner"))?;

    let sender_pk = env
        .sender_public_key
        .as_ref()
        .ok_or_else(|| anyhow!("join envelope missing sender_public_key"))?;
    if sender_pk.derive_id("node") != env.sender_node_id {
        return Err(anyhow!("sender_node_id does not match sender_public_key"));
    }

    let req: JoinRequestPayload =
        open_envelope(&env, group_kp, sender_pk, Some(&state.replay_guard))?;
    if req.public_key != *sender_pk {
        return Err(anyhow!("inner public_key mismatch"));
    }

    let invite = state
        .store
        .get_invite(&req.invite_id)?
        .ok_or_else(|| anyhow!("invite not found"))?;
    if invite.group_id != group.group_id {
        return Err(anyhow!("invite belongs to a different group"));
    }
    if Utc::now().timestamp() > invite.expires_at {
        return Err(anyhow!("invite expired"));
    }
    if invite.used_count >= invite.max_uses {
        return Err(anyhow!("invite usage limit reached"));
    }
    verify_invite_mac(
        &invite.secret_hex,
        &group.group_id,
        &env.sender_node_id,
        &req.invite_mac,
    )?;

    state.store.consume_invite_use(&invite.invite_id)?;
    state.store.upsert_peer(&PeerRecord {
        group_id: group.group_id.clone(),
        node_id: env.sender_node_id.clone(),
        node_name: req.node_name.clone(),
        role: req.role.clone(),
        endpoint: req.endpoint.clone(),
        public_key: req.public_key.clone(),
        last_seen_ms: Utc::now().timestamp_millis(),
        latency_ms: None,
        status: "online".to_string(),
    })?;

    let _ = state.store.append_sync_log(
        "mesh",
        &group.group_id,
        "-",
        &env.sender_node_id,
        "success",
        &format!("节点 {} 加入共享组", req.node_name),
        0,
    );

    let resp = JoinResponsePayload {
        group_id: group.group_id.clone(),
        group_name: group.name,
        creator_node_id: group.creator_node_id,
        group_public: group.group_public,
        peers: store_peers_wire(state, &group.group_id)?,
        manifests: build_group_manifests(state, &group.group_id)?,
    };

    // Encrypt response directly to the joining client's own quantum-resistant public key!
    seal_envelope(
        &group.group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &env.sender_node_id,
        &req.public_key,
        &resp,
        false,
    )
}

/// Client-side operation: join a Share Group over plain HTTP using a dual-PQ sealed handshake.
pub async fn join_share_group_by_token(
    state: &Arc<AppState>,
    token: &str,
    endpoint_override: Option<String>,
) -> Result<ShareGroupRecord> {
    let inv = decode_invite_token(token)?;
    if Utc::now().timestamp() > inv.expires_at {
        return Err(anyhow!("该邀请令牌已过期"));
    }

    let seed = endpoint_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| inv.seed_endpoint.clone())
        .trim_end_matches('/')
        .to_string();

    let cfg = state.current_config();
    let invite_mac = compute_invite_mac(&inv.secret_hex, &inv.group_id, &state.identity.node_id)?;
    let req_payload = JoinRequestPayload {
        invite_id: inv.invite_id,
        invite_mac,
        node_name: cfg.node_name.clone(),
        role: cfg.role.as_str().to_string(),
        endpoint: cfg.advertise_url.clone(),
        public_key: state.identity.keypair.public.clone(),
    };

    // Seal join request to the Share Group's quantum-resistant public key
    let env = seal_envelope(
        &inv.group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &format!("group:{}", inv.group_id),
        &inv.group_public,
        &req_payload,
        true,
    )?;

    let url = format!("{seed}/mesh/v1/join");
    let http_resp = state
        .http
        .post(&url)
        .json(&env)
        .send()
        .await
        .with_context(|| format!("无法连接共享组节点 {url}"))?;

    if !http_resp.status().is_success() {
        let txt = http_resp.text().await.unwrap_or_default();
        return Err(anyhow!("入组被拒绝: {txt}"));
    }

    let resp_env: PqEnvelope = http_resp.json().await.context("解析入组加密响应失败")?;
    let join_resp: JoinResponsePayload = open_envelope(
        &resp_env,
        &state.identity.keypair,
        &inv.creator_public,
        Some(&state.replay_guard),
    )
    .context("入组响应双抗量子验签/解密失败")?;

    let group_rec = ShareGroupRecord {
        group_id: join_resp.group_id.clone(),
        name: join_resp.group_name,
        creator_node_id: join_resp.creator_node_id,
        group_public: join_resp.group_public,
        group_keypair: None,
        is_owner: false,
        created_at: Utc::now().timestamp(),
    };
    state.store.insert_share_group(&group_rec)?;

    // Ensure seed endpoint is recorded on creator peer
    let mut peers = join_resp.peers;
    for p in &mut peers {
        if p.node_id == inv.creator_node_id && p.endpoint.trim().is_empty() {
            p.endpoint = seed.clone();
        }
    }
    ingest_peers_and_manifests(state, &group_rec.group_id, peers, join_resp.manifests)?;

    let _ = state.store.append_sync_log(
        "mesh",
        &group_rec.group_id,
        "-",
        &inv.creator_node_id,
        "success",
        &format!("已加入共享组 {}", group_rec.name),
        0,
    );

    // Trigger immediate sync attempt if client role
    if cfg.role == NodeRole::Client && cfg.auto_sync {
        let _ = sync_all_remote_certs(state).await;
    }

    Ok(group_rec)
}

/// Server-side handler for `/mesh/v1/gossip`.
pub fn handle_mesh_gossip(state: &AppState, env: PqEnvelope) -> Result<PqEnvelope> {
    let sender_peer = state
        .store
        .get_peer(&env.group_id, &env.sender_node_id)?
        .ok_or_else(|| anyhow!("unknown peer in group"))?;

    let payload: GossipPayload = open_envelope(
        &env,
        &state.identity.keypair,
        &sender_peer.public_key,
        Some(&state.replay_guard),
    )?;

    let mut all_peers = payload.peers;
    all_peers.push(payload.sender);
    ingest_peers_and_manifests(state, &env.group_id, all_peers, payload.manifests)?;

    let resp = GossipPayload {
        sender: self_peer_wire(state),
        peers: store_peers_wire(state, &env.group_id)?,
        manifests: build_group_manifests(state, &env.group_id)?,
    };

    seal_envelope(
        &env.group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &sender_peer.node_id,
        &sender_peer.public_key,
        &resp,
        false,
    )
}

/// Server-side handler for `/mesh/v1/certs/pull` (Master serves encrypted cert material to a group member).
pub fn handle_mesh_cert_pull(state: &AppState, env: PqEnvelope) -> Result<PqEnvelope> {
    let sender_peer = state
        .store
        .get_peer(&env.group_id, &env.sender_node_id)?
        .ok_or_else(|| anyhow!("unauthorized peer"))?;

    let req: CertPullRequest = open_envelope(
        &env,
        &state.identity.keypair,
        &sender_peer.public_key,
        Some(&state.replay_guard),
    )?;

    let local_id = req
        .cert_key
        .strip_prefix(&format!("{}:", state.identity.node_id))
        .ok_or_else(|| anyhow!("cert {} is not hosted by this node", req.cert_key))?;

    // Confirm this certificate is explicitly published to this Share Group
    let published = state
        .store
        .list_published_certs(Some(&env.group_id))?
        .into_iter()
        .find(|c| c.local_cert_id == local_id)
        .ok_or_else(|| anyhow!("certificate not published to group {}", env.group_id))?;

    let material = state.read_local_material(local_id)?;
    let parsed = parse_pem_chain(&material.fullchain_pem)?;

    let mut manifest = SignedCertManifest {
        group_id: env.group_id.clone(),
        cert_key: req.cert_key,
        source_node_id: state.identity.node_id.clone(),
        primary_domain: parsed.primary_domain.clone(),
        sans: parsed.sans,
        issuer: parsed.issuer,
        sha256: parsed.sha256_fingerprint,
        not_before: parsed.not_before.timestamp(),
        not_after: parsed.not_after.timestamp(),
        revision: published.revision,
        updated_at: Utc::now().timestamp(),
        signature: DualSignature {
            ed25519_sig: String::new(),
            ml_dsa_sig: String::new(),
        },
    };
    manifest.signature = state.identity.keypair.sign_dual(&manifest.canonical_bytes())?;

    let transfer = CertTransferPayload {
        manifest,
        fullchain_pem: material.fullchain_pem,
        private_key_pem: material.private_key_pem,
    };

    let _ = state.store.append_sync_log(
        "serve",
        &env.group_id,
        &parsed.primary_domain,
        &sender_peer.node_id,
        "success",
        &format!("已抗量子加密下发至 {}", sender_peer.node_name),
        0,
    );

    // Encrypt private key + fullchain specifically to the requesting client's ML-KEM-768 + X25519 public key!
    seal_envelope(
        &env.group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &sender_peer.node_id,
        &sender_peer.public_key,
        &transfer,
        false,
    )
}

/// Server-side handler for `/mesh/v1/certs/push` (Client receives proactive push from Master).
pub fn handle_mesh_cert_push(state: &AppState, env: PqEnvelope) -> Result<PqEnvelope> {
    let sender_peer = state
        .store
        .get_peer(&env.group_id, &env.sender_node_id)?
        .ok_or_else(|| anyhow!("unknown peer"))?;

    let transfer: CertTransferPayload = open_envelope(
        &env,
        &state.identity.keypair,
        &sender_peer.public_key,
        Some(&state.replay_guard),
    )?;

    // Verify signed manifest against sender's dual public key
    sender_peer
        .public_key
        .verify_dual_signature(&transfer.manifest.canonical_bytes(), &transfer.manifest.signature)?;

    // Record manifest in remote_certs
    state.store.upsert_remote_cert(&RemoteCertRecord {
        group_id: transfer.manifest.group_id.clone(),
        cert_key: transfer.manifest.cert_key.clone(),
        source_node_id: transfer.manifest.source_node_id.clone(),
        primary_domain: transfer.manifest.primary_domain.clone(),
        sans: transfer.manifest.sans.clone(),
        issuer: transfer.manifest.issuer.clone(),
        sha256: transfer.manifest.sha256.clone(),
        not_before: transfer.manifest.not_before,
        not_after: transfer.manifest.not_after,
        revision: transfer.manifest.revision,
        signature: transfer.manifest.signature.clone(),
        updated_at: transfer.manifest.updated_at,
    })?;

    let cfg = state.current_config();
    let ack = if cfg.role == NodeRole::Client {
        if !cfg.auto_sync {
            CertPushAck {
                status: "auto_sync_disabled".into(),
                detail: "子机已关闭自动同步，仅更新清单".into(),
            }
        } else {
            match apply_received_transfer(state, &transfer) {
                Ok((status, detail)) => CertPushAck { status, detail },
                Err(e) => CertPushAck {
                    status: "error".into(),
                    detail: e.to_string(),
                },
            }
        }
    } else {
        CertPushAck {
            status: "manifest_only".into(),
            detail: "母机仅缓存清单，不覆写本地证书".into(),
        }
    };

    seal_envelope(
        &env.group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &sender_peer.node_id,
        &sender_peer.public_key,
        &ack,
        false,
    )
}

/// Core Client Safety Rule: match against an EXISTING local certificate before applying!
pub fn resolve_matching_local_cert(
    state: &AppState,
    group_id: &str,
    cert_key: &str,
    remote_primary: &str,
    remote_sans: &[String],
) -> Result<Option<(LocalCertSummary, bool)>> {
    let local_certs = state.list_local_certs()?;
    let bindings = state.store.list_bindings()?;

    // 1. Check explicit binding first (only valid if that local cert still exists!)
    if let Some(binding) = bindings
        .into_iter()
        .find(|b| b.group_id == group_id && b.cert_key == cert_key)
    {
        if let Some(found) = local_certs
            .iter()
            .find(|c| c.local_id == binding.local_cert_id)
        {
            return Ok(Some((found.clone(), binding.auto_sync)));
        }
    }

    // 2. Otherwise look for an existing local cert whose domain matches
    if let Some(found) = local_certs.into_iter().find(|c| {
        domains_match(&c.primary_domain, &c.sans, remote_primary, remote_sans)
    }) {
        return Ok(Some((found, true)));
    }

    Ok(None)
}

fn apply_received_transfer(state: &AppState, transfer: &CertTransferPayload) -> Result<(String, String)> {
    let started = Instant::now();
    let parsed = parse_pem_chain(&transfer.fullchain_pem)?;
    if parsed.sha256_fingerprint != transfer.manifest.sha256 {
        return Err(anyhow!("证书内容指纹与签名清单不匹配"));
    }

    let matched = resolve_matching_local_cert(
        state,
        &transfer.manifest.group_id,
        &transfer.manifest.cert_key,
        &parsed.primary_domain,
        &parsed.sans,
    )?;

    let Some((local_cert, _auto_sync)) = matched else {
        let msg = "未找到对应本地证书，已跳过同步（需先在 1Panel/DSM 创建对应证书）";
        let _ = state.store.append_sync_log(
            "pull",
            &transfer.manifest.group_id,
            &parsed.primary_domain,
            &transfer.manifest.source_node_id,
            "skipped",
            msg,
            started.elapsed().as_millis() as i64,
        );
        return Ok(("skipped_unmatched".to_string(), msg.to_string()));
    };

    // Strict change detection: compare BOTH certificate SHA-256 AND private key content!
    // If unchanged, do NOT write files and do NOT reload/restart Nginx or DSM services.
    if local_cert.sha256 == parsed.sha256_fingerprint {
        let same_key = state
            .read_local_material(&local_cert.local_id)
            .map(|m| m.private_key_pem.trim() == transfer.private_key_pem.trim())
            .unwrap_or(true);
        if same_key {
            let _ = state.store.upsert_binding(&CertBindingRecord {
                group_id: transfer.manifest.group_id.clone(),
                cert_key: transfer.manifest.cert_key.clone(),
                local_cert_id: local_cert.local_id.clone(),
                auto_sync: true,
                last_synced_sha256: Some(parsed.sha256_fingerprint),
                last_synced_at: None,
            });
            return Ok((
                "up_to_date".to_string(),
                "本地证书无变动，已跳过写入与服务重载".to_string(),
            ));
        }
    }

    let apply_note = state.apply_local_cert(
        &local_cert.local_id,
        &CertMaterial {
            fullchain_pem: transfer.fullchain_pem.clone(),
            private_key_pem: transfer.private_key_pem.clone(),
        },
    )?;

    state.store.upsert_binding(&CertBindingRecord {
        group_id: transfer.manifest.group_id.clone(),
        cert_key: transfer.manifest.cert_key.clone(),
        local_cert_id: local_cert.local_id.clone(),
        auto_sync: true,
        last_synced_sha256: Some(parsed.sha256_fingerprint),
        last_synced_at: Some(Utc::now().timestamp_millis()),
    })?;

    let _ = state.store.append_sync_log(
        "pull",
        &transfer.manifest.group_id,
        &parsed.primary_domain,
        &transfer.manifest.source_node_id,
        "success",
        &apply_note,
        started.elapsed().as_millis() as i64,
    );

    Ok(("synced".to_string(), apply_note))
}

/// Master: refresh published certs against local adapter and bump revision if renewed.
pub fn refresh_master_published_certs(state: &AppState) -> Result<Vec<(String, String)>> {
    let cfg = state.current_config();
    if cfg.role != NodeRole::Master {
        return Ok(Vec::new());
    }

    let local_certs = state.list_local_certs()?;
    let published = state.store.list_published_certs(None)?;
    let mut changed = Vec::new();

    for mut pub_cert in published {
        if let Some(local) = local_certs.iter().find(|c| c.local_id == pub_cert.local_cert_id) {
            if local.sha256 != pub_cert.sha256 {
                pub_cert.primary_domain = local.primary_domain.clone();
                pub_cert.sans = local.sans.clone();
                pub_cert.issuer = local.issuer.clone();
                pub_cert.sha256 = local.sha256.clone();
                pub_cert.not_before = local.not_before;
                pub_cert.not_after = local.not_after;
                pub_cert.revision += 1;
                pub_cert.updated_at = Utc::now().timestamp();
                state.store.upsert_published_cert(&pub_cert)?;
                changed.push((pub_cert.group_id.clone(), pub_cert.local_cert_id.clone()));
            }
        }
    }
    Ok(changed)
}

/// Master: proactively push a published certificate to all peers in its Share Group.
pub async fn push_cert_to_group(
    state: &Arc<AppState>,
    group_id: &str,
    local_cert_id: &str,
) -> Result<Vec<(String, String, String)>> {
    let published = state
        .store
        .list_published_certs(Some(group_id))?
        .into_iter()
        .find(|p| p.local_cert_id == local_cert_id)
        .ok_or_else(|| anyhow!("该证书尚未发布到共享组 {group_id}"))?;

    let material = state.read_local_material(local_cert_id)?;
    let parsed = parse_pem_chain(&material.fullchain_pem)?;
    let mut manifest = SignedCertManifest {
        group_id: group_id.to_string(),
        cert_key: format!("{}:{}", state.identity.node_id, local_cert_id),
        source_node_id: state.identity.node_id.clone(),
        primary_domain: parsed.primary_domain.clone(),
        sans: parsed.sans,
        issuer: parsed.issuer,
        sha256: parsed.sha256_fingerprint,
        not_before: parsed.not_before.timestamp(),
        not_after: parsed.not_after.timestamp(),
        revision: published.revision,
        updated_at: Utc::now().timestamp(),
        signature: DualSignature {
            ed25519_sig: String::new(),
            ml_dsa_sig: String::new(),
        },
    };
    manifest.signature = state.identity.keypair.sign_dual(&manifest.canonical_bytes())?;

    let transfer = CertTransferPayload {
        manifest,
        fullchain_pem: material.fullchain_pem,
        private_key_pem: material.private_key_pem,
    };

    let peers = state.store.list_peers(Some(group_id))?;
    let mut results = Vec::new();

    for peer in peers {
        if peer.node_id == state.identity.node_id || peer.endpoint.trim().is_empty() {
            continue;
        }
        let started = Instant::now();
        let env = seal_envelope(
            group_id,
            &state.identity.node_id,
            &state.identity.keypair,
            &peer.node_id,
            &peer.public_key,
            &transfer,
            false,
        )?;
        let url = format!("{}/mesh/v1/certs/push", peer.endpoint.trim_end_matches('/'));
        match state.http.post(&url).json(&env).send().await {
            Ok(resp) if resp.status().is_success() => {
                let latency = started.elapsed().as_millis() as i64;
                let _ = state
                    .store
                    .mark_peer_status(group_id, &peer.node_id, "online", Some(latency));
                if let Ok(resp_env) = resp.json::<PqEnvelope>().await {
                    match open_envelope::<CertPushAck>(
                        &resp_env,
                        &state.identity.keypair,
                        &peer.public_key,
                        Some(&state.replay_guard),
                    ) {
                        Ok(ack) => {
                            let _ = state.store.append_sync_log(
                                "push",
                                group_id,
                                &parsed.primary_domain,
                                &peer.node_id,
                                if ack.status == "error" { "error" } else { "success" },
                                &format!("{}: {}", ack.status, ack.detail),
                                latency,
                            );
                            results.push((peer.node_id, ack.status, ack.detail));
                        }
                        Err(e) => {
                            results.push((peer.node_id, "error".into(), e.to_string()));
                        }
                    }
                }
            }
            Ok(resp) => {
                let msg = format!("HTTP {}", resp.status());
                let _ = state
                    .store
                    .mark_peer_status(group_id, &peer.node_id, "offline", None);
                results.push((peer.node_id, "error".into(), msg));
            }
            Err(e) => {
                let _ = state
                    .store
                    .mark_peer_status(group_id, &peer.node_id, "offline", None);
                results.push((peer.node_id, "unreachable".into(), e.to_string()));
            }
        }
    }

    Ok(results)
}

/// Client: pull a specific remote certificate from its Master over HTTP+Dual-PQ and apply locally.
pub async fn pull_and_apply_remote_cert(
    state: &Arc<AppState>,
    group_id: &str,
    cert_key: &str,
) -> Result<(String, String)> {
    let remote = state
        .store
        .list_remote_certs(Some(group_id))?
        .into_iter()
        .find(|r| r.cert_key == cert_key)
        .ok_or_else(|| anyhow!("远端证书清单不存在"))?;

    // Strict pre-check BEFORE even pulling private key material!
    let matched = resolve_matching_local_cert(
        state,
        group_id,
        cert_key,
        &remote.primary_domain,
        &remote.sans,
    )?;
    let Some((local_cert, _)) = matched else {
        let msg = "未配置对应本地证书，已跳过拉取与同步";
        let _ = state.store.append_sync_log(
            "pull",
            group_id,
            &remote.primary_domain,
            &remote.source_node_id,
            "skipped",
            msg,
            0,
        );
        return Ok(("skipped_unmatched".into(), msg.into()));
    };

    if local_cert.sha256 == remote.sha256 {
        return Ok(("up_to_date".into(), "本地证书已是最新版本".into()));
    }

    let source_peer = state
        .store
        .get_peer(group_id, &remote.source_node_id)?
        .ok_or_else(|| anyhow!("找不到母机节点信息 {}", remote.source_node_id))?;
    if source_peer.endpoint.trim().is_empty() {
        return Err(anyhow!("母机未配置可达 HTTP 地址"));
    }

    let req = CertPullRequest {
        cert_key: cert_key.to_string(),
    };
    let env = seal_envelope(
        group_id,
        &state.identity.node_id,
        &state.identity.keypair,
        &source_peer.node_id,
        &source_peer.public_key,
        &req,
        false,
    )?;

    let started = Instant::now();
    let url = format!(
        "{}/mesh/v1/certs/pull",
        source_peer.endpoint.trim_end_matches('/')
    );
    let resp = state
        .http
        .post(&url)
        .json(&env)
        .send()
        .await
        .with_context(|| format!("连接母机 {url} 失败"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(anyhow!("母机拒绝拉取: {txt}"));
    }

    let latency = started.elapsed().as_millis() as i64;
    let _ = state
        .store
        .mark_peer_status(group_id, &source_peer.node_id, "online", Some(latency));

    let resp_env: PqEnvelope = resp.json().await.context("解析证书加密包失败")?;
    let transfer: CertTransferPayload = open_envelope(
        &resp_env,
        &state.identity.keypair,
        &source_peer.public_key,
        Some(&state.replay_guard),
    )
    .context("证书密文双抗量子解密或验签失败")?;

    apply_received_transfer(state, &transfer)
}

/// Run one gossip cycle across all Share Groups.
pub async fn run_gossip_round(state: &Arc<AppState>) -> Result<usize> {
    let groups = state.store.list_share_groups()?;
    let mut contacted = 0usize;

    for group in groups {
        let peers = state.store.list_peers(Some(&group.group_id))?;
        let manifests = build_group_manifests(state, &group.group_id)?;
        let peer_wires = store_peers_wire(state, &group.group_id)?;

        for peer in peers {
            if peer.node_id == state.identity.node_id || peer.endpoint.trim().is_empty() {
                continue;
            }
            let payload = GossipPayload {
                sender: self_peer_wire(state),
                peers: peer_wires.clone(),
                manifests: manifests.clone(),
            };
            let Ok(env) = seal_envelope(
                &group.group_id,
                &state.identity.node_id,
                &state.identity.keypair,
                &peer.node_id,
                &peer.public_key,
                &payload,
                false,
            ) else {
                continue;
            };

            let started = Instant::now();
            let url = format!("{}/mesh/v1/gossip", peer.endpoint.trim_end_matches('/'));
            match state.http.post(&url).json(&env).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let latency = started.elapsed().as_millis() as i64;
                    let _ = state.store.mark_peer_status(
                        &group.group_id,
                        &peer.node_id,
                        "online",
                        Some(latency),
                    );
                    if let Ok(resp_env) = resp.json::<PqEnvelope>().await {
                        if let Ok(remote_gossip) = open_envelope::<GossipPayload>(
                            &resp_env,
                            &state.identity.keypair,
                            &peer.public_key,
                            Some(&state.replay_guard),
                        ) {
                            let mut incoming_peers = remote_gossip.peers;
                            incoming_peers.push(remote_gossip.sender);
                            let _ = ingest_peers_and_manifests(
                                state,
                                &group.group_id,
                                incoming_peers,
                                remote_gossip.manifests,
                            );
                            contacted += 1;
                        }
                    }
                }
                _ => {
                    let _ = state
                        .store
                        .mark_peer_status(&group.group_id, &peer.node_id, "offline", None);
                }
            }
        }
    }

    Ok(contacted)
}

/// Client: inspect all discovered remote certs and sync any matched outdated certs.
pub async fn sync_all_remote_certs(state: &Arc<AppState>) -> Result<Vec<(String, String, String)>> {
    let cfg = state.current_config();
    if cfg.role != NodeRole::Client {
        return Ok(Vec::new());
    }

    let remotes = state.store.list_remote_certs(None)?;
    let mut outcomes = Vec::new();
    for r in remotes {
        match pull_and_apply_remote_cert(state, &r.group_id, &r.cert_key).await {
            Ok((status, detail)) => outcomes.push((r.primary_domain, status, detail)),
            Err(e) => {
                let _ = state.store.append_sync_log(
                    "pull",
                    &r.group_id,
                    &r.primary_domain,
                    &r.source_node_id,
                    "error",
                    &e.to_string(),
                    0,
                );
                outcomes.push((r.primary_domain, "error".into(), e.to_string()));
            }
        }
    }
    Ok(outcomes)
}

fn snapshot_master_watch_stamp(state: &AppState) -> Vec<(String, u64, u128)> {
    let cfg = state.current_config();
    let mut paths: Vec<std::path::PathBuf> = Vec::new();

    // Watch 1Panel v2 SQLite DB + WAL journal (updated immediately when 1Panel renews/edits a cert)
    let db_path = std::path::PathBuf::from(&cfg.onepanel.db_path);
    paths.push(db_path.clone());
    paths.push(std::path::PathBuf::from(format!("{}-wal", cfg.onepanel.db_path)));

    // Also watch mock_certs directory if running mock adapter
    let mock_dir = state.paths.data_dir.join("mock_certs");
    if mock_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&mock_dir) {
            for e in entries.flatten() {
                let fc = e.path().join("fullchain.pem");
                if fc.exists() {
                    paths.push(fc);
                }
            }
        }
    }

    let mut stamps = Vec::new();
    for p in paths {
        if let Ok(meta) = std::fs::metadata(&p) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            stamps.push((p.display().to_string(), meta.len(), mtime));
        }
    }
    stamps.sort_by(|a, b| a.0.cmp(&b.0));
    stamps
}

/// Spawn background tasks:
/// 1) Real-time Master certificate change watcher (2s stat poll on 1Panel agent.db / WAL -> immediate push!)
/// 2) Periodic Mesh Gossip & Client sync fallback loop.
pub fn spawn_background_engine(state: Arc<AppState>) {
    // 1. Real-time Master certificate watcher: pushes immediately on any certificate change
    let watch_state = state.clone();
    tokio::spawn(async move {
        let mut last_stamp = snapshot_master_watch_stamp(&watch_state);
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let cfg = watch_state.current_config();
            if cfg.role != NodeRole::Master {
                continue;
            }
            let current_stamp = snapshot_master_watch_stamp(&watch_state);
            if current_stamp != last_stamp {
                // Short debounce so 1Panel finishes writing both DB transaction and WAL
                tokio::time::sleep(Duration::from_millis(800)).await;
                last_stamp = snapshot_master_watch_stamp(&watch_state);
                if let Ok(changed) = refresh_master_published_certs(&watch_state) {
                    if !changed.is_empty() {
                        for (group_id, local_id) in changed {
                            info!(
                                "master cert changed ({local_id}), immediately pushing to group {group_id}"
                            );
                            let _ = push_cert_to_group(&watch_state, &group_id, &local_id).await;
                        }
                        let _ = run_gossip_round(&watch_state).await;
                    }
                }
            }
        }
    });

    // 2. Periodic Gossip + Client auto-sync fallback loop
    tokio::spawn(async move {
        loop {
            let cfg = state.current_config();
            let interval_secs = cfg.sync_interval_secs.clamp(10, 3600);
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;

            // Master safety fallback check (in case filesystem timestamps were preserved)
            if cfg.role == NodeRole::Master {
                if let Ok(changed) = refresh_master_published_certs(&state) {
                    for (group_id, local_id) in changed {
                        info!("master cert renewed ({local_id}), pushing to group {group_id}");
                        let _ = push_cert_to_group(&state, &group_id, &local_id).await;
                    }
                }
            }

            // Mesh gossip round
            let _ = run_gossip_round(&state).await;

            // Client auto-syncs matched certificates
            if cfg.role == NodeRole::Client && cfg.auto_sync {
                let _ = sync_all_remote_certs(&state).await;
            }
        }
    });
}
