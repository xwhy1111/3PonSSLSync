use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{DualSignature, KeyPairBundle, PublicKeyBundle};

pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub node_id: String,
    pub keypair: KeyPairBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAccount {
    pub username: String,
    pub password_hash: String,
    pub totp_secret: String,
    pub totp_enabled: bool,
    pub last_totp_step: Option<u64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareGroupRecord {
    pub group_id: String,
    pub name: String,
    pub creator_node_id: String,
    pub group_public: PublicKeyBundle,
    /// Present only on the group creator / authority nodes
    #[serde(skip_serializing)]
    pub group_keypair: Option<KeyPairBundle>,
    pub is_owner: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInviteRecord {
    pub invite_id: String,
    pub group_id: String,
    pub secret_hex: String,
    pub expires_at: i64,
    pub max_uses: i64,
    pub used_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub group_id: String,
    pub node_id: String,
    pub node_name: String,
    pub role: String,
    pub endpoint: String,
    pub public_key: PublicKeyBundle,
    pub last_seen_ms: i64,
    pub latency_ms: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedCertRecord {
    pub group_id: String,
    pub local_cert_id: String,
    pub primary_domain: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub sha256: String,
    pub not_before: i64,
    pub not_after: i64,
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCertRecord {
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
    pub signature: DualSignature,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertBindingRecord {
    pub group_id: String,
    pub cert_key: String,
    pub local_cert_id: String,
    pub auto_sync: bool,
    pub last_synced_sha256: Option<String>,
    pub last_synced_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncLogRecord {
    pub id: i64,
    pub timestamp_ms: i64,
    pub direction: String,
    pub group_id: String,
    pub domain: String,
    pub peer_node_id: String,
    pub status: String,
    pub detail: String,
    pub duration_ms: i64,
}

fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite store {:?}", path))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS node_identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                node_id TEXT NOT NULL,
                keypair_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_account (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL DEFAULT '',
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                last_totp_step INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS share_groups (
                group_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                creator_node_id TEXT NOT NULL,
                group_public_json TEXT NOT NULL,
                group_keypair_json TEXT,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS group_invites (
                invite_id TEXT PRIMARY KEY,
                group_id TEXT NOT NULL,
                secret_hex TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                max_uses INTEGER NOT NULL,
                used_count INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (group_id) REFERENCES share_groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS mesh_peers (
                group_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL,
                role TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                public_key_json TEXT NOT NULL,
                last_seen_ms INTEGER NOT NULL,
                latency_ms INTEGER,
                status TEXT NOT NULL,
                PRIMARY KEY (group_id, node_id),
                FOREIGN KEY (group_id) REFERENCES share_groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS published_certs (
                group_id TEXT NOT NULL,
                local_cert_id TEXT NOT NULL,
                primary_domain TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                issuer TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                not_before INTEGER NOT NULL,
                not_after INTEGER NOT NULL,
                revision INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, local_cert_id),
                FOREIGN KEY (group_id) REFERENCES share_groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS remote_certs (
                group_id TEXT NOT NULL,
                cert_key TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                primary_domain TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                issuer TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                not_before INTEGER NOT NULL,
                not_after INTEGER NOT NULL,
                revision INTEGER NOT NULL,
                signature_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, cert_key),
                FOREIGN KEY (group_id) REFERENCES share_groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cert_bindings (
                group_id TEXT NOT NULL,
                cert_key TEXT NOT NULL,
                local_cert_id TEXT NOT NULL,
                auto_sync INTEGER NOT NULL DEFAULT 1,
                last_synced_sha256 TEXT,
                last_synced_at INTEGER,
                PRIMARY KEY (group_id, cert_key),
                FOREIGN KEY (group_id) REFERENCES share_groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS sync_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                direction TEXT NOT NULL,
                group_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                peer_node_id TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL,
                duration_ms INTEGER NOT NULL
            );
            "#,
        )?;
        // Idempotent migration for existing store.db created before totp_enabled was added
        let _ = conn.execute(
            "ALTER TABLE admin_account ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(())
    }

    // --- Node Identity ---

    pub fn load_or_create_identity(&self) -> Result<NodeIdentity> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT node_id, keypair_json FROM node_identity WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((node_id, kp_json)) = existing {
            let keypair: KeyPairBundle = serde_json::from_str(&kp_json)?;
            return Ok(NodeIdentity { node_id, keypair });
        }

        let keypair = KeyPairBundle::generate()?;
        let node_id = keypair.public.derive_id("node");
        let kp_json = serde_json::to_string(&keypair)?;
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO node_identity (id, node_id, keypair_json, created_at) VALUES (1, ?1, ?2, ?3)",
            params![node_id, kp_json, now],
        )?;
        Ok(NodeIdentity { node_id, keypair })
    }

    // --- Admin Auth & Sessions ---

    pub fn get_admin_account(&self) -> Result<Option<AdminAccount>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.query_row(
            "SELECT username, password_hash, totp_secret, totp_enabled, last_totp_step, created_at FROM admin_account WHERE id = 1",
            [],
            |r| {
                let totp_enabled_int: i64 = r.get(3)?;
                let last_step: Option<i64> = r.get(4)?;
                Ok(AdminAccount {
                    username: r.get(0)?,
                    password_hash: r.get(1)?,
                    totp_secret: r.get(2)?,
                    totp_enabled: totp_enabled_int != 0,
                    last_totp_step: last_step.map(|v| v as u64),
                    created_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn save_admin_account(&self, acct: &AdminAccount) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO admin_account (id, username, password_hash, totp_secret, totp_enabled, last_totp_step, created_at)
            VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(id) DO UPDATE SET
                username = excluded.username,
                password_hash = excluded.password_hash,
                totp_secret = excluded.totp_secret,
                totp_enabled = excluded.totp_enabled,
                last_totp_step = excluded.last_totp_step
            "#,
            params![
                acct.username,
                acct.password_hash,
                acct.totp_secret,
                if acct.totp_enabled { 1 } else { 0 },
                acct.last_totp_step.map(|v| v as i64),
                acct.created_at
            ],
        )?;
        Ok(())
    }

    pub fn update_admin_totp_step(&self, step: u64) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "UPDATE admin_account SET last_totp_step = ?1 WHERE id = 1",
            params![step as i64],
        )?;
        Ok(())
    }

    pub fn create_session(&self, raw_token: &str, username: &str, expires_at: i64) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let now = Utc::now().timestamp();
        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now])?;
        conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![sha256_hex(raw_token), username, expires_at, now],
        )?;
        Ok(())
    }

    pub fn validate_session(&self, raw_token: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let now = Utc::now().timestamp();
        conn.query_row(
            "SELECT username FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
            params![sha256_hex(raw_token), now],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn revoke_session(&self, raw_token: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![sha256_hex(raw_token)],
        )?;
        Ok(())
    }

    pub fn revoke_all_sessions(&self) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute("DELETE FROM sessions", [])?;
        Ok(())
    }

    // --- Share Groups ---

    pub fn insert_share_group(&self, group: &ShareGroupRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let pk_json = serde_json::to_string(&group.group_public)?;
        let kp_json = group
            .group_keypair
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        conn.execute(
            r#"
            INSERT INTO share_groups (group_id, name, creator_node_id, group_public_json, group_keypair_json, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(group_id) DO UPDATE SET
                name = excluded.name,
                group_public_json = excluded.group_public_json
            "#,
            params![
                group.group_id,
                group.name,
                group.creator_node_id,
                pk_json,
                kp_json,
                group.created_at
            ],
        )?;
        Ok(())
    }

    pub fn list_share_groups(&self) -> Result<Vec<ShareGroupRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT group_id, name, creator_node_id, group_public_json, group_keypair_json, created_at FROM share_groups ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let pk_json: String = r.get(3)?;
            let kp_json: Option<String> = r.get(4)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                pk_json,
                kp_json,
                r.get::<_, i64>(5)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (group_id, name, creator_node_id, pk_json, kp_json, created_at) = row?;
            let group_public: PublicKeyBundle = serde_json::from_str(&pk_json)?;
            let group_keypair: Option<KeyPairBundle> = kp_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            let is_owner = group_keypair.is_some();
            out.push(ShareGroupRecord {
                group_id,
                name,
                creator_node_id,
                group_public,
                group_keypair,
                is_owner,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn get_share_group(&self, group_id: &str) -> Result<Option<ShareGroupRecord>> {
        let all = self.list_share_groups()?;
        Ok(all.into_iter().find(|g| g.group_id == group_id))
    }

    pub fn delete_share_group(&self, group_id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute("DELETE FROM share_groups WHERE group_id = ?1", params![group_id])?;
        Ok(())
    }

    // --- Invites ---

    pub fn create_invite(&self, invite: &GroupInviteRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO group_invites (invite_id, group_id, secret_hex, expires_at, max_uses, used_count, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                invite.invite_id,
                invite.group_id,
                invite.secret_hex,
                invite.expires_at,
                invite.max_uses,
                invite.used_count,
                invite.created_at
            ],
        )?;
        Ok(())
    }

    pub fn get_invite(&self, invite_id: &str) -> Result<Option<GroupInviteRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.query_row(
            "SELECT invite_id, group_id, secret_hex, expires_at, max_uses, used_count, created_at FROM group_invites WHERE invite_id = ?1",
            params![invite_id],
            |r| {
                Ok(GroupInviteRecord {
                    invite_id: r.get(0)?,
                    group_id: r.get(1)?,
                    secret_hex: r.get(2)?,
                    expires_at: r.get(3)?,
                    max_uses: r.get(4)?,
                    used_count: r.get(5)?,
                    created_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_latest_active_invite(&self, group_id: &str) -> Result<Option<GroupInviteRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let now = Utc::now().timestamp();
        conn.query_row(
            "SELECT invite_id, group_id, secret_hex, expires_at, max_uses, used_count, created_at FROM group_invites WHERE group_id = ?1 AND expires_at > ?2 AND used_count < max_uses ORDER BY created_at DESC LIMIT 1",
            params![group_id, now],
            |r| {
                Ok(GroupInviteRecord {
                    invite_id: r.get(0)?,
                    group_id: r.get(1)?,
                    secret_hex: r.get(2)?,
                    expires_at: r.get(3)?,
                    max_uses: r.get(4)?,
                    used_count: r.get(5)?,
                    created_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn revoke_group_invites(&self, group_id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute("DELETE FROM group_invites WHERE group_id = ?1", params![group_id])?;
        Ok(())
    }

    pub fn consume_invite_use(&self, invite_id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "UPDATE group_invites SET used_count = used_count + 1 WHERE invite_id = ?1",
            params![invite_id],
        )?;
        Ok(())
    }

    // --- Mesh Peers ---

    pub fn upsert_peer(&self, peer: &PeerRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let pk_json = serde_json::to_string(&peer.public_key)?;
        conn.execute(
            r#"
            INSERT INTO mesh_peers (group_id, node_id, node_name, role, endpoint, public_key_json, last_seen_ms, latency_ms, status)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(group_id, node_id) DO UPDATE SET
                node_name = excluded.node_name,
                role = excluded.role,
                endpoint = CASE WHEN excluded.endpoint != '' THEN excluded.endpoint ELSE mesh_peers.endpoint END,
                public_key_json = excluded.public_key_json,
                last_seen_ms = MAX(mesh_peers.last_seen_ms, excluded.last_seen_ms),
                latency_ms = COALESCE(excluded.latency_ms, mesh_peers.latency_ms),
                status = excluded.status
            "#,
            params![
                peer.group_id,
                peer.node_id,
                peer.node_name,
                peer.role,
                peer.endpoint,
                pk_json,
                peer.last_seen_ms,
                peer.latency_ms,
                peer.status
            ],
        )?;
        Ok(())
    }

    pub fn list_peers(&self, group_id: Option<&str>) -> Result<Vec<PeerRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut out = Vec::new();
        let sql = if group_id.is_some() {
            "SELECT group_id, node_id, node_name, role, endpoint, public_key_json, last_seen_ms, latency_ms, status FROM mesh_peers WHERE group_id = ?1 ORDER BY role DESC, node_name ASC"
        } else {
            "SELECT group_id, node_id, node_name, role, endpoint, public_key_json, last_seen_ms, latency_ms, status FROM mesh_peers ORDER BY last_seen_ms DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, String>(8)?,
            ))
        };

        let rows: Vec<_> = if let Some(gid) = group_id {
            stmt.query_map(params![gid], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };

        for (gid, nid, nname, role, endpoint, pk_json, last_seen_ms, latency_ms, status) in rows {
            let public_key: PublicKeyBundle = serde_json::from_str(&pk_json)?;
            out.push(PeerRecord {
                group_id: gid,
                node_id: nid,
                node_name: nname,
                role,
                endpoint,
                public_key,
                last_seen_ms,
                latency_ms,
                status,
            });
        }
        Ok(out)
    }

    pub fn get_peer(&self, group_id: &str, node_id: &str) -> Result<Option<PeerRecord>> {
        let peers = self.list_peers(Some(group_id))?;
        Ok(peers.into_iter().find(|p| p.node_id == node_id))
    }

    pub fn remove_peer(&self, group_id: &str, node_id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "DELETE FROM mesh_peers WHERE group_id = ?1 AND node_id = ?2",
            params![group_id, node_id],
        )?;
        Ok(())
    }

    pub fn mark_peer_status(&self, group_id: &str, node_id: &str, status: &str, latency_ms: Option<i64>) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "UPDATE mesh_peers SET status = ?1, latency_ms = COALESCE(?2, latency_ms), last_seen_ms = CASE WHEN ?1 = 'online' THEN ?3 ELSE last_seen_ms END WHERE group_id = ?4 AND node_id = ?5",
            params![status, latency_ms, now, group_id, node_id],
        )?;
        Ok(())
    }

    // --- Published Certs (Master) ---

    pub fn upsert_published_cert(&self, rec: &PublishedCertRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let sans_json = serde_json::to_string(&rec.sans)?;
        // Enforce 1 Share Group <-> 1 Certificate rule: replace any other cert bound to this group
        conn.execute(
            "DELETE FROM published_certs WHERE group_id = ?1 AND local_cert_id != ?2",
            params![rec.group_id, rec.local_cert_id],
        )?;
        conn.execute(
            r#"
            INSERT INTO published_certs (group_id, local_cert_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(group_id, local_cert_id) DO UPDATE SET
                primary_domain = excluded.primary_domain,
                sans_json = excluded.sans_json,
                issuer = excluded.issuer,
                sha256 = excluded.sha256,
                not_before = excluded.not_before,
                not_after = excluded.not_after,
                revision = excluded.revision,
                updated_at = excluded.updated_at
            "#,
            params![
                rec.group_id,
                rec.local_cert_id,
                rec.primary_domain,
                sans_json,
                rec.issuer,
                rec.sha256,
                rec.not_before,
                rec.not_after,
                rec.revision,
                rec.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_published_cert(&self, group_id: &str, local_cert_id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "DELETE FROM published_certs WHERE group_id = ?1 AND local_cert_id = ?2",
            params![group_id, local_cert_id],
        )?;
        Ok(())
    }

    pub fn list_published_certs(&self, group_id: Option<&str>) -> Result<Vec<PublishedCertRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let sql = if group_id.is_some() {
            "SELECT group_id, local_cert_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, updated_at FROM published_certs WHERE group_id = ?1 ORDER BY primary_domain ASC"
        } else {
            "SELECT group_id, local_cert_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, updated_at FROM published_certs ORDER BY primary_domain ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
            ))
        };
        let rows: Vec<_> = if let Some(gid) = group_id {
            stmt.query_map(params![gid], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };

        let mut out = Vec::new();
        for (gid, lid, pd, sans_json, issuer, sha256, nb, na, rev, upd) in rows {
            out.push(PublishedCertRecord {
                group_id: gid,
                local_cert_id: lid,
                primary_domain: pd,
                sans: serde_json::from_str(&sans_json)?,
                issuer,
                sha256,
                not_before: nb,
                not_after: na,
                revision: rev,
                updated_at: upd,
            });
        }
        Ok(out)
    }

    // --- Remote Certs (Received via Mesh Gossip) ---

    pub fn upsert_remote_cert(&self, rec: &RemoteCertRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let sans_json = serde_json::to_string(&rec.sans)?;
        let sig_json = serde_json::to_string(&rec.signature)?;
        // Enforce 1 Share Group <-> 1 Certificate rule on received remote manifests as well
        conn.execute(
            "DELETE FROM remote_certs WHERE group_id = ?1 AND cert_key != ?2",
            params![rec.group_id, rec.cert_key],
        )?;
        conn.execute(
            r#"
            INSERT INTO remote_certs (group_id, cert_key, source_node_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, signature_json, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(group_id, cert_key) DO UPDATE SET
                source_node_id = excluded.source_node_id,
                primary_domain = excluded.primary_domain,
                sans_json = excluded.sans_json,
                issuer = excluded.issuer,
                sha256 = excluded.sha256,
                not_before = excluded.not_before,
                not_after = excluded.not_after,
                revision = excluded.revision,
                signature_json = excluded.signature_json,
                updated_at = excluded.updated_at
            WHERE excluded.revision >= remote_certs.revision
            "#,
            params![
                rec.group_id,
                rec.cert_key,
                rec.source_node_id,
                rec.primary_domain,
                sans_json,
                rec.issuer,
                rec.sha256,
                rec.not_before,
                rec.not_after,
                rec.revision,
                sig_json,
                rec.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn list_remote_certs(&self, group_id: Option<&str>) -> Result<Vec<RemoteCertRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let sql = if group_id.is_some() {
            "SELECT group_id, cert_key, source_node_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, signature_json, updated_at FROM remote_certs WHERE group_id = ?1 ORDER BY primary_domain ASC"
        } else {
            "SELECT group_id, cert_key, source_node_id, primary_domain, sans_json, issuer, sha256, not_before, not_after, revision, signature_json, updated_at FROM remote_certs ORDER BY primary_domain ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, i64>(11)?,
            ))
        };
        let rows: Vec<_> = if let Some(gid) = group_id {
            stmt.query_map(params![gid], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], mapper)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };

        let mut out = Vec::new();
        for (gid, ck, src, pd, sans_json, issuer, sha256, nb, na, rev, sig_json, upd) in rows {
            out.push(RemoteCertRecord {
                group_id: gid,
                cert_key: ck,
                source_node_id: src,
                primary_domain: pd,
                sans: serde_json::from_str(&sans_json)?,
                issuer,
                sha256,
                not_before: nb,
                not_after: na,
                revision: rev,
                signature: serde_json::from_str(&sig_json)?,
                updated_at: upd,
            });
        }
        Ok(out)
    }

    // --- Client Local Cert Bindings ---

    pub fn upsert_binding(&self, rec: &CertBindingRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO cert_bindings (group_id, cert_key, local_cert_id, auto_sync, last_synced_sha256, last_synced_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(group_id, cert_key) DO UPDATE SET
                local_cert_id = excluded.local_cert_id,
                auto_sync = excluded.auto_sync,
                last_synced_sha256 = COALESCE(excluded.last_synced_sha256, cert_bindings.last_synced_sha256),
                last_synced_at = COALESCE(excluded.last_synced_at, cert_bindings.last_synced_at)
            "#,
            params![
                rec.group_id,
                rec.cert_key,
                rec.local_cert_id,
                if rec.auto_sync { 1 } else { 0 },
                rec.last_synced_sha256,
                rec.last_synced_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_binding(&self, group_id: &str, cert_key: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        conn.execute(
            "DELETE FROM cert_bindings WHERE group_id = ?1 AND cert_key = ?2",
            params![group_id, cert_key],
        )?;
        Ok(())
    }

    pub fn list_bindings(&self) -> Result<Vec<CertBindingRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT group_id, cert_key, local_cert_id, auto_sync, last_synced_sha256, last_synced_at FROM cert_bindings",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CertBindingRecord {
                group_id: r.get(0)?,
                cert_key: r.get(1)?,
                local_cert_id: r.get(2)?,
                auto_sync: r.get::<_, i64>(3)? != 0,
                last_synced_sha256: r.get(4)?,
                last_synced_at: r.get(5)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    // --- Sync Logs ---

    pub fn append_sync_log(
        &self,
        direction: &str,
        group_id: &str,
        domain: &str,
        peer_node_id: &str,
        status: &str,
        detail: &str,
        duration_ms: i64,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let now = Utc::now().timestamp_millis();
        conn.execute(
            r#"
            INSERT INTO sync_logs (timestamp_ms, direction, group_id, domain, peer_node_id, status, detail, duration_ms)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![now, direction, group_id, domain, peer_node_id, status, detail, duration_ms],
        )?;
        // Retain latest 500 log rows cleanly
        conn.execute(
            "DELETE FROM sync_logs WHERE id NOT IN (SELECT id FROM sync_logs ORDER BY id DESC LIMIT 500)",
            [],
        )?;
        Ok(())
    }

    pub fn list_sync_logs(&self, limit: usize) -> Result<Vec<SyncLogRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, direction, group_id, domain, peer_node_id, status, detail, duration_ms FROM sync_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(SyncLogRecord {
                id: r.get(0)?,
                timestamp_ms: r.get(1)?,
                direction: r.get(2)?,
                group_id: r.get(3)?,
                domain: r.get(4)?,
                peer_node_id: r.get(5)?,
                status: r.get(6)?,
                detail: r.get(7)?,
                duration_ms: r.get(8)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }
}
