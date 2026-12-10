use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::header::{COOKIE, HOST, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{
    build_totp_setup, generate_totp_secret, hash_password, verify_password, verify_totp_code,
    SESSION_TTL_SECS,
};
use crate::config::{AppConfig, NodeRole};
use crate::crypto::{random_hex, PqEnvelope};
use crate::mesh::{
    create_share_group, get_or_create_group_share_link, handle_mesh_cert_pull,
    handle_mesh_cert_push, handle_mesh_gossip, handle_mesh_join, join_share_group_by_token,
    pull_and_apply_remote_cert, push_cert_to_group, refresh_master_published_certs,
    resolve_matching_local_cert, run_gossip_round, sync_all_remote_certs, AppState,
};
use crate::store::{AdminAccount, CertBindingRecord, PublishedCertRecord};

const SESSION_COOKIE_NAME: &str = "pon_session";

#[derive(RustEmbed)]
#[folder = "web/dist"]
struct WebAssets;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Mesh PQ-encrypted HTTP endpoints (authenticated strictly by Dual-PQ envelopes)
        .route("/mesh/v1/join", post(mesh_join))
        .route("/mesh/v1/gossip", post(mesh_gossip))
        .route("/mesh/v1/certs/pull", post(mesh_cert_pull))
        .route("/mesh/v1/certs/push", post(mesh_cert_push))
        // Auth endpoints (public)
        .route("/api/v1/auth/status", get(auth_status))
        .route("/api/v1/auth/setup/init", post(auth_setup_init))
        .route("/api/v1/auth/setup/complete", post(auth_setup_complete))
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/auth/logout", post(auth_logout))
        // Authenticated Admin Console API
        .route("/api/v1/overview", get(api_overview))
        .route("/api/v1/certs", get(api_certs_list))
        .route("/api/v1/certs/{cert_id}", get(api_cert_detail))
        .route("/api/v1/certs/publish", post(api_cert_publish))
        .route("/api/v1/certs/unpublish", post(api_cert_unpublish))
        .route("/api/v1/certs/push", post(api_cert_push))
        .route("/api/v1/certs/bind", post(api_cert_bind))
        .route("/api/v1/certs/sync", post(api_cert_sync))
        .route("/api/v1/certs/sync-all", post(api_cert_sync_all))
        .route("/api/v1/groups", get(api_groups_list).post(api_groups_create))
        .route("/api/v1/groups/join", post(api_groups_join))
        .route("/api/v1/groups/{group_id}", delete(api_groups_delete))
        .route("/api/v1/groups/{group_id}/invite", post(api_groups_invite))
        .route("/api/v1/groups/{group_id}/peers/{node_id}", delete(api_groups_remove_peer))
        .route("/api/v1/mesh/gossip", post(api_mesh_gossip_now))
        .route("/api/v1/logs", get(api_logs_list))
        .route("/api/v1/settings", get(api_settings_get).put(api_settings_put))
        .route("/api/v1/security/password", post(api_security_password))
        .route("/api/v1/security/totp/init", post(api_security_totp_init))
        .route("/api/v1/security/totp/confirm", post(api_security_totp_confirm))
        .route("/api/v1/security/totp/disable", post(api_security_totp_disable))
        .route("/api/v1/security/revoke-sessions", post(api_security_revoke_sessions))
        // Embedded Vue 3 SPA fallback
        .fallback(serve_spa)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_listen_domain,
        ))
        .with_state(state)
}

/// Normalize a host string (strip scheme, path, trailing dot, and optional :port).
pub fn normalize_host(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    }
    if let Some((before_slash, _)) = s.split_once('/') {
        s = before_slash.to_string();
    }
    // Handle bracketed IPv6 like [::1]:8048
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            return s[..=end].to_string();
        }
    }
    // Strip :port for hostname / IPv4
    if let Some((host_only, _)) = s.rsplit_once(':') {
        s = host_only.to_string();
    }
    s.trim_end_matches('.').to_string()
}

/// Check whether an incoming HTTP `Host` header is permitted by `listen_domain`.
pub fn is_host_allowed(listen_domain_cfg: &str, host_header: Option<&str>) -> bool {
    let allowed: Vec<String> = listen_domain_cfg
        .split([',', ';', '\n', ' '])
        .map(normalize_host)
        .filter(|h| !h.is_empty())
        .collect();
    if allowed.is_empty() {
        return true;
    }
    let Some(raw_host) = host_header else {
        return false;
    };
    let req_host = normalize_host(raw_host);
    if req_host.is_empty() {
        return false;
    }
    allowed.iter().any(|a| a == &req_host)
}

async fn enforce_listen_domain(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let listen_domain = state.current_config().listen_domain;
    if !listen_domain.trim().is_empty() {
        let host_hdr = req.headers().get(HOST).and_then(|v| v.to_str().ok());
        if !is_host_allowed(&listen_domain, host_hdr) {
            return (StatusCode::FORBIDDEN, "Forbidden: Host not allowed").into_response();
        }
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, msg: impl ToString) -> Response {
    (status, Json(json!({ "error": msg.to_string() }))).into_response()
}

fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            return Some(tok.trim().to_string());
        }
    }
    let cookie_hdr = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            return Some(val.to_string());
        }
    }
    None
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let Some(token) = extract_session_token(headers) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "未登录"));
    };
    match state.store.validate_session(&token) {
        Ok(Some(user)) => Ok(user),
        _ => Err(api_error(StatusCode::UNAUTHORIZED, "会话已失效，请重新登录")),
    }
}

fn session_cookie_header(token: &str, max_age: i64) -> HeaderValue {
    let val = format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    );
    HeaderValue::from_str(&val).unwrap()
}

// ---------------------------------------------------------------------------
// Embedded Vue 3 SPA
// ---------------------------------------------------------------------------

async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(content) = WebAssets::get(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return (
            [(axum::http::header::CONTENT_TYPE, mime.as_ref())],
            content.data.into_owned(),
        )
            .into_response();
    }

    // SPA history fallback for client-side routes
    if !path.starts_with("api/") && !path.starts_with("mesh/") {
        if let Some(index) = WebAssets::get("index.html") {
            return (
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                index.data.into_owned(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

// ---------------------------------------------------------------------------
// Mesh PQ-Encrypted HTTP Endpoints
// ---------------------------------------------------------------------------

async fn mesh_join(State(state): State<Arc<AppState>>, Json(env): Json<PqEnvelope>) -> Response {
    match handle_mesh_join(&state, env) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => api_error(StatusCode::FORBIDDEN, e),
    }
}

async fn mesh_gossip(State(state): State<Arc<AppState>>, Json(env): Json<PqEnvelope>) -> Response {
    match handle_mesh_gossip(&state, env) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => api_error(StatusCode::FORBIDDEN, e),
    }
}

async fn mesh_cert_pull(State(state): State<Arc<AppState>>, Json(env): Json<PqEnvelope>) -> Response {
    match handle_mesh_cert_pull(&state, env) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => api_error(StatusCode::FORBIDDEN, e),
    }
}

async fn mesh_cert_push(State(state): State<Arc<AppState>>, Json(env): Json<PqEnvelope>) -> Response {
    match handle_mesh_cert_push(&state, env) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => api_error(StatusCode::FORBIDDEN, e),
    }
}

// ---------------------------------------------------------------------------
// Authentication Endpoints (Username + Password + TOTP)
// ---------------------------------------------------------------------------

async fn auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let acct = state.store.get_admin_account().ok().flatten();
    let initialized = acct.is_some();
    let totp_enabled = acct.as_ref().map(|a| a.totp_enabled).unwrap_or(false);
    let authenticated_user = if initialized {
        extract_session_token(&headers)
            .and_then(|t| state.store.validate_session(&t).ok().flatten())
    } else {
        None
    };
    let cfg = state.current_config();
    Json(json!({
        "initialized": initialized,
        "authenticated": authenticated_user.is_some(),
        "totp_enabled": totp_enabled,
        "username": authenticated_user,
        "node_name": cfg.node_name,
        "node_id": state.identity.node_id,
        "role": cfg.role,
        "version": env!("CARGO_PKG_VERSION"),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SetupInitReq {
    username: Option<String>,
}

async fn auth_setup_init(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetupInitReq>,
) -> Response {
    if state.store.get_admin_account().ok().flatten().is_some() {
        return api_error(StatusCode::CONFLICT, "管理员账号已初始化");
    }
    let username = req
        .username
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "admin".to_string());
    let secret = generate_totp_secret();
    match build_totp_setup(&username, &secret) {
        Ok(pending) => {
            *state.pending_totp.write().unwrap() = Some(pending.clone());
            Json(pending).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct SetupCompleteReq {
    username: String,
    password: String,
    #[serde(default)]
    enable_totp: bool,
    #[serde(default)]
    otp_code: String,
    role: Option<String>,
    node_name: Option<String>,
}

async fn auth_setup_complete(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetupCompleteReq>,
) -> Response {
    if state.store.get_admin_account().ok().flatten().is_some() {
        return api_error(StatusCode::CONFLICT, "管理员账号已初始化");
    }
    let username = req.username.trim().to_string();
    if username.len() < 3 {
        return api_error(StatusCode::BAD_REQUEST, "用户名至少 3 位");
    }

    let (totp_secret, totp_enabled, last_totp_step) = if req.enable_totp {
        let pending = match state.pending_totp.read().unwrap().clone() {
            Some(p) => p,
            None => return api_error(StatusCode::BAD_REQUEST, "请先生成 TOTP 绑定二维码"),
        };
        let now = Utc::now().timestamp() as u64;
        let step = match verify_totp_code(&pending.secret_base32, &req.otp_code, now, None) {
            Ok(s) => s,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
        };
        (pending.secret_base32, true, Some(step))
    } else {
        (String::new(), false, None)
    };

    let password_hash = match hash_password(&req.password) {
        Ok(h) => h,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };

    let acct = AdminAccount {
        username: username.clone(),
        password_hash,
        totp_secret,
        totp_enabled,
        last_totp_step,
        created_at: Utc::now().timestamp(),
    };
    if let Err(e) = state.store.save_admin_account(&acct) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    *state.pending_totp.write().unwrap() = None;

    // Apply optional initial role & node name
    let mut cfg = state.current_config();
    if let Some(r) = req.role {
        cfg.role = NodeRole::parse_lossy(&r);
    }
    if let Some(name) = req.node_name.filter(|s| !s.trim().is_empty()) {
        cfg.node_name = name.trim().to_string();
    }
    let _ = state.update_config(cfg);

    let token = random_hex(32);
    let expires = Utc::now().timestamp() + SESSION_TTL_SECS;
    let _ = state.store.create_session(&token, &username, expires);

    let mut resp = Json(json!({ "ok": true, "username": username })).into_response();
    resp.headers_mut()
        .append(SET_COOKIE, session_cookie_header(&token, SESSION_TTL_SECS));
    resp
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    otp_code: String,
}

async fn auth_login(State(state): State<Arc<AppState>>, Json(req): Json<LoginReq>) -> Response {
    let key = req.username.trim().to_lowercase();
    if let Err(e) = state.login_limiter.check_allowed(&key) {
        return api_error(StatusCode::TOO_MANY_REQUESTS, e);
    }

    let Some(acct) = state.store.get_admin_account().ok().flatten() else {
        return api_error(StatusCode::BAD_REQUEST, "系统尚未初始化");
    };

    let pass_ok = acct.username == req.username.trim()
        && verify_password(&req.password, &acct.password_hash).unwrap_or(false);
    if !pass_ok {
        state.login_limiter.record_failure(&key);
        return api_error(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }

    if acct.totp_enabled && !acct.totp_secret.is_empty() {
        let now = Utc::now().timestamp() as u64;
        let step = match verify_totp_code(&acct.totp_secret, &req.otp_code, now, acct.last_totp_step) {
            Ok(s) => s,
            Err(e) => {
                state.login_limiter.record_failure(&key);
                return api_error(StatusCode::UNAUTHORIZED, e);
            }
        };
        let _ = state.store.update_admin_totp_step(step);
    }

    state.login_limiter.clear(&key);

    let token = random_hex(32);
    let expires = Utc::now().timestamp() + SESSION_TTL_SECS;
    if let Err(e) = state.store.create_session(&token, &acct.username, expires) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let mut resp = Json(json!({ "ok": true, "username": acct.username })).into_response();
    resp.headers_mut()
        .append(SET_COOKIE, session_cookie_header(&token, SESSION_TTL_SECS));
    resp
}

async fn auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(tok) = extract_session_token(&headers) {
        let _ = state.store.revoke_session(&tok);
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .append(SET_COOKIE, session_cookie_header("", 0));
    resp
}

// ---------------------------------------------------------------------------
// Overview API
// ---------------------------------------------------------------------------

async fn api_overview(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let cfg = state.current_config();
    let health = state.adapter_health();
    let groups = state.store.list_share_groups().unwrap_or_default();
    let peers = state.store.list_peers(None).unwrap_or_default();
    let local_certs = state.list_local_certs().unwrap_or_default();
    let published = state.store.list_published_certs(None).unwrap_or_default();
    let remotes = state.store.list_remote_certs(None).unwrap_or_default();
    let logs = state.store.list_sync_logs(15).unwrap_or_default();

    let mut unique_peers: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in &peers {
        if seen.insert(p.node_id.clone()) {
            unique_peers.push(json!({
                "node_id": p.node_id,
                "node_name": p.node_name,
                "role": p.role,
                "endpoint": p.endpoint,
                "group_id": p.group_id,
                "fingerprint": p.public_key.fingerprint(),
                "last_seen_ms": p.last_seen_ms,
                "latency_ms": p.latency_ms,
                "status": p.status,
                "is_self": p.node_id == state.identity.node_id,
            }));
        }
    }

    let online_peers = unique_peers
        .iter()
        .filter(|p| p["status"] == "online")
        .count();

    let now = Utc::now().timestamp();
    let expiring_soon = local_certs
        .iter()
        .filter(|c| c.not_after - now < 15 * 86400)
        .count();

    let matched_remote = remotes
        .iter()
        .filter(|r| {
            resolve_matching_local_cert(&state, &r.group_id, &r.cert_key, &r.primary_domain, &r.sans)
                .ok()
                .flatten()
                .is_some()
        })
        .count();

    Json(json!({
        "node": {
            "node_id": state.identity.node_id,
            "node_name": cfg.node_name,
            "role": cfg.role,
            "listen": cfg.listen,
            "advertise_url": cfg.advertise_url,
            "pq_fingerprint": state.identity.keypair.public.fingerprint(),
            "cipher_suite": "ML-KEM-768 + X25519 / AES-256-GCM / ML-DSA-65 + Ed25519",
        },
        "adapter": health,
        "metrics": {
            "group_count": groups.len(),
            "online_peers": online_peers,
            "total_peers": unique_peers.len(),
            "local_certs": local_certs.len(),
            "published_certs": published.len(),
            "remote_certs": remotes.len(),
            "matched_remote": matched_remote,
            "expiring_soon": expiring_soon,
        },
        "peers": unique_peers,
        "recent_logs": logs,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Certificates API
// ---------------------------------------------------------------------------

async fn api_certs_list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }

    let cfg = state.current_config();
    let local_certs = match state.list_local_certs() {
        Ok(c) => c,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let published = state.store.list_published_certs(None).unwrap_or_default();
    let remotes = state.store.list_remote_certs(None).unwrap_or_default();
    let bindings = state.store.list_bindings().unwrap_or_default();
    let groups = state.store.list_share_groups().unwrap_or_default();

    let group_name = |gid: &str| -> String {
        groups
            .iter()
            .find(|g| g.group_id == gid)
            .map(|g| g.name.clone())
            .unwrap_or_else(|| gid.to_string())
    };

    let local_view: Vec<Value> = local_certs
        .iter()
        .map(|c| {
            let pub_groups: Vec<Value> = published
                .iter()
                .filter(|p| p.local_cert_id == c.local_id)
                .map(|p| {
                    json!({
                        "group_id": p.group_id,
                        "group_name": group_name(&p.group_id),
                        "revision": p.revision,
                        "updated_at": p.updated_at,
                    })
                })
                .collect();

            let bound_remote = bindings
                .iter()
                .find(|b| b.local_cert_id == c.local_id)
                .and_then(|b| {
                    remotes
                        .iter()
                        .find(|r| r.group_id == b.group_id && r.cert_key == b.cert_key)
                        .map(|r| {
                            json!({
                                "group_id": r.group_id,
                                "group_name": group_name(&r.group_id),
                                "cert_key": r.cert_key,
                                "remote_sha256": r.sha256,
                                "revision": r.revision,
                                "in_sync": r.sha256 == c.sha256,
                                "last_synced_at": b.last_synced_at,
                            })
                        })
                });

            json!({
                "local_id": c.local_id,
                "source": c.source,
                "display_name": c.display_name,
                "primary_domain": c.primary_domain,
                "sans": c.sans,
                "issuer": c.issuer,
                "serial_hex": c.serial_hex,
                "sha256": c.sha256,
                "not_before": c.not_before,
                "not_after": c.not_after,
                "extra": c.extra,
                "published_groups": pub_groups,
                "bound_remote": bound_remote,
            })
        })
        .collect();

    let remote_view: Vec<Value> = remotes
        .iter()
        .map(|r| {
            let matched = resolve_matching_local_cert(
                &state,
                &r.group_id,
                &r.cert_key,
                &r.primary_domain,
                &r.sans,
            )
            .ok()
            .flatten();
            let (match_status, matched_local_id, in_sync) = match matched {
                Some((lc, _)) => {
                    let synced = lc.sha256 == r.sha256;
                    (
                        if synced { "synced" } else { "outdated" },
                        Some(lc.local_id),
                        synced,
                    )
                }
                None => ("unmatched", None, false),
            };
            json!({
                "group_id": r.group_id,
                "group_name": group_name(&r.group_id),
                "cert_key": r.cert_key,
                "source_node_id": r.source_node_id,
                "primary_domain": r.primary_domain,
                "sans": r.sans,
                "issuer": r.issuer,
                "sha256": r.sha256,
                "not_before": r.not_before,
                "not_after": r.not_after,
                "revision": r.revision,
                "updated_at": r.updated_at,
                "match_status": match_status,
                "matched_local_id": matched_local_id,
                "in_sync": in_sync,
            })
        })
        .collect();

    Json(json!({
        "role": cfg.role,
        "adapter": state.adapter_health(),
        "local_certs": local_view,
        "remote_certs": remote_view,
    }))
    .into_response()
}

async fn api_cert_detail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cert_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }

    let local_certs = state.list_local_certs().unwrap_or_default();
    let Some(cert) = local_certs.into_iter().find(|c| c.local_id == cert_id) else {
        return api_error(StatusCode::NOT_FOUND, "证书不存在");
    };

    let groups = state.store.list_share_groups().unwrap_or_default();
    let published = state.store.list_published_certs(None).unwrap_or_default();
    let remotes = state.store.list_remote_certs(None).unwrap_or_default();
    let bindings = state.store.list_bindings().unwrap_or_default();
    let logs: Vec<_> = state
        .store
        .list_sync_logs(100)
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.domain == cert.primary_domain)
        .take(20)
        .collect();

    let pub_group_ids: Vec<String> = published
        .iter()
        .filter(|p| p.local_cert_id == cert.local_id)
        .map(|p| p.group_id.clone())
        .collect();

    let current_binding = bindings
        .into_iter()
        .find(|b| b.local_cert_id == cert.local_id);

    Json(json!({
        "cert": cert,
        "published_group_ids": pub_group_ids,
        "groups": groups.iter().map(|g| json!({"group_id": g.group_id, "name": g.name})).collect::<Vec<_>>(),
        "available_remotes": remotes,
        "current_binding": current_binding,
        "logs": logs,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PublishReq {
    group_id: String,
    local_cert_id: String,
}

async fn api_cert_publish(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PublishReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    if state.current_config().role != NodeRole::Master {
        return api_error(StatusCode::BAD_REQUEST, "仅母机角色可发布证书");
    }
    let certs = match state.list_local_certs() {
        Ok(c) => c,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(cert) = certs.into_iter().find(|c| c.local_id == req.local_cert_id) else {
        return api_error(StatusCode::NOT_FOUND, "本地证书不存在");
    };

    let existing_rev = state
        .store
        .list_published_certs(Some(&req.group_id))
        .unwrap_or_default()
        .into_iter()
        .find(|p| p.local_cert_id == req.local_cert_id)
        .map(|p| p.revision)
        .unwrap_or(0);

    let rec = PublishedCertRecord {
        group_id: req.group_id.clone(),
        local_cert_id: cert.local_id.clone(),
        primary_domain: cert.primary_domain.clone(),
        sans: cert.sans,
        issuer: cert.issuer,
        sha256: cert.sha256,
        not_before: cert.not_before,
        not_after: cert.not_after,
        revision: existing_rev + 1,
        updated_at: Utc::now().timestamp(),
    };
    if let Err(e) = state.store.upsert_published_cert(&rec) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let _ = state.store.append_sync_log(
        "publish",
        &req.group_id,
        &cert.primary_domain,
        &state.identity.node_id,
        "success",
        &format!("已发布至共享组 (rev {})", rec.revision),
        0,
    );

    // Proactively push to online members
    let push_res = push_cert_to_group(&state, &req.group_id, &req.local_cert_id)
        .await
        .unwrap_or_default();

    Json(json!({ "ok": true, "revision": rec.revision, "push_results": push_res })).into_response()
}

async fn api_cert_unpublish(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PublishReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    if let Err(e) = state
        .store
        .delete_published_cert(&req.group_id, &req.local_cert_id)
    {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn api_cert_push(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PublishReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let _ = refresh_master_published_certs(&state);
    match push_cert_to_group(&state, &req.group_id, &req.local_cert_id).await {
        Ok(res) => Json(json!({ "ok": true, "results": res })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct BindReq {
    group_id: String,
    cert_key: String,
    local_cert_id: String,
    auto_sync: Option<bool>,
}

async fn api_cert_bind(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BindReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    // Verify target local cert actually exists before allowing bind!
    let exists = state
        .list_local_certs()
        .unwrap_or_default()
        .iter()
        .any(|c| c.local_id == req.local_cert_id);
    if !exists {
        return api_error(
            StatusCode::BAD_REQUEST,
            "目标本地证书不存在，必须先在 1Panel/DSM 创建对应证书",
        );
    }
    let rec = CertBindingRecord {
        group_id: req.group_id,
        cert_key: req.cert_key,
        local_cert_id: req.local_cert_id,
        auto_sync: req.auto_sync.unwrap_or(true),
        last_synced_sha256: None,
        last_synced_at: None,
    };
    if let Err(e) = state.store.upsert_binding(&rec) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct PullSyncReq {
    group_id: String,
    cert_key: String,
}

async fn api_cert_sync(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PullSyncReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    match pull_and_apply_remote_cert(&state, &req.group_id, &req.cert_key).await {
        Ok((status, detail)) => Json(json!({ "ok": true, "status": status, "detail": detail })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_cert_sync_all(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let _ = run_gossip_round(&state).await;
    match sync_all_remote_certs(&state).await {
        Ok(results) => Json(json!({ "ok": true, "results": results })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// ---------------------------------------------------------------------------
// Share Groups & Mesh API
// ---------------------------------------------------------------------------

async fn api_groups_list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let groups = state.store.list_share_groups().unwrap_or_default();
    let mut out = Vec::new();
    for g in groups {
        let peers: Vec<Value> = state
            .store
            .list_peers(Some(&g.group_id))
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                json!({
                    "node_id": p.node_id,
                    "node_name": p.node_name,
                    "role": p.role,
                    "endpoint": p.endpoint,
                    "fingerprint": p.public_key.fingerprint(),
                    "last_seen_ms": p.last_seen_ms,
                    "latency_ms": p.latency_ms,
                    "status": p.status,
                    "is_self": p.node_id == state.identity.node_id,
                })
            })
            .collect();
        let published = state
            .store
            .list_published_certs(Some(&g.group_id))
            .unwrap_or_default();
        let remotes = state
            .store
            .list_remote_certs(Some(&g.group_id))
            .unwrap_or_default();
        let share_link = if g.is_owner {
            get_or_create_group_share_link(&state, &g.group_id, false)
                .ok()
                .map(|(_, link)| link)
        } else {
            None
        };
        out.push(json!({
            "group_id": g.group_id,
            "name": g.name,
            "creator_node_id": g.creator_node_id,
            "is_owner": g.is_owner,
            "pq_fingerprint": g.group_public.fingerprint(),
            "share_link": share_link,
            "created_at": g.created_at,
            "peers": peers,
            "published_certs": published,
            "remote_certs": remotes,
        }));
    }
    Json(json!({ "groups": out })).into_response()
}

#[derive(Deserialize)]
struct CreateGroupReq {
    name: String,
}

async fn api_groups_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateGroupReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    match create_share_group(&state, &req.name) {
        Ok(g) => Json(json!({
            "ok": true,
            "group_id": g.group_id,
            "name": g.name,
            "pq_fingerprint": g.group_public.fingerprint(),
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct JoinGroupReq {
    token: String,
    endpoint_override: Option<String>,
}

async fn api_groups_join(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JoinGroupReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    match join_share_group_by_token(&state, &req.token, req.endpoint_override).await {
        Ok(g) => Json(json!({
            "ok": true,
            "group_id": g.group_id,
            "name": g.name,
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_groups_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    if let Err(e) = state.store.delete_share_group(&group_id) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize, Default)]
struct CreateInviteReq {
    #[serde(default)]
    rotate: bool,
}

async fn api_groups_invite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
    body: Option<Json<CreateInviteReq>>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let rotate = body.map(|b| b.rotate).unwrap_or(false);
    match get_or_create_group_share_link(&state, &group_id, rotate) {
        Ok((inv, token)) => Json(json!({
            "ok": true,
            "invite_id": inv.invite_id,
            "expires_at": inv.expires_at,
            "max_uses": inv.max_uses,
            "token": token,
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_groups_remove_peer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((group_id, node_id)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    if node_id == state.identity.node_id {
        return api_error(StatusCode::BAD_REQUEST, "不能移除本机节点");
    }
    if let Err(e) = state.store.remove_peer(&group_id, &node_id) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn api_mesh_gossip_now(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let _ = refresh_master_published_certs(&state);
    match run_gossip_round(&state).await {
        Ok(contacted) => Json(json!({ "ok": true, "contacted": contacted })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// ---------------------------------------------------------------------------
// Logs, Settings & Security API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LogsQuery {
    limit: Option<usize>,
}

async fn api_logs_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let logs = state
        .store
        .list_sync_logs(q.limit.unwrap_or(100).min(500))
        .unwrap_or_default();
    Json(json!({ "logs": logs })).into_response()
}

async fn api_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let cfg = state.current_config();
    let acct = state.store.get_admin_account().ok().flatten();
    Json(json!({
        "config": cfg,
        "adapter_health": state.adapter_health(),
        "runtime_root": state.paths.root_dir.display().to_string(),
        "node_id": state.identity.node_id,
        "pq_fingerprint": state.identity.keypair.public.fingerprint(),
        "username": acct.as_ref().map(|a| a.username.clone()),
        "totp_enabled": acct.as_ref().map(|a| a.totp_enabled).unwrap_or(false),
    }))
    .into_response()
}

async fn api_settings_put(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(next): Json<AppConfig>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    if next.sync_interval_secs < 10 {
        return api_error(StatusCode::BAD_REQUEST, "同步轮询周期不得小于 10 秒");
    }
    if let Err(e) = state.update_config(next) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({
        "ok": true,
        "adapter_health": state.adapter_health(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
    #[serde(default)]
    otp_code: String,
}

async fn api_security_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let Some(mut acct) = state.store.get_admin_account().ok().flatten() else {
        return api_error(StatusCode::BAD_REQUEST, "账号未初始化");
    };
    if !verify_password(&req.current_password, &acct.password_hash).unwrap_or(false) {
        return api_error(StatusCode::UNAUTHORIZED, "当前密码不正确");
    }
    if acct.totp_enabled && !acct.totp_secret.is_empty() {
        let now = Utc::now().timestamp() as u64;
        let step = match verify_totp_code(&acct.totp_secret, &req.otp_code, now, acct.last_totp_step) {
            Ok(s) => s,
            Err(e) => return api_error(StatusCode::UNAUTHORIZED, e),
        };
        acct.last_totp_step = Some(step);
    }
    let new_hash = match hash_password(&req.new_password) {
        Ok(h) => h,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    acct.password_hash = new_hash;
    if let Err(e) = state.store.save_admin_account(&acct) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn api_security_totp_init(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let username = match require_auth(&state, &headers) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let secret = generate_totp_secret();
    match build_totp_setup(&username, &secret) {
        Ok(setup) => {
            *state.pending_totp.write().unwrap() = Some(setup.clone());
            Json(setup).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct ConfirmTotpReq {
    current_password: String,
    new_otp_code: String,
}

async fn api_security_totp_confirm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfirmTotpReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let Some(mut acct) = state.store.get_admin_account().ok().flatten() else {
        return api_error(StatusCode::BAD_REQUEST, "账号未初始化");
    };
    if !verify_password(&req.current_password, &acct.password_hash).unwrap_or(false) {
        return api_error(StatusCode::UNAUTHORIZED, "当前密码不正确");
    }
    let Some(pending) = state.pending_totp.read().unwrap().clone() else {
        return api_error(StatusCode::BAD_REQUEST, "请先生成新 TOTP 密钥");
    };
    let now = Utc::now().timestamp() as u64;
    let step = match verify_totp_code(&pending.secret_base32, &req.new_otp_code, now, None) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    acct.totp_secret = pending.secret_base32;
    acct.totp_enabled = true;
    acct.last_totp_step = Some(step);
    if let Err(e) = state.store.save_admin_account(&acct) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    *state.pending_totp.write().unwrap() = None;
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct DisableTotpReq {
    current_password: String,
}

async fn api_security_totp_disable(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DisableTotpReq>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let Some(mut acct) = state.store.get_admin_account().ok().flatten() else {
        return api_error(StatusCode::BAD_REQUEST, "账号未初始化");
    };
    if !verify_password(&req.current_password, &acct.password_hash).unwrap_or(false) {
        return api_error(StatusCode::UNAUTHORIZED, "当前密码不正确");
    }
    acct.totp_enabled = false;
    acct.totp_secret = String::new();
    acct.last_totp_step = None;
    if let Err(e) = state.store.save_admin_account(&acct) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn api_security_revoke_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let _ = state.store.revoke_all_sessions();
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .append(SET_COOKIE, session_cookie_header("", 0));
    resp
}
