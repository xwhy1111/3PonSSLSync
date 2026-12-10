use std::sync::Arc;

use tempfile::tempdir;
use tokio::net::TcpListener;

use threepon_sslsync::adapter::MockAdapter;
use threepon_sslsync::config::{AppConfig, NodeRole, RuntimePaths};
use threepon_sslsync::crypto::parse_pem_chain;
use threepon_sslsync::mesh::{
    create_share_group, generate_group_invite, join_share_group_by_token, push_cert_to_group,
    spawn_background_engine, AppState,
};
use threepon_sslsync::server::build_router;
use threepon_sslsync::store::PublishedCertRecord;

async fn spawn_node(role: NodeRole, name: &str) -> (tempfile::TempDir, Arc<AppState>, String) {
    let tmp = tempdir().unwrap();
    let paths = RuntimePaths::init(tmp.path()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");

    let mut cfg = AppConfig::default();
    cfg.listen = addr.to_string();
    cfg.advertise_url = url.clone();
    cfg.node_name = name.to_string();
    cfg.role = role;
    cfg.adapter = "mock".to_string();
    cfg.save(&paths.config_file).unwrap();

    let state = AppState::init(paths, cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    (tmp, state, url)
}

#[tokio::test]
async fn mesh_dual_pq_end_to_end_sync_and_unmatched_guard() {
    let (_tmp_m, master, _url_m) = spawn_node(NodeRole::Master, "ubuntu-master").await;
    let (_tmp_a, client_a, _url_a) = spawn_node(NodeRole::Client, "ds920-matched").await;
    let (_tmp_b, client_b, _url_b) = spawn_node(NodeRole::Client, "ds920-unmatched").await;

    // Seed Master cert
    let m_mock = MockAdapter::new(&master.paths.data_dir);
    let m_cert = m_mock
        .seed_cert("slot_corp", &["corp.example.com".into(), "*.corp.example.com".into()])
        .unwrap();

    // Seed Client A with an OLDER cert for the same domain (pre-configured -> SHOULD sync)
    let a_mock = MockAdapter::new(&client_a.paths.data_dir);
    let a_old = a_mock
        .seed_cert("dsm_slot_1", &["corp.example.com".into(), "*.corp.example.com".into()])
        .unwrap();
    assert_ne!(m_cert.sha256, a_old.sha256);

    // Seed Client B with an unrelated domain ONLY (unmatched -> MUST NOT sync or create)
    let b_mock = MockAdapter::new(&client_b.paths.data_dir);
    let _b_other = b_mock
        .seed_cert("dsm_slot_other", &["home.internal".into()])
        .unwrap();

    // 1. Master creates a Share Group & VLESS-style 3ponsslsync:// link
    let group = create_share_group(&master, "prod-mesh").unwrap();
    let (_inv, token) = generate_group_invite(&master, &group.group_id, 24, 5, None).unwrap();
    assert!(token.starts_with("3ponsslsync://"));
    assert!(token.contains("?token="));
    assert!(token.ends_with("#prod-mesh"));

    // 2. Client A & Client B join over plain HTTP + ML-KEM-768/X25519 + ML-DSA-65/Ed25519
    let joined_a = join_share_group_by_token(&client_a, &token, None)
        .await
        .expect("client A join");
    assert_eq!(joined_a.group_id, group.group_id);

    let joined_b = join_share_group_by_token(&client_b, &token, None)
        .await
        .expect("client B join");
    assert_eq!(joined_b.group_id, group.group_id);

    // Verify 1 Share Group <-> 1 Certificate enforcement (second cert replaces first)
    let m_other = m_mock.seed_cert("slot_temp", &["temp.example.com".into()]).unwrap();
    master
        .store
        .upsert_published_cert(&PublishedCertRecord {
            group_id: group.group_id.clone(),
            local_cert_id: m_other.local_id.clone(),
            primary_domain: m_other.primary_domain.clone(),
            sans: m_other.sans.clone(),
            issuer: m_other.issuer.clone(),
            sha256: m_other.sha256.clone(),
            not_before: m_other.not_before,
            not_after: m_other.not_after,
            revision: 1,
            updated_at: chrono::Utc::now().timestamp(),
        })
        .unwrap();

    // 3. Master publishes actual corp cert to the Share Group (replaces temp) & pushes
    master
        .store
        .upsert_published_cert(&PublishedCertRecord {
            group_id: group.group_id.clone(),
            local_cert_id: m_cert.local_id.clone(),
            primary_domain: m_cert.primary_domain.clone(),
            sans: m_cert.sans.clone(),
            issuer: m_cert.issuer.clone(),
            sha256: m_cert.sha256.clone(),
            not_before: m_cert.not_before,
            not_after: m_cert.not_after,
            revision: 1,
            updated_at: chrono::Utc::now().timestamp(),
        })
        .unwrap();
    assert_eq!(
        master
            .store
            .list_published_certs(Some(&group.group_id))
            .unwrap()
            .len(),
        1
    );

    let push_results = push_cert_to_group(&master, &group.group_id, &m_cert.local_id)
        .await
        .unwrap();
    assert_eq!(push_results.len(), 2);

    // Verify Client A updated to Master's exact certificate fingerprint!
    let a_after = client_a.read_local_material("dsm_slot_1").unwrap();
    assert_eq!(
        parse_pem_chain(&a_after.fullchain_pem)
            .unwrap()
            .sha256_fingerprint,
        m_cert.sha256
    );

    // Push identical certificate again -> Client A MUST skip writing/reloading (mtime & backup count unchanged!)
    let cert_file = client_a
        .paths
        .data_dir
        .join("mock_certs")
        .join("dsm_slot_1")
        .join("fullchain.pem");
    let mtime_before = std::fs::metadata(&cert_file).unwrap().modified().unwrap();
    let backups_before = std::fs::read_dir(&client_a.paths.backups_dir)
        .unwrap()
        .count();
    let second_push = push_cert_to_group(&master, &group.group_id, &m_cert.local_id)
        .await
        .unwrap();
    assert!(
        second_push
            .iter()
            .any(|(nid, st, _)| nid == &client_a.identity.node_id && st == "up_to_date"),
        "expected up_to_date on duplicate push, got {:?}",
        second_push
    );
    assert_eq!(
        std::fs::metadata(&cert_file).unwrap().modified().unwrap(),
        mtime_before,
        "unchanged cert must NOT rewrite disk file"
    );
    assert_eq!(
        std::fs::read_dir(&client_a.paths.backups_dir)
            .unwrap()
            .count(),
        backups_before,
        "unchanged cert must NOT create redundant backup"
    );

    // Verify Client B refused to create any new certificate (still only 1 unrelated cert)!
    let b_certs = client_b.list_local_certs().unwrap();
    assert_eq!(b_certs.len(), 1);
    assert_eq!(b_certs[0].primary_domain, "home.internal");

    // 4. Start Master real-time watcher -> renew cert on disk -> verify IMMEDIATE auto-push to Client A!
    spawn_background_engine(master.clone());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let m_renewed = m_mock
        .seed_cert("slot_corp", &["corp.example.com".into(), "*.corp.example.com".into()])
        .unwrap();
    assert_ne!(m_renewed.sha256, m_cert.sha256);

    // Wait up to 6s for instant 2s watcher + 800ms debounce to push automatically
    let mut synced_instantly = false;
    for _ in 0..12 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let a_now = client_a.read_local_material("dsm_slot_1").unwrap();
        if parse_pem_chain(&a_now.fullchain_pem)
            .unwrap()
            .sha256_fingerprint
            == m_renewed.sha256
        {
            synced_instantly = true;
            break;
        }
    }
    assert!(
        synced_instantly,
        "Master real-time watcher failed to push renewed cert immediately"
    );
}

#[tokio::test]
async fn listen_domain_strictly_blocks_unauthorized_hosts() {
    let (_tmp, node, url) = spawn_node(NodeRole::Client, "host-guard-test").await;
    let http = reqwest::Client::new();

    // 1. Default empty listen_domain allows IP / any Host
    let r_open = http
        .get(format!("{url}/api/v1/auth/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_open.status(), 200);

    // 2. Configure listen_domain -> direct IP and unknown domain MUST be blocked with 403!
    let mut cfg = node.current_config();
    cfg.listen_domain = "node.example.com, https://ssl.example.com:8048".to_string();
    node.update_config(cfg).unwrap();

    let r_ip = http
        .get(format!("{url}/api/v1/auth/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ip.status(), 403);

    let r_evil = http
        .get(format!("{url}/api/v1/auth/status"))
        .header("Host", "evil.example.org:8048")
        .send()
        .await
        .unwrap();
    assert_eq!(r_evil.status(), 403);

    // 3. Configured domains (with or without port, case-insensitive) MUST pass with 200!
    let r_ok1 = http
        .get(format!("{url}/api/v1/auth/status"))
        .header("Host", "NODE.EXAMPLE.COM:8048")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok1.status(), 200);

    let r_ok2 = http
        .get(format!("{url}/api/v1/auth/status"))
        .header("Host", "ssl.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok2.status(), 200);
}
