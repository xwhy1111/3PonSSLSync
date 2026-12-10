use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

use threepon_sslsync::config::{AppConfig, CliArgs, RuntimePaths};
use threepon_sslsync::mesh::{spawn_background_engine, AppState};
use threepon_sslsync::server::build_router;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = CliArgs::parse();
    let paths = RuntimePaths::init(&args.dir)?;
    let cfg = AppConfig::load_or_create(&paths.config_file, &args)?;
    let listen_addr = cfg.listen.clone();

    let state = AppState::init(paths.clone(), cfg.clone())?;
    let health = state.adapter_health();

    info!(
        "3PonSSLSync v{} starting | root={} | role={} | adapter={} | node_id={}",
        env!("CARGO_PKG_VERSION"),
        paths.root_dir.display(),
        cfg.role.as_str(),
        health.adapter_name,
        state.identity.node_id
    );
    info!(
        "Dual-PQ fingerprint: {}",
        state.identity.keypair.public.fingerprint()
    );

    spawn_background_engine(state.clone());

    let app = build_router(state);
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind {listen_addr}"))?;

    info!("HTTP Web Console & PQ-Mesh listening on http://{listen_addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
