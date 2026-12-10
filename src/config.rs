use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};

pub const DEFAULT_PORT: u16 = 8048;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "3pon-sslsync",
    version,
    about = "Decentralized Mesh SSL certificate synchronizer with dual post-quantum encryption"
)]
pub struct CliArgs {
    /// Unified runtime root directory holding config.toml and data/
    #[arg(long, env = "PON_DIR", default_value = ".")]
    pub dir: PathBuf,

    /// Optional listen override (default from config.toml: 0.0.0.0:8048)
    #[arg(long, env = "PON_LISTEN")]
    pub listen: Option<String>,

    /// Optional initial role override on fresh start (master | client)
    #[arg(long, env = "PON_ROLE")]
    pub role: Option<String>,

    /// Optional adapter override (auto | onepanel_v2 | dsm7 | mock)
    #[arg(long, env = "PON_ADAPTER")]
    pub adapter: Option<String>,

    /// Optional publicly reachable HTTP URL advertised to peers (e.g. http://1.2.3.4:8048)
    #[arg(long, env = "PON_ADVERTISE_URL")]
    pub advertise_url: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Master,
    Client,
}

impl NodeRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeRole::Master => "master",
            NodeRole::Client => "client",
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "master" | "mother" => NodeRole::Master,
            _ => NodeRole::Client,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub listen: String,
    #[serde(default)]
    pub listen_domain: String,
    pub node_name: String,
    pub role: NodeRole,
    pub adapter: String,
    pub advertise_url: String,
    pub sync_interval_secs: u64,
    pub auto_sync: bool,
    pub onepanel: OnePanelConfig,
    pub dsm7: Dsm7Config,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnePanelConfig {
    pub db_path: String,
    pub sites_dir: String,
    pub openresty_container: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dsm7Config {
    pub archive_dir: String,
    pub cert_root_dir: String,
    pub reload_cmd: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        let host = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .unwrap_or_else(|| "3pon-node".to_string());

        Self {
            listen: format!("0.0.0.0:{DEFAULT_PORT}"),
            listen_domain: String::new(),
            node_name: host,
            role: NodeRole::Client,
            adapter: "auto".to_string(),
            advertise_url: format!("http://127.0.0.1:{DEFAULT_PORT}"),
            sync_interval_secs: 60,
            auto_sync: true,
            onepanel: OnePanelConfig {
                db_path: "/opt/1panel/db/agent.db".to_string(),
                sites_dir: "/opt/1panel/www/sites".to_string(),
                openresty_container: "auto".to_string(),
            },
            dsm7: Dsm7Config {
                archive_dir: "/usr/syno/etc/certificate/_archive".to_string(),
                cert_root_dir: "/usr/syno/etc/certificate".to_string(),
                reload_cmd: "/usr/syno/bin/synow3tool --gen-all && /usr/syno/bin/synosystemctl restart nginx".to_string(),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub root_dir: PathBuf,
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub db_file: PathBuf,
    pub backups_dir: PathBuf,
}

impl RuntimePaths {
    pub fn init(root: &Path) -> Result<Self> {
        let root_dir = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()?.join(root)
        };
        let data_dir = root_dir.join("data");
        let backups_dir = data_dir.join("backups");
        fs::create_dir_all(&backups_dir)
            .with_context(|| format!("failed to create runtime directory {:?}", backups_dir))?;

        Ok(Self {
            config_file: root_dir.join("config.toml"),
            db_file: data_dir.join("store.db"),
            root_dir,
            data_dir,
            backups_dir,
        })
    }
}

impl AppConfig {
    /// Load `config.toml` from runtime root, or create a clean default one on first start.
    pub fn load_or_create(path: &Path, args: &CliArgs) -> Result<Self> {
        let mut cfg = if path.exists() {
            let text = fs::read_to_string(path)
                .with_context(|| format!("failed to read config {:?}", path))?;
            toml::from_str::<AppConfig>(&text)
                .with_context(|| format!("failed to parse {:?}", path))?
        } else {
            let mut default_cfg = AppConfig::default();
            if let Some(ref role) = args.role {
                default_cfg.role = NodeRole::parse_lossy(role);
            }
            if let Some(ref listen) = args.listen {
                default_cfg.listen = listen.clone();
            }
            if let Some(ref adapter) = args.adapter {
                default_cfg.adapter = adapter.clone();
            }
            if let Some(ref url) = args.advertise_url {
                default_cfg.advertise_url = url.clone();
            }
            default_cfg.save(path)?;
            default_cfg
        };

        // Explicit CLI/ENV flags override loaded config in memory if provided
        if let Some(ref listen) = args.listen {
            cfg.listen = listen.clone();
        }
        if let Some(ref adapter) = args.adapter {
            cfg.adapter = adapter.clone();
        }
        if let Some(ref url) = args.advertise_url {
            cfg.advertise_url = url.clone();
        }
        if let Some(ref role) = args.role {
            cfg.role = NodeRole::parse_lossy(role);
        }

        Ok(cfg)
    }

    /// Persist `config.toml` atomically.
    pub fn save(&self, path: &Path) -> Result<()> {
        let serialized = toml::to_string_pretty(self).context("serialize config.toml")?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, serialized)
            .with_context(|| format!("failed to write temp config {:?}", tmp))?;
        fs::rename(&tmp, path)
            .with_context(|| format!("failed to replace config {:?}", path))?;
        Ok(())
    }
}
