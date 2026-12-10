use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::AppConfig;
use crate::crypto::{generate_self_signed_cert, parse_pem_chain, validate_private_key_pem};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCertSummary {
    pub local_id: String,
    pub source: String,
    pub display_name: String,
    pub primary_domain: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub serial_hex: String,
    pub sha256: String,
    pub not_before: i64,
    pub not_after: i64,
    pub extra: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertMaterial {
    pub fullchain_pem: String,
    pub private_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterHealth {
    pub adapter_name: String,
    pub detected_path: String,
    pub writable: bool,
    pub is_root: bool,
    pub detail: String,
}

pub trait CertAdapter: Send + Sync {
    fn health(&self) -> AdapterHealth;
    fn list_certs(&self) -> Result<Vec<LocalCertSummary>>;
    fn read_material(&self, local_id: &str) -> Result<CertMaterial>;
    /// Strictly updates an EXISTING local certificate slot; MUST refuse if `local_id` does not already exist.
    fn apply_cert(&self, local_id: &str, material: &CertMaterial, backups_dir: &Path) -> Result<String>;
}

pub fn build_adapter(cfg: &AppConfig, data_dir: &Path) -> Box<dyn CertAdapter> {
    let selected = cfg.adapter.trim().to_lowercase();
    match selected.as_str() {
        "onepanel" | "onepanel_v2" => Box::new(OnePanelV2Adapter::new(cfg)),
        "dsm7" | "dsm" | "synology" => Box::new(Dsm7Adapter::new(cfg)),
        "mock" => Box::new(MockAdapter::new(data_dir)),
        _ => {
            // Auto detection priority: 1Panel v2 -> DSM 7 -> Mock (dev fallback)
            if Path::new(&cfg.onepanel.db_path).exists()
                || Path::new("/opt/1panel/db/agent.db").exists()
                || Path::new("/opt/1panel/db/1Panel.db").exists()
            {
                Box::new(OnePanelV2Adapter::new(cfg))
            } else if Path::new(&cfg.dsm7.archive_dir).exists()
                || Path::new("/usr/syno/etc/certificate/_archive/INFO").exists()
            {
                Box::new(Dsm7Adapter::new(cfg))
            } else {
                Box::new(MockAdapter::new(data_dir))
            }
        }
    }
}

fn check_effective_root() -> bool {
    #[cfg(unix)]
    {
        // Avoid unsafe FFI; check `id -u`
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn set_mode_0400(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode_0400(_path: &Path) -> Result<()> {
    Ok(())
}

fn atomic_write_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("3pon.tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Ubuntu 1Panel v2 Adapter
// ---------------------------------------------------------------------------

pub struct OnePanelV2Adapter {
    db_path: PathBuf,
    sites_dir: PathBuf,
    openresty_container: String,
}

impl OnePanelV2Adapter {
    pub fn new(cfg: &AppConfig) -> Self {
        let mut db_path = PathBuf::from(&cfg.onepanel.db_path);
        if !db_path.exists() {
            for candidate in ["/opt/1panel/db/agent.db", "/opt/1panel/db/1Panel.db"] {
                if Path::new(candidate).exists() {
                    db_path = PathBuf::from(candidate);
                    break;
                }
            }
        }
        Self {
            db_path,
            sites_dir: PathBuf::from(&cfg.onepanel.sites_dir),
            openresty_container: cfg.onepanel.openresty_container.clone(),
        }
    }

    pub fn from_paths(db_path: PathBuf, sites_dir: PathBuf, openresty_container: String) -> Self {
        Self {
            db_path,
            sites_dir,
            openresty_container,
        }
    }

    fn resolve_openresty_container(&self) -> Option<String> {
        if !self.openresty_container.is_empty() && self.openresty_container != "auto" {
            return Some(self.openresty_container.clone());
        }
        let out = Command::new("docker")
            .args(["ps", "--format", "{{.Names}}"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .find(|line| line.to_lowercase().contains("openresty"))
            .map(|s| s.trim().to_string())
    }

    fn reload_openresty(&self) -> Result<String> {
        if self.openresty_container == "none" {
            return Ok("skip-reload".to_string());
        }
        let Some(container) = self.resolve_openresty_container() else {
            return Ok("db-updated(openresty-container-not-found)".to_string());
        };
        let test = Command::new("docker")
            .args(["exec", &container, "nginx", "-t"])
            .output()
            .with_context(|| format!("failed to run nginx -t in {container}"))?;
        if !test.status.success() {
            let err = String::from_utf8_lossy(&test.stderr);
            return Err(anyhow!("OpenResty nginx -t failed: {err}"));
        }
        let reload = Command::new("docker")
            .args(["exec", &container, "nginx", "-s", "reload"])
            .output()
            .with_context(|| format!("failed to reload OpenResty in {container}"))?;
        if !reload.status.success() {
            let err = String::from_utf8_lossy(&reload.stderr);
            return Err(anyhow!("OpenResty nginx -s reload failed: {err}"));
        }
        Ok(format!("openresty-reloaded:{container}"))
    }
}

impl CertAdapter for OnePanelV2Adapter {
    fn health(&self) -> AdapterHealth {
        let exists = self.db_path.exists();
        let writable = exists
            && fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.db_path)
                .is_ok();
        AdapterHealth {
            adapter_name: "1panel_v2".to_string(),
            detected_path: self.db_path.display().to_string(),
            writable,
            is_root: check_effective_root(),
            detail: if exists {
                if writable {
                    "1Panel v2 数据库就绪".to_string()
                } else {
                    "数据库只读（无写权限）".to_string()
                }
            } else {
                "未检测到 1Panel v2 数据库文件".to_string()
            },
        }
    }

    fn list_certs(&self) -> Result<Vec<LocalCertSummary>> {
        if !self.db_path.exists() {
            return Ok(Vec::new());
        }
        let conn = Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("open 1Panel DB {:?}", self.db_path))?;

        let mut stmt = conn.prepare(
            "SELECT id, COALESCE(primary_domain, ''), COALESCE(domains, ''), COALESCE(pem, ''), COALESCE(description, ''), COALESCE(provider, '') FROM website_ssls ORDER BY id ASC",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;

        let mut list = Vec::new();
        for row in rows {
            let (id, primary_domain, domains_col, pem_str, description, provider) = row?;
            if pem_str.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = parse_pem_chain(&pem_str) {
                let mut sans = parsed.sans.clone();
                for d in domains_col
                    .split([',', '\n', ';', ' '])
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    if !sans.contains(&d) {
                        sans.push(d);
                    }
                }
                let pd = if !primary_domain.trim().is_empty() {
                    primary_domain.trim().to_lowercase()
                } else {
                    parsed.primary_domain
                };
                let display = if !description.trim().is_empty() {
                    description
                } else {
                    pd.clone()
                };
                list.push(LocalCertSummary {
                    local_id: format!("1p_{id}"),
                    source: "1panel_v2".to_string(),
                    display_name: display,
                    primary_domain: pd,
                    sans,
                    issuer: parsed.issuer,
                    serial_hex: parsed.serial_hex,
                    sha256: parsed.sha256_fingerprint,
                    not_before: parsed.not_before.timestamp(),
                    not_after: parsed.not_after.timestamp(),
                    extra: provider,
                });
            }
        }
        Ok(list)
    }

    fn read_material(&self, local_id: &str) -> Result<CertMaterial> {
        let id: i64 = local_id
            .strip_prefix("1p_")
            .unwrap_or(local_id)
            .parse()
            .context("invalid 1Panel cert id")?;
        let conn = Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let (pem_str, key_str): (String, String) = conn.query_row(
            "SELECT pem, private_key FROM website_ssls WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(CertMaterial {
            fullchain_pem: pem_str,
            private_key_pem: key_str,
        })
    }

    fn apply_cert(&self, local_id: &str, material: &CertMaterial, backups_dir: &Path) -> Result<String> {
        let parsed = parse_pem_chain(&material.fullchain_pem)?;
        validate_private_key_pem(&material.private_key_pem)?;

        let id: i64 = local_id
            .strip_prefix("1p_")
            .unwrap_or(local_id)
            .parse()
            .context("invalid 1Panel cert id")?;

        let conn = Connection::open(&self.db_path)
            .with_context(|| format!("open 1Panel DB writable {:?}", self.db_path))?;

        // Strict guard: certificate row MUST already exist in 1Panel v2!
        let existing: Option<(String, String, String, String, String, String)> = conn
            .query_row(
                "SELECT primary_domain, pem, private_key, COALESCE(dir, ''), COALESCE(cert_path, ''), COALESCE(private_key_path, '') FROM website_ssls WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .ok();

        let Some((orig_domain, orig_pem, orig_key, push_dir, cert_path, key_path)) = existing else {
            return Err(anyhow!(
                "1Panel v2 中不存在本地证书 ID={id}，已按安全规则拒绝新建"
            ));
        };

        // Defense-in-depth: if normalized fullchain + private key are already identical, NEVER write or reload OpenResty!
        let orig_fp = parse_pem_chain(&orig_pem)
            .map(|p| p.sha256_fingerprint)
            .unwrap_or_default();
        if orig_fp == parsed.sha256_fingerprint
            && orig_pem.trim() == parsed.fullchain_pem.trim()
            && orig_key.trim() == material.private_key_pem.trim()
        {
            return Ok("no-change(skipped-reload)".to_string());
        }

        // 1. Backup original certificate before overwriting
        let backup_tag = format!("1panel_{}_{}", id, Utc::now().format("%Y%m%d%H%M%S"));
        let backup_folder = backups_dir.join(&backup_tag);
        fs::create_dir_all(&backup_folder)?;
        fs::write(backup_folder.join("fullchain.pem"), &orig_pem)?;
        fs::write(backup_folder.join("privkey.pem"), &orig_key)?;

        // 2. Update SQLite website_ssls row
        let start_str = parsed.not_before.format("%Y-%m-%d %H:%M:%S+00:00").to_string();
        let expire_str = parsed.not_after.format("%Y-%m-%d %H:%M:%S+00:00").to_string();
        let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S+00:00").to_string();

        conn.execute(
            "UPDATE website_ssls SET pem = ?1, private_key = ?2, start_date = ?3, expire_date = ?4, updated_at = ?5 WHERE id = ?6",
            params![
                parsed.fullchain_pem,
                material.private_key_pem,
                start_str,
                expire_str,
                now_str,
                id
            ],
        )?;

        // 3. Locate physical SSL paths linked by websites table (alias + primary_domain) + push_dir + explicit cert_path
        let mut target_dirs: Vec<PathBuf> = Vec::new();
        if !push_dir.trim().is_empty() && Path::new(push_dir.trim()).exists() {
            target_dirs.push(PathBuf::from(push_dir.trim()));
        }

        if let Ok(mut stmt) = conn.prepare(
            "SELECT COALESCE(alias, ''), COALESCE(primary_domain, '') FROM websites WHERE website_ssl_id = ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for row in rows.flatten() {
                    let (alias, site_domain) = row;
                    for folder_name in [alias.trim(), site_domain.trim()] {
                        if folder_name.is_empty() {
                            continue;
                        }
                        for base in [
                            self.sites_dir.clone(),
                            PathBuf::from("/opt/1panel/www/sites"),
                            PathBuf::from("/opt/1panel/apps/openresty/openresty/www/sites"),
                        ] {
                            let p = base.join(folder_name).join("ssl");
                            if p.exists() && !target_dirs.contains(&p) {
                                target_dirs.push(p);
                            }
                        }
                    }
                }
            }
        }

        // Also check direct site folder named by primary_domain
        let direct_ssl = self.sites_dir.join(&orig_domain).join("ssl");
        if direct_ssl.exists() && !target_dirs.contains(&direct_ssl) {
            target_dirs.push(direct_ssl);
        }

        // Snapshot existing physical files for rollback
        let mut file_backups: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        for dir in &target_dirs {
            let fc = dir.join("fullchain.pem");
            let pk = dir.join("privkey.pem");
            if fc.exists() {
                file_backups.push((fc.clone(), fs::read(&fc)?));
            }
            if pk.exists() {
                file_backups.push((pk.clone(), fs::read(&pk)?));
            }
            atomic_write_file(&fc, parsed.fullchain_pem.as_bytes())?;
            atomic_write_file(&pk, material.private_key_pem.as_bytes())?;
        }
        // Also update explicit cert_path / private_key_path if configured on the SSL record
        if !cert_path.trim().is_empty() && Path::new(cert_path.trim()).exists() {
            let p = PathBuf::from(cert_path.trim());
            file_backups.push((p.clone(), fs::read(&p)?));
            atomic_write_file(&p, parsed.fullchain_pem.as_bytes())?;
        }
        if !key_path.trim().is_empty() && Path::new(key_path.trim()).exists() {
            let p = PathBuf::from(key_path.trim());
            file_backups.push((p.clone(), fs::read(&p)?));
            atomic_write_file(&p, material.private_key_pem.as_bytes())?;
        }

        // 4. Validate and reload OpenResty; rollback both DB & files on failure
        match self.reload_openresty() {
            Ok(reload_note) => Ok(format!(
                "updated {} dirs, {reload_note}",
                target_dirs.len()
            )),
            Err(err) => {
                let _ = conn.execute(
                    "UPDATE website_ssls SET pem = ?1, private_key = ?2 WHERE id = ?3",
                    params![orig_pem, orig_key, id],
                );
                for (path, bytes) in file_backups {
                    let _ = atomic_write_file(&path, &bytes);
                }
                Err(anyhow!("重载失败已自动回滚: {err}"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Synology DS920+ DSM 7 Adapter
// ---------------------------------------------------------------------------

pub struct Dsm7Adapter {
    archive_dir: PathBuf,
    cert_root_dir: PathBuf,
    reload_cmd: String,
}

impl Dsm7Adapter {
    pub fn new(cfg: &AppConfig) -> Self {
        Self {
            archive_dir: PathBuf::from(&cfg.dsm7.archive_dir),
            cert_root_dir: PathBuf::from(&cfg.dsm7.cert_root_dir),
            reload_cmd: cfg.dsm7.reload_cmd.clone(),
        }
    }

    pub fn from_paths(archive_dir: PathBuf, cert_root_dir: PathBuf, reload_cmd: String) -> Self {
        Self {
            archive_dir,
            cert_root_dir,
            reload_cmd,
        }
    }

    fn read_info_json(&self) -> Result<BTreeMap<String, Value>> {
        let info_path = self.archive_dir.join("INFO");
        if !info_path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&info_path)
            .with_context(|| format!("failed to read DSM INFO {:?}", info_path))?;
        let map: BTreeMap<String, Value> =
            serde_json::from_str(&raw).context("parse DSM _archive/INFO JSON")?;
        Ok(map)
    }

    fn run_reload(&self) -> Result<String> {
        if self.reload_cmd.trim().is_empty() || self.reload_cmd.trim() == "none" {
            return Ok("skip-reload".to_string());
        }
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&self.reload_cmd)
            .output()
            .with_context(|| format!("failed to execute DSM reload cmd: {}", self.reload_cmd))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!("DSM 服务重载失败: {stderr}"));
        }
        Ok("dsm7-services-reloaded".to_string())
    }
}

impl CertAdapter for Dsm7Adapter {
    fn health(&self) -> AdapterHealth {
        let info_exists = self.archive_dir.join("INFO").exists();
        let is_root = check_effective_root();
        let probe_file = self.archive_dir.join(".3pon_write_probe");
        let writable = if info_exists {
            match fs::write(&probe_file, b"ok") {
                Ok(_) => {
                    let _ = fs::remove_file(&probe_file);
                    true
                }
                Err(_) => false,
            }
        } else {
            false
        };

        AdapterHealth {
            adapter_name: "dsm7".to_string(),
            detected_path: self.archive_dir.display().to_string(),
            writable,
            is_root,
            detail: if !info_exists {
                "未检测到 DSM 7 证书归档目录".to_string()
            } else if writable {
                "DSM 7 证书库可读写（Root 就绪）".to_string()
            } else {
                "缺少 Root 写权限，请在 DSM 任务计划执行 grant-root.sh".to_string()
            },
        }
    }

    fn list_certs(&self) -> Result<Vec<LocalCertSummary>> {
        let info_map = self.read_info_json()?;
        let mut list = Vec::new();

        for (slot_id, meta) in info_map {
            let slot_dir = self.archive_dir.join(&slot_id);
            let cert_file = if slot_dir.join("fullchain.pem").exists() {
                slot_dir.join("fullchain.pem")
            } else {
                slot_dir.join("cert.pem")
            };
            if !cert_file.exists() {
                continue;
            }
            let pem_str = match fs::read_to_string(&cert_file) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let Ok(parsed) = parse_pem_chain(&pem_str) else {
                continue;
            };

            let desc = meta
                .get("desc")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let services_count = meta
                .get("services")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);

            list.push(LocalCertSummary {
                local_id: format!("dsm_{slot_id}"),
                source: "dsm7".to_string(),
                display_name: if !desc.is_empty() {
                    desc
                } else {
                    parsed.primary_domain.clone()
                },
                primary_domain: parsed.primary_domain,
                sans: parsed.sans,
                issuer: parsed.issuer,
                serial_hex: parsed.serial_hex,
                sha256: parsed.sha256_fingerprint,
                not_before: parsed.not_before.timestamp(),
                not_after: parsed.not_after.timestamp(),
                extra: format!("槽位 {slot_id} · {services_count} 项服务"),
            });
        }

        Ok(list)
    }

    fn read_material(&self, local_id: &str) -> Result<CertMaterial> {
        let slot_id = local_id.strip_prefix("dsm_").unwrap_or(local_id);
        let slot_dir = self.archive_dir.join(slot_id);
        let fullchain = if slot_dir.join("fullchain.pem").exists() {
            fs::read_to_string(slot_dir.join("fullchain.pem"))?
        } else {
            fs::read_to_string(slot_dir.join("cert.pem"))?
        };
        let privkey = fs::read_to_string(slot_dir.join("privkey.pem"))?;
        Ok(CertMaterial {
            fullchain_pem: fullchain,
            private_key_pem: privkey,
        })
    }

    fn apply_cert(&self, local_id: &str, material: &CertMaterial, backups_dir: &Path) -> Result<String> {
        let parsed = parse_pem_chain(&material.fullchain_pem)?;
        validate_private_key_pem(&material.private_key_pem)?;

        let slot_id = local_id.strip_prefix("dsm_").unwrap_or(local_id);
        let info_map = self.read_info_json()?;
        let Some(slot_meta) = info_map.get(slot_id) else {
            return Err(anyhow!(
                "DSM 7 中不存在证书槽位 {slot_id}，请先在 DSM 控制面板创建对应证书"
            ));
        };

        let slot_dir = self.archive_dir.join(slot_id);
        if !slot_dir.is_dir() {
            return Err(anyhow!("DSM 7 证书目录不存在: {:?}", slot_dir));
        }

        // Defense-in-depth: if existing DSM slot cert & key are identical, NEVER write or restart nginx!
        let existing_fc = fs::read_to_string(slot_dir.join("fullchain.pem"))
            .or_else(|_| fs::read_to_string(slot_dir.join("cert.pem")))
            .unwrap_or_default();
        let existing_pk = fs::read_to_string(slot_dir.join("privkey.pem")).unwrap_or_default();
        let existing_fp = parse_pem_chain(&existing_fc)
            .map(|p| p.sha256_fingerprint)
            .unwrap_or_default();
        if existing_fp == parsed.sha256_fingerprint
            && existing_pk.trim() == material.private_key_pem.trim()
        {
            return Ok("no-change(skipped-reload)".to_string());
        }

        // Collect all target directories: archive slot + mapped service cert folders
        let mut target_dirs = vec![slot_dir.clone()];
        if let Some(services) = slot_meta.get("services").and_then(|v| v.as_array()) {
            for svc in services {
                let subscriber = svc.get("subscriber").and_then(|v| v.as_str()).unwrap_or("");
                let service = svc.get("service").and_then(|v| v.as_str()).unwrap_or("");
                if !subscriber.is_empty() && !service.is_empty() {
                    let svc_dir = self.cert_root_dir.join(subscriber).join(service);
                    if svc_dir.is_dir() && !target_dirs.contains(&svc_dir) {
                        target_dirs.push(svc_dir);
                    }
                }
            }
        }

        // 1. Backup existing PEM files
        let backup_folder = backups_dir.join(format!("dsm7_{}_{}", slot_id, Utc::now().format("%Y%m%d%H%M%S")));
        fs::create_dir_all(&backup_folder)?;
        let mut rollback_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let file_names = ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"];

        for (idx, dir) in target_dirs.iter().enumerate() {
            for name in file_names {
                let f = dir.join(name);
                if f.exists() {
                    let data = fs::read(&f)?;
                    if idx == 0 {
                        fs::write(backup_folder.join(name), &data)?;
                    }
                    rollback_files.push((f, data));
                }
            }
        }

        // 2. Atomic write + strict 0400 permissions
        let chain_content = if parsed.chain_pem.trim().is_empty() {
            parsed.leaf_pem.as_bytes()
        } else {
            parsed.chain_pem.as_bytes()
        };

        for dir in &target_dirs {
            let writes = [
                ("cert.pem", parsed.leaf_pem.as_bytes()),
                ("chain.pem", chain_content),
                ("fullchain.pem", parsed.fullchain_pem.as_bytes()),
                ("privkey.pem", material.private_key_pem.as_bytes()),
            ];
            for (name, bytes) in writes {
                let dest = dir.join(name);
                atomic_write_file(&dest, bytes)?;
                let _ = set_mode_0400(&dest);
            }
        }

        // 3. Reload DSM 7 services; rollback if reload fails
        match self.run_reload() {
            Ok(note) => Ok(format!("slot {slot_id} ({} dirs), {note}", target_dirs.len())),
            Err(err) => {
                for (path, data) in rollback_files {
                    let _ = atomic_write_file(&path, &data);
                    let _ = set_mode_0400(&path);
                }
                Err(anyhow!("DSM 7 重载失败已回滚: {err}"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Mock Adapter (For macOS Local Multi-Node Demo & Automated Integration Tests)
// ---------------------------------------------------------------------------

pub struct MockAdapter {
    dir: PathBuf,
}

impl MockAdapter {
    pub fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("mock_certs");
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn seed_cert(&self, slot_id: &str, domains: &[String]) -> Result<LocalCertSummary> {
        let (cert_pem, key_pem) = generate_self_signed_cert(domains)?;
        let slot_dir = self.dir.join(slot_id);
        fs::create_dir_all(&slot_dir)?;
        fs::write(slot_dir.join("fullchain.pem"), &cert_pem)?;
        fs::write(slot_dir.join("privkey.pem"), &key_pem)?;
        let parsed = parse_pem_chain(&cert_pem)?;
        Ok(LocalCertSummary {
            local_id: slot_id.to_string(),
            source: "mock".to_string(),
            display_name: parsed.primary_domain.clone(),
            primary_domain: parsed.primary_domain,
            sans: parsed.sans,
            issuer: parsed.issuer,
            serial_hex: parsed.serial_hex,
            sha256: parsed.sha256_fingerprint,
            not_before: parsed.not_before.timestamp(),
            not_after: parsed.not_after.timestamp(),
            extra: "mock-slot".to_string(),
        })
    }
}

impl CertAdapter for MockAdapter {
    fn health(&self) -> AdapterHealth {
        AdapterHealth {
            adapter_name: "mock".to_string(),
            detected_path: self.dir.display().to_string(),
            writable: true,
            is_root: check_effective_root(),
            detail: "本地模拟证书源（开发/测试模式）".to_string(),
        }
    }

    fn list_certs(&self) -> Result<Vec<LocalCertSummary>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let fc = path.join("fullchain.pem");
            if !fc.exists() {
                continue;
            }
            let slot_id = entry.file_name().to_string_lossy().to_string();
            let pem_str = fs::read_to_string(&fc)?;
            if let Ok(parsed) = parse_pem_chain(&pem_str) {
                out.push(LocalCertSummary {
                    local_id: slot_id.clone(),
                    source: "mock".to_string(),
                    display_name: parsed.primary_domain.clone(),
                    primary_domain: parsed.primary_domain,
                    sans: parsed.sans,
                    issuer: parsed.issuer,
                    serial_hex: parsed.serial_hex,
                    sha256: parsed.sha256_fingerprint,
                    not_before: parsed.not_before.timestamp(),
                    not_after: parsed.not_after.timestamp(),
                    extra: format!("mock:{slot_id}"),
                });
            }
        }
        out.sort_by(|a, b| a.primary_domain.cmp(&b.primary_domain));
        Ok(out)
    }

    fn read_material(&self, local_id: &str) -> Result<CertMaterial> {
        let slot = self.dir.join(local_id);
        Ok(CertMaterial {
            fullchain_pem: fs::read_to_string(slot.join("fullchain.pem"))?,
            private_key_pem: fs::read_to_string(slot.join("privkey.pem"))?,
        })
    }

    fn apply_cert(&self, local_id: &str, material: &CertMaterial, backups_dir: &Path) -> Result<String> {
        let parsed = parse_pem_chain(&material.fullchain_pem)?;
        validate_private_key_pem(&material.private_key_pem)?;
        let slot = self.dir.join(local_id);
        if !slot.is_dir() || !slot.join("fullchain.pem").exists() {
            return Err(anyhow!(
                "本地不存在证书槽位 {local_id}，按安全规则拒绝新建"
            ));
        }

        let bk = backups_dir.join(format!("mock_{}_{}", local_id, Utc::now().format("%Y%m%d%H%M%S")));
        fs::create_dir_all(&bk)?;
        fs::copy(slot.join("fullchain.pem"), bk.join("fullchain.pem"))?;
        fs::copy(slot.join("privkey.pem"), bk.join("privkey.pem"))?;

        atomic_write_file(&slot.join("fullchain.pem"), parsed.fullchain_pem.as_bytes())?;
        atomic_write_file(&slot.join("privkey.pem"), material.private_key_pem.as_bytes())?;
        Ok(format!("mock-slot-updated:{local_id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn onepanel_v2_strict_match_update_and_reject_missing() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("agent.db");
        let sites_dir = tmp.path().join("sites");
        let ssl_dir = sites_dir.join("app.example.com").join("ssl");
        fs::create_dir_all(&ssl_dir).unwrap();

        let (old_cert, old_key) = generate_self_signed_cert(&["app.example.com".into()]).unwrap();
        let (new_cert, new_key) = generate_self_signed_cert(&["app.example.com".into()]).unwrap();
        fs::write(ssl_dir.join("fullchain.pem"), &old_cert).unwrap();
        fs::write(ssl_dir.join("privkey.pem"), &old_key).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE website_ssls (
                id INTEGER PRIMARY KEY,
                primary_domain TEXT,
                domains TEXT,
                pem TEXT,
                private_key TEXT,
                start_date TEXT,
                expire_date TEXT,
                updated_at TEXT,
                description TEXT,
                provider TEXT,
                dir TEXT,
                cert_path TEXT,
                private_key_path TEXT
            );
            CREATE TABLE websites (
                id INTEGER PRIMARY KEY,
                primary_domain TEXT,
                alias TEXT,
                website_ssl_id INTEGER,
                site_dir TEXT
            );
            "#,
        )
        .unwrap();
        conn.execute(
            "INSERT INTO website_ssls (id, primary_domain, domains, pem, private_key, description, provider, dir) VALUES (10, 'app.example.com', 'app.example.com', ?1, ?2, 'prod', 'manual', '')",
            params![old_cert, old_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO websites (id, primary_domain, alias, website_ssl_id, site_dir) VALUES (1, 'app.example.com', 'app.example.com', 10, '/')",
            [],
        )
        .unwrap();
        drop(conn);

        let adapter = OnePanelV2Adapter::from_paths(db_path.clone(), sites_dir, "none".into());
        let certs = adapter.list_certs().unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].local_id, "1p_10");

        let backups = tmp.path().join("backups");
        fs::create_dir_all(&backups).unwrap();

        // Missing slot MUST be rejected
        assert!(adapter
            .apply_cert(
                "1p_999",
                &CertMaterial {
                    fullchain_pem: new_cert.clone(),
                    private_key_pem: new_key.clone(),
                },
                &backups
            )
            .is_err());

        // Existing slot updates both DB and physical files
        adapter
            .apply_cert(
                "1p_10",
                &CertMaterial {
                    fullchain_pem: new_cert.clone(),
                    private_key_pem: new_key.clone(),
                },
                &backups
            )
            .unwrap();

        let after = adapter.read_material("1p_10").unwrap();
        assert_eq!(
            parse_pem_chain(&after.fullchain_pem).unwrap().sha256_fingerprint,
            parse_pem_chain(&new_cert).unwrap().sha256_fingerprint
        );
        assert_eq!(
            parse_pem_chain(&fs::read_to_string(ssl_dir.join("fullchain.pem")).unwrap())
                .unwrap()
                .sha256_fingerprint,
            parse_pem_chain(&new_cert).unwrap().sha256_fingerprint
        );
    }

    #[test]
    fn dsm7_archive_strict_match_and_atomic_replace() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("_archive");
        let slot = archive.join("AbC123");
        let svc_dir = tmp.path().join("system").join("default");
        fs::create_dir_all(&slot).unwrap();
        fs::create_dir_all(&svc_dir).unwrap();

        let (old_cert, old_key) = generate_self_signed_cert(&["nas.example.com".into()]).unwrap();
        let (new_cert, new_key) = generate_self_signed_cert(&["nas.example.com".into()]).unwrap();

        fs::write(slot.join("cert.pem"), &old_cert).unwrap();
        fs::write(slot.join("fullchain.pem"), &old_cert).unwrap();
        fs::write(slot.join("privkey.pem"), &old_key).unwrap();
        fs::write(
            archive.join("INFO"),
            r#"{"AbC123":{"desc":"HomeNAS","services":[{"subscriber":"system","service":"default"}]}}"#,
        )
        .unwrap();

        let adapter = Dsm7Adapter::from_paths(archive.clone(), tmp.path().to_path_buf(), "none".into());
        let listed = adapter.list_certs().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].local_id, "dsm_AbC123");

        let backups = tmp.path().join("backups");
        fs::create_dir_all(&backups).unwrap();

        // Missing slot rejected
        assert!(adapter
            .apply_cert(
                "dsm_NOPE99",
                &CertMaterial {
                    fullchain_pem: new_cert.clone(),
                    private_key_pem: new_key.clone(),
                },
                &backups
            )
            .is_err());

        // Existing slot replaced across archive + linked service directory
        adapter
            .apply_cert(
                "dsm_AbC123",
                &CertMaterial {
                    fullchain_pem: new_cert.clone(),
                    private_key_pem: new_key.clone(),
                },
                &backups
            )
            .unwrap();

        let updated_fp = parse_pem_chain(&fs::read_to_string(svc_dir.join("fullchain.pem")).unwrap())
            .unwrap()
            .sha256_fingerprint;
        assert_eq!(
            updated_fp,
            parse_pem_chain(&new_cert).unwrap().sha256_fingerprint
        );
    }
}
