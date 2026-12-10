use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{anyhow, Context, Result};
use argon2::password_hash::rand_core::OsRng as ArgonRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use chrono::Utc;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const MAX_LOGIN_FAILURES: usize = 5;
const LOCKOUT_WINDOW_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTotpSetup {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

/// Hash password using Argon2id with random salt.
pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 {
        return Err(anyhow!("密码长度至少 8 位"));
    }
    let salt = SaltString::generate(&mut ArgonRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("password hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Verify plaintext password against Argon2id hash string.
pub fn verify_password(password: &str, hash_str: &str) -> Result<bool> {
    let parsed =
        PasswordHash::new(hash_str).map_err(|e| anyhow!("invalid stored password hash: {e}"))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Generate a new 160-bit Base32 TOTP secret (RFC 6238 compliant).
pub fn generate_totp_secret() -> String {
    let mut raw = [0u8; 20];
    OsRng.fill_bytes(&mut raw);
    BASE32_NOPAD.encode(&raw)
}

/// Build `otpauth://` URI and crisp monochrome SVG QR code for Authenticator apps.
pub fn build_totp_setup(username: &str, secret_base32: &str) -> Result<PendingTotpSetup> {
    let clean_user = username.trim();
    let label = if clean_user.is_empty() {
        "admin"
    } else {
        clean_user
    };
    let otpauth_uri = format!(
        "otpauth://totp/3PonSSLSync:{label}?secret={secret_base32}&issuer=3PonSSLSync&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    );
    let code = QrCode::new(otpauth_uri.as_bytes())
        .map_err(|e| anyhow!("failed to encode TOTP QR code: {e:?}"))?;
    let qr_svg = code
        .render::<svg::Color>()
        .min_dimensions(180, 180)
        .max_dimensions(200, 200)
        .dark_color(svg::Color("#15221F"))
        .light_color(svg::Color("#FFFFFF"))
        .quiet_zone(true)
        .build();

    Ok(PendingTotpSetup {
        secret_base32: secret_base32.to_string(),
        otpauth_uri,
        qr_svg,
    })
}

/// Compute 6-digit RFC 6238 TOTP code for a given Base32 secret and Unix step.
pub fn totp_code_for_step(secret_base32: &str, step: u64) -> Result<String> {
    let normalized = secret_base32
        .trim()
        .to_uppercase()
        .replace([' ', '-'], "");
    let key = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .context("invalid Base32 TOTP secret")?;
    let mut mac = HmacSha1::new_from_slice(&key).map_err(|_| anyhow!("invalid HMAC-SHA1 key"))?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset] & 0x7f)) << 24)
        | ((u32::from(digest[offset + 1])) << 16)
        | ((u32::from(digest[offset + 2])) << 8)
        | u32::from(digest[offset + 3]);
    let otp = binary % 10u32.pow(TOTP_DIGITS);
    Ok(format!("{otp:06}"))
}

/// Verify a 6-digit TOTP code against current time (±1 step skew tolerance) and return the matched step.
/// Also prevents reusing the same or older step (`last_used_step`).
pub fn verify_totp_code(
    secret_base32: &str,
    code: &str,
    now_unix_secs: u64,
    last_used_step: Option<u64>,
) -> Result<u64> {
    let trimmed = code.trim().replace(' ', "");
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!("OTP 必须为 6 位数字"));
    }

    let current_step = now_unix_secs / TOTP_PERIOD_SECS;
    for delta in [-1i64, 0, 1] {
        let candidate_step = (current_step as i64 + delta).max(0) as u64;
        if let Some(prev) = last_used_step {
            if candidate_step <= prev {
                continue;
            }
        }
        let expected = totp_code_for_step(secret_base32, candidate_step)?;
        if expected.as_bytes().ct_eq(trimmed.as_bytes()).into() {
            return Ok(candidate_step);
        }
    }

    Err(anyhow!("OTP 动态口令无效或已过期"))
}

/// Simple in-memory rate limiter for failed logins per client key (username/IP).
#[derive(Default)]
pub struct LoginRateLimiter {
    attempts: Mutex<HashMap<String, Vec<i64>>>,
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_allowed(&self, key: &str) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut map = self.attempts.lock().map_err(|_| anyhow!("rate limiter poisoned"))?;
        if let Some(times) = map.get_mut(key) {
            times.retain(|t| now - *t < LOCKOUT_WINDOW_SECS);
            if times.len() >= MAX_LOGIN_FAILURES {
                return Err(anyhow!("登录失败次数过多，请 5 分钟后重试"));
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str) {
        let now = Utc::now().timestamp();
        if let Ok(mut map) = self.attempts.lock() {
            let entry = map.entry(key.to_string()).or_default();
            entry.retain(|t| now - *t < LOCKOUT_WINDOW_SECS);
            entry.push(now);
        }
    }

    pub fn clear(&self, key: &str) {
        if let Ok(mut map) = self.attempts.lock() {
            map.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let hash = hash_password("Str0ngP@ss!").unwrap();
        assert!(verify_password("Str0ngP@ss!", &hash).unwrap());
        assert!(!verify_password("wrong-pass", &hash).unwrap());
    }

    #[test]
    fn totp_rfc6238_and_replay_rejection() {
        // RFC 6238 ASCII secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        // T = 59s => step 1 => 6-digit RFC 6238 SHA1 value ends with 287082
        let code = totp_code_for_step(secret, 1).unwrap();
        assert_eq!(code, "287082");

        let matched = verify_totp_code(secret, "287082", 59, None).unwrap();
        assert_eq!(matched, 1);

        // Same step cannot be reused
        assert!(verify_totp_code(secret, "287082", 59, Some(1)).is_err());

        // QR SVG renders cleanly
        let setup = build_totp_setup("admin", secret).unwrap();
        assert!(setup.qr_svg.contains("<svg"));
    }
}
