use sha2::{Digest, Sha256};
use std::env;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveBackendKind {
    Google,
    Mock,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub public_base_url: String,
    pub database_path: String,
    pub owner_password_hash: String,
    pub session_secret: String,
    pub drive_backend: DriveBackendKind,
    pub google_client_id: String,
    pub google_client_secret: String,
    pub drive_refresh_token: Option<String>,
    pub drive_root_folder_id: Option<String>,
    pub url_allowlist: Vec<String>,
    pub default_delegation_days: u32,
    pub lease_duration_secs: i64,
    pub max_lease_renewals: u32,
    pub rate_limit_default_per_min: u32,
    pub rate_limit_inbox_version_per_min: u32,
    pub forbidden_keywords_extra: Vec<String>,
    pub wakeup_service_url: Option<String>,
    pub wakeup_api_key: String,
    pub wakeup_cooldown_secs: u64,
}

impl AppConfig {
    /// Load configuration from environment variables (reading `.env` if present).
    pub fn from_env() -> Self {
        let _ = dotenvy::dotenv();

        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(8080);

        let raw_base =
            env::var("PUBLIC_BASE_URL").unwrap_or_else(|_| format!("http://127.0.0.1:{port}"));
        let trimmed = raw_base.trim().trim_end_matches('/');
        let public_base_url =
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                trimmed.to_string()
            } else {
                format!("https://{trimmed}")
            };

        let database_path =
            env::var("DATABASE_PATH").unwrap_or_else(|_| "./data/bridge_v2.db".to_string());

        let owner_password_hash = if let Ok(h) = env::var("OWNER_PASSWORD_HASH") {
            h.trim()
                .strip_prefix("sha256:")
                .unwrap_or(h.trim())
                .to_ascii_lowercase()
        } else {
            let plain = env::var("OWNER_PASSWORD").unwrap_or_else(|_| {
                tracing::warn!("OWNER_PASSWORD not set! Using dev default — set OWNER_PASSWORD in production.");
                "owner_dev_password_change_me".to_string()
            });
            sha256_hex(plain.as_bytes())
        };

        let session_secret = env::var("SESSION_SECRET").unwrap_or_else(|_| {
            tracing::warn!("SESSION_SECRET not set! Using ephemeral random session secret.");
            uuid::Uuid::new_v4().simple().to_string()
                + &uuid::Uuid::new_v4().simple().to_string()
        });

        let drive_backend = match env::var("DRIVE_BACKEND")
            .unwrap_or_else(|_| "google".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "mock" => DriveBackendKind::Mock,
            _ => DriveBackendKind::Google,
        };

        let google_client_id = env::var("GOOGLE_CLIENT_ID").unwrap_or_default().trim().to_string();
        let google_client_secret = env::var("GOOGLE_CLIENT_SECRET").unwrap_or_default().trim().to_string();
        let drive_refresh_token = env::var("DRIVE_REFRESH_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let drive_root_folder_id = env::var("DRIVE_ROOT_FOLDER_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let url_allowlist = env::var("URL_ALLOWLIST")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let default_delegation_days = env::var("DEFAULT_DELEGATION_DAYS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(7)
            .clamp(1, 30);

        let lease_duration_secs = env::var("LEASE_DURATION_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(1800)
            .max(1);

        let max_lease_renewals = env::var("MAX_LEASE_RENEWALS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(2);

        let rate_limit_default_per_min = env::var("RATE_LIMIT_DEFAULT_PER_MIN")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(120)
            .max(10);

        let rate_limit_inbox_version_per_min = env::var("RATE_LIMIT_INBOX_VERSION_PER_MIN")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(600)
            .max(60);

        let forbidden_keywords_extra = env::var("FORBIDDEN_KEYWORDS_EXTRA")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let wakeup_service_url = env::var("WAKEUP_SERVICE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());

        let wakeup_api_key = env::var("WAKEUP_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();

        let wakeup_cooldown_secs = env::var("WAKEUP_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(20)
            .clamp(3, 600);

        Self {
            host,
            port,
            public_base_url,
            database_path,
            owner_password_hash,
            session_secret,
            drive_backend,
            google_client_id,
            google_client_secret,
            drive_refresh_token,
            drive_root_folder_id,
            url_allowlist,
            default_delegation_days,
            lease_duration_secs,
            max_lease_renewals,
            rate_limit_default_per_min,
            rate_limit_inbox_version_per_min,
            forbidden_keywords_extra,
            wakeup_service_url,
            wakeup_api_key,
            wakeup_cooldown_secs,
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
