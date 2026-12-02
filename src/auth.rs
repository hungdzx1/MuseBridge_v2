use crate::config::{sha256_hex, AppConfig};
use crate::db::Db;
use crate::error::ApiError;
use crate::models::{Agent, AgentRole, AgentStatus};
use crate::rate_limit::RateLimiter;
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

pub const OWNER_COOKIE_NAME: &str = "mb2_owner_session";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    InboxRead,
    TaskCreate,
    TaskClaim,
    TaskProgress,
    TaskSubmit,
    TaskReview,
    FileUpload,
    HeartbeatWrite,
}

pub trait HasAppState {
    fn db(&self) -> &Db;
    fn config(&self) -> &AppConfig;
    fn rate_limiter(&self) -> &RateLimiter;
}

impl<T: HasAppState> HasAppState for Arc<T> {
    fn db(&self) -> &Db {
        (**self).db()
    }

    fn config(&self) -> &AppConfig {
        (**self).config()
    }

    fn rate_limiter(&self) -> &RateLimiter {
        (**self).rate_limiter()
    }
}

/// Authenticated agent extracted from `Authorization: Bearer <token>`.
/// Token hash is compared in constant time; revoked agents fail with 401.
#[derive(Debug, Clone)]
pub struct AuthAgent {
    pub agent: Agent,
}

impl AuthAgent {
    pub fn require_scope(&self, scope: Scope) -> Result<(), ApiError> {
        let allowed = match self.agent.role {
            AgentRole::Manager => matches!(
                scope,
                Scope::InboxRead
                    | Scope::TaskCreate
                    | Scope::TaskReview
                    | Scope::FileUpload
                    | Scope::HeartbeatWrite
            ),
            AgentRole::Worker => matches!(
                scope,
                Scope::InboxRead
                    | Scope::TaskClaim
                    | Scope::TaskProgress
                    | Scope::TaskSubmit
                    | Scope::FileUpload
                    | Scope::HeartbeatWrite
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "Token không có quyền thực hiện thao tác này",
            ))
        }
    }
}

impl<S> FromRequestParts<S> for AuthAgent
where
    S: HasAppState + Send + Sync + 'static,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("Thiếu Authorization Bearer token"))?;

        let raw_token = auth_header
            .strip_prefix("Bearer ")
            .or_else(|| auth_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ApiError::unauthorized("Token không đúng định dạng Bearer"))?;

        let computed_hash = sha256_hex(raw_token.as_bytes());
        let found = state.db().find_agent_by_token_hash(&computed_hash)?;
        let (agent, stored_hash) =
            found.ok_or_else(|| ApiError::unauthorized("Token không hợp lệ"))?;

        if !constant_time_eq(computed_hash.as_bytes(), stored_hash.as_bytes()) {
            return Err(ApiError::unauthorized("Token không hợp lệ"));
        }

        if agent.status == AgentStatus::Revoked {
            return Err(ApiError::unauthorized("Token của agent đã bị thu hồi"));
        }

        let path = parts.uri.path();
        state
            .rate_limiter()
            .check_and_record(&agent.agent_id, path)?;

        Ok(AuthAgent { agent })
    }
}

/// Authenticated Owner extracted from signed HttpOnly session cookie.
/// Rejects agent Bearer tokens explicitly with 403 (§2.2 & §4.1).
#[derive(Debug, Clone)]
pub struct AuthOwner {
    pub actor: String,
}

impl<S> FromRequestParts<S> for AuthOwner
where
    S: HasAppState + Send + Sync + 'static,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Check if someone passed an agent Bearer token to an Owner endpoint -> 403
        if let Some(auth_val) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if auth_val.starts_with("Bearer ") || auth_val.starts_with("bearer ") {
                return Err(ApiError::forbidden(
                    "Kênh quản trị Owner không chấp nhận token của Manager/Worker",
                ));
            }
        }

        let cookie_header = parts
            .headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("Yêu cầu đăng nhập kênh Owner"))?;

        let token = extract_cookie(cookie_header, OWNER_COOKIE_NAME)
            .ok_or_else(|| ApiError::unauthorized("Chưa có phiên đăng nhập Owner"))?;

        verify_owner_session_token(&state.config().session_secret, token)
            .ok_or_else(|| ApiError::unauthorized("Phiên đăng nhập Owner không hợp lệ hoặc đã hết hạn"))?;

        Ok(AuthOwner {
            actor: "owner".to_string(),
        })
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_owner_password(cfg: &AppConfig, password_input: &str) -> bool {
    let input_hash = sha256_hex(password_input.as_bytes());
    constant_time_eq(input_hash.as_bytes(), cfg.owner_password_hash.as_bytes())
}

pub fn create_owner_session_token(secret: &str, ttl_secs: i64) -> String {
    let exp = Utc::now().timestamp() + ttl_secs;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let payload = format!("owner|{exp}|{nonce}");
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let sig = sign_hmac(secret, payload_b64.as_bytes());
    format!("{payload_b64}.{sig}")
}

pub fn verify_owner_session_token(secret: &str, token: &str) -> Option<()> {
    let (payload_b64, sig) = token.split_once('.')?;
    let expected_sig = sign_hmac(secret, payload_b64.as_bytes());
    if !constant_time_eq(sig.as_bytes(), expected_sig.as_bytes()) {
        return None;
    }
    let raw_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let raw = String::from_utf8(raw_bytes).ok()?;
    let mut parts = raw.split('|');
    let who = parts.next()?;
    let exp: i64 = parts.next()?.parse().ok()?;
    if who != "owner" || Utc::now().timestamp() > exp {
        return None;
    }
    Some(())
}

fn sign_hmac(secret: &str, data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}
