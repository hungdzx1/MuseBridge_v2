use crate::config::{sha256_hex, AppConfig};
use crate::db::Db;
use crate::error::ApiError;
use crate::models::{Agent, AgentRole, AgentStatus};
use crate::rate_limit::RateLimiter;
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap},
};
use base64::{engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD}, Engine};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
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
        let raw_token = extract_raw_agent_token(&parts.headers)?;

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

/// Normalize & extract an agent token from `Authorization` (`Bearer ...`, `BEARER ...`,
/// `Bearer Bearer ...`, `Basic ...`, raw) or `X-API-Key` / `X-Bridge-Token` / `X-Muse-Token`.
pub fn extract_raw_agent_token(headers: &HeaderMap) -> Result<String, ApiError> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_val.trim();
        if let Some(b64_part) = strip_prefix_ignore_ascii_case(trimmed, "basic ") {
            if let Ok(decoded) = BASE64_STD.decode(b64_part.trim()) {
                if let Ok(as_str) = std::str::from_utf8(&decoded) {
                    let candidate = match as_str.split_once(':') {
                        Some((_, pass)) if !pass.trim().is_empty() => pass.trim(),
                        Some((user, _)) => user.trim(),
                        None => as_str.trim(),
                    };
                    let clean = strip_quotes_and_bearer(candidate);
                    if !clean.is_empty() {
                        return Ok(clean);
                    }
                }
            }
        }
        let clean = strip_quotes_and_bearer(trimmed);
        if !clean.is_empty() {
            return Ok(clean);
        }
        return Err(ApiError::unauthorized("Token không đúng định dạng Bearer"));
    }

    for hdr in ["x-api-key", "x-bridge-token", "x-muse-token"] {
        if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
            let clean = strip_quotes_and_bearer(val);
            if !clean.is_empty() {
                return Ok(clean);
            }
        }
    }

    Err(ApiError::unauthorized("Thiếu Authorization Bearer token"))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn strip_quotes_and_bearer(raw: &str) -> String {
    let mut cur = raw.trim();
    loop {
        cur = cur.trim();
        if (cur.starts_with('"') && cur.ends_with('"') && cur.len() >= 2)
            || (cur.starts_with('\'') && cur.ends_with('\'') && cur.len() >= 2)
        {
            cur = &cur[1..cur.len() - 1];
            continue;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(cur, "bearer ") {
            cur = rest;
            continue;
        }
        break;
    }
    cur.trim().to_string()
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
        // Check if someone passed an agent token to an Owner endpoint -> 403
        if parts.headers.contains_key(header::AUTHORIZATION)
            || parts.headers.contains_key("x-api-key")
            || parts.headers.contains_key("x-bridge-token")
            || parts.headers.contains_key("x-muse-token")
        {
            return Err(ApiError::forbidden(
                "Kênh quản trị Owner không chấp nhận token của Manager/Worker",
            ));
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

fn keystream_xor(secret: &str, nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (idx, chunk) in data.chunks(32).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(secret.as_bytes());
        hasher.update(b"|token_enc|");
        hasher.update(nonce);
        hasher.update(&(idx as u32).to_be_bytes());
        let mask = hasher.finalize();
        for (b, m) in chunk.iter().zip(mask.iter()) {
            out.push(b ^ m);
        }
    }
    out
}

pub fn encrypt_token_for_owner(secret: &str, raw_token: &str) -> String {
    let nonce = *uuid::Uuid::new_v4().as_bytes();
    let ct = keystream_xor(secret, &nonce, raw_token.as_bytes());
    let mut mac_input = Vec::with_capacity(nonce.len() + ct.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ct);
    let tag = sign_hmac(secret, &mac_input);
    format!("v1.{}.{}.{}", hex::encode(nonce), hex::encode(ct), tag)
}

pub fn decrypt_token_for_owner(secret: &str, encoded: &str) -> Option<String> {
    let mut parts = encoded.split('.');
    if parts.next()? != "v1" {
        return None;
    }
    let nonce = hex::decode(parts.next()?).ok()?;
    let ct = hex::decode(parts.next()?).ok()?;
    let tag = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let mut mac_input = Vec::with_capacity(nonce.len() + ct.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ct);
    let expected_tag = sign_hmac(secret, &mac_input);
    if !constant_time_eq(tag.as_bytes(), expected_tag.as_bytes()) {
        return None;
    }
    let pt = keystream_xor(secret, &nonce, &ct);
    String::from_utf8(pt).ok()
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
