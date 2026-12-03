use crate::auth::{
    create_owner_session_token, decrypt_token_for_owner, verify_owner_password, AuthOwner,
    OWNER_COOKIE_NAME,
};
use crate::error::ApiError;
use crate::models::{AgentRole, AgentStatus};
use crate::templates::list_templates;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const ADMIN_HTML: &str = include_str!("../../web/admin.html");

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateAgentRequest {
    pub display_name: String,
    pub role: AgentRole,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub trust_level: u8,
    #[serde(default = "default_max_conc")]
    pub max_concurrent_tasks: u32,
}

fn default_max_conc() -> u32 {
    2
}

#[derive(Debug, Deserialize)]
pub struct UpdateAgentRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub trust_level: Option<u8>,
    #[serde(default)]
    pub max_concurrent_tasks: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct RotateTokenRequest {
    #[serde(default)]
    pub reactivate: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateDelegationRequest {
    pub agent_id: String,
    pub template_ids: Vec<String>,
    #[serde(default)]
    pub trust_level: u8,
    #[serde(default)]
    pub duration_days: Option<u32>,
    #[serde(default)]
    pub duration_secs: Option<i64>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminTasksQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct AdminAuditQuery {
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct GlobalStopRequest {
    pub enabled: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OwnerNoteRequest {
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct OAuthCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub async fn admin_page() -> Html<&'static str> {
    Html(ADMIN_HTML)
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !verify_owner_password(&state.config, &payload.password) {
        let _ = state.db.append_audit(
            "owner",
            "owner_login_failed",
            None,
            json!({ "reason": "wrong_password" }),
        );
        return Err(ApiError::unauthorized("Sai mật khẩu Owner"));
    }

    let tok = create_owner_session_token(&state.config.session_secret, 86400);
    let secure_attr = if state.config.public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!("{OWNER_COOKIE_NAME}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{secure_attr}");

    let _ = state
        .db
        .append_audit("owner", "owner_login", None, json!({}));

    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&cookie)
            .map_err(|e| ApiError::internal(e.to_string()))?,
    );

    Ok((StatusCode::OK, headers, Json(json!({ "ok": true }))))
}

pub async fn logout() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        header::HeaderValue::from_static(
            "mb2_owner_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        ),
    );
    (StatusCode::OK, headers, Json(json!({ "ok": true })))
}

pub async fn owner_me(_auth: AuthOwner) -> impl IntoResponse {
    Json(json!({ "ok": true, "role": "owner" }))
}

pub async fn overview(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (global_stop, global_stop_reason) = state.db.get_global_stop()?;
    let agents = state.db.list_agents()?;
    let tasks = state.db.list_tasks_filtered(None, None, None, None, None, 50)?;
    let drive = match state.drive.account_info().await {
        Ok(info) => json!(info),
        Err(e) => json!({
            "connected": false,
            "backend": state.drive.backend_name(),
            "error": e.message,
        }),
    };
    let templates = list_templates();
    let wakeup_service = state.wakeup.health().await;

    Ok(Json(json!({
        "global_stop": global_stop,
        "global_stop_reason": global_stop_reason,
        "drive": drive,
        "wakeup_service": wakeup_service,
        "agents_count": agents.len(),
        "tasks_recent_count": tasks.len(),
        "templates": templates,
        "config": {
            "default_delegation_days": state.config.default_delegation_days,
            "lease_duration_secs": state.config.lease_duration_secs,
            "max_lease_renewals": state.config.max_lease_renewals,
            "wakeup_cooldown_secs": state.config.wakeup_cooldown_secs,
        }
    })))
}

pub async fn list_agents(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agents = state.db.list_agents()?;
    Ok(Json(json!({ "agents": agents })))
}

pub async fn create_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Json(payload): Json<CreateAgentRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let (agent, raw_token) = state.db.create_agent(
        &payload.display_name,
        payload.role,
        &payload.capabilities,
        payload.trust_level,
        payload.max_concurrent_tasks,
        &state.config.session_secret,
        &auth.actor,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "agent": agent,
            "token": raw_token,
            "warning": "Hãy copy và dán ngay vào Secure Vault của tài khoản Muse này (có thể bấm 'Xem Token' lại trên bảng Agents nếu cần)"
        })),
    ))
}

pub async fn update_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
    Json(payload): Json<UpdateAgentRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent = state.db.update_agent(
        &id,
        payload.display_name.as_deref(),
        payload.capabilities.as_deref(),
        payload.trust_level,
        payload.max_concurrent_tasks,
        &auth.actor,
    )?;
    Ok(Json(json!({ "agent": agent })))
}

pub async fn pause_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent = state
        .db
        .set_agent_status(&id, AgentStatus::Paused, &auth.actor)?;
    Ok(Json(json!({ "agent": agent })))
}

pub async fn resume_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent = state
        .db
        .set_agent_status(&id, AgentStatus::Active, &auth.actor)?;
    Ok(Json(json!({ "agent": agent })))
}

pub async fn revoke_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent = state
        .db
        .set_agent_status(&id, AgentStatus::Revoked, &auth.actor)?;
    Ok(Json(json!({ "agent": agent })))
}

pub async fn rotate_agent_token(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
    payload: Option<Json<RotateTokenRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let reactivate = payload.map(|p| p.reactivate).unwrap_or(true);
    let (agent, raw_token) = state.db.rotate_agent_token(
        &id,
        reactivate,
        &state.config.session_secret,
        &auth.actor,
    )?;
    Ok(Json(json!({
        "agent": agent,
        "token": raw_token,
        "warning": "Đã cấp token mới — hãy cập nhật vào Secure Vault của tài khoản Muse này"
    })))
}

pub async fn get_agent_token(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (agent, token_enc) = state
        .db
        .get_agent_token_enc(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

    if token_enc.trim().is_empty() {
        return Err(ApiError::not_found(
            "Agent này được tạo trước khi bật tính năng lưu token — hãy bấm 'Cấp lại Token' để tạo token mới có thể xem lại",
        ));
    }

    let raw_token = decrypt_token_for_owner(&state.config.session_secret, &token_enc).ok_or_else(|| {
        ApiError::bad_request(
            "token_decrypt_failed",
            "Không giải mã được token (SESSION_SECRET có thể đã thay đổi sau khi tạo agent — hãy bấm 'Cấp lại Token')",
        )
    })?;

    let _ = state.db.append_audit(
        &auth.actor,
        "agent_token_viewed",
        Some(&id),
        json!({ "display_name": agent.display_name }),
    );

    Ok(Json(json!({
        "agent_id": agent.agent_id,
        "display_name": agent.display_name,
        "token": raw_token,
    })))
}

pub async fn delete_agent(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent = state.db.delete_agent(&id, &auth.actor)?;
    Ok(Json(json!({
        "deleted": true,
        "agent": agent,
    })))
}

pub async fn list_delegations(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
) -> Result<Json<serde_json::Value>, ApiError> {
    let list = state.db.list_delegations(None)?;
    Ok(Json(json!({ "delegations": list })))
}

pub async fn create_delegation(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Json(payload): Json<CreateDelegationRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if payload.template_ids.is_empty() {
        return Err(ApiError::bad_request(
            "empty_templates",
            "Phải chọn ít nhất 1 template_id",
        ));
    }
    let duration_secs = if let Some(s) = payload.duration_secs {
        s.max(1)
    } else {
        let days = payload
            .duration_days
            .unwrap_or(state.config.default_delegation_days)
            .clamp(1, 30);
        i64::from(days) * 86400
    };

    let del = state.db.create_delegation(
        &payload.agent_id,
        &payload.template_ids,
        payload.trust_level,
        duration_secs,
        &payload.note,
        &auth.actor,
    )?;

    Ok((StatusCode::CREATED, Json(json!({ "delegation": del }))))
}

pub async fn revoke_delegation(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let del = state.db.revoke_delegation(&id, &auth.actor)?;
    Ok(Json(json!({ "delegation": del })))
}

pub async fn admin_list_tasks(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Query(q): Query<AdminTasksQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tasks = state.db.list_tasks_filtered(
        None,
        q.assigned_to.as_deref().filter(|s| !s.is_empty()),
        q.display_name.as_deref().filter(|s| !s.is_empty()),
        q.status.as_deref().filter(|s| !s.is_empty()),
        q.template_id.as_deref().filter(|s| !s.is_empty()),
        q.limit.unwrap_or(50),
    )?;
    Ok(Json(json!({ "tasks": tasks })))
}

pub async fn admin_get_task(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let detail = state
        .db
        .get_task_detail(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
    Ok(Json(serde_json::to_value(detail).unwrap_or_default()))
}

pub async fn admin_cancel_task(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
    payload: Option<Json<OwnerNoteRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let note = payload
        .map(|Json(p)| p.note)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Owner hủy task".to_string());
    let task = state.db.owner_cancel_task(&id, &auth.actor, &note)?;
    Ok(Json(json!({ "task": task })))
}

pub async fn admin_approve_task(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
    payload: Option<Json<OwnerNoteRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let note = payload.map(|Json(p)| p.note).unwrap_or_default();
    let task = state.db.owner_approve_task(&id, &auth.actor, &note)?;
    state.wakeup.trigger_async(
        state.db.clone(),
        state.config.session_secret.clone(),
        task.assigned_to.clone(),
        format!("owner_approved:{}", task.task_id),
    );
    Ok(Json(json!({ "task": task })))
}

pub async fn admin_audit_logs(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Query(q): Query<AdminAuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let logs = state.db.list_audit_logs(
        q.actor.as_deref().filter(|s| !s.is_empty()),
        q.action.as_deref().filter(|s| !s.is_empty()),
        q.limit.unwrap_or(100),
    )?;
    Ok(Json(json!({ "audit_logs": logs })))
}

pub async fn set_global_stop(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Json(payload): Json<GlobalStopRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .db
        .set_global_stop(payload.enabled, payload.reason.as_deref(), &auth.actor)?;
    Ok(Json(json!({
        "global_stop": payload.enabled,
        "reason": payload.reason
    })))
}

pub async fn google_oauth_start(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
) -> Result<impl IntoResponse, ApiError> {
    let Some(ref g) = state.google_drive else {
        return Err(ApiError::bad_request(
            "mock_drive_active",
            "Server đang chạy chế độ Mock Drive",
        ));
    };
    let oauth_state = uuid::Uuid::new_v4().simple().to_string();
    state.db.set_kv("oauth_pending_state", &oauth_state)?;
    let url = g.build_oauth_authorize_url(&oauth_state)?;
    Ok(Redirect::temporary(&url).into_response())
}

#[derive(Debug, Deserialize)]
pub struct OAuthCallbackFullQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub async fn google_oauth_callback(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Query(q): Query<OAuthCallbackFullQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(err) = q.error {
        return Err(ApiError::storage_unavailable(format!(
            "Google OAuth bị từ chối: {err}"
        )));
    }
    let code = q
        .code
        .ok_or_else(|| ApiError::bad_request("missing_code", "Thiếu authorization code"))?;

    let expected_state = state.db.get_kv("oauth_pending_state")?.unwrap_or_default();
    if expected_state.is_empty() || q.state.as_deref() != Some(expected_state.as_str()) {
        return Err(ApiError::bad_request(
            "invalid_oauth_state",
            "OAuth state không khớp",
        ));
    }
    let _ = state.db.set_kv("oauth_pending_state", "");

    let Some(ref g) = state.google_drive else {
        return Err(ApiError::bad_request(
            "mock_drive_active",
            "Server đang chạy chế độ Mock Drive",
        ));
    };
    g.exchange_oauth_code(&code).await?;
    Ok(Redirect::temporary("/admin").into_response())
}

#[derive(Debug, Deserialize)]
pub struct UpdateAgentWakeupRequest {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub cookie: Option<String>,
    #[serde(default)]
    pub clear_cookie: bool,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub clear_proxy: bool,
    #[serde(default = "default_skip_if_busy")]
    pub skip_if_busy: bool,
}

fn default_skip_if_busy() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct TestProxyRequest {
    #[serde(default)]
    pub proxy_url: Option<String>,
}

pub async fn update_agent_wakeup(
    State(state): State<Arc<AppState>>,
    auth: AuthOwner,
    Path(id): Path<String>,
    Json(payload): Json<UpdateAgentWakeupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let info = state.db.upsert_agent_wakeup(
        &id,
        payload.enabled,
        payload.cookie.as_deref(),
        payload.clear_cookie,
        payload.proxy_url.as_deref(),
        payload.clear_proxy,
        payload.skip_if_busy,
        &state.config.session_secret,
        &auth.actor,
    )?;
    Ok(Json(json!({ "ok": true, "wakeup": info })))
}

pub async fn test_agent_wakeup(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = state
        .wakeup
        .trigger_now(&state.db, &state.config.session_secret, &id, "owner_manual_test")
        .await?;
    Ok(Json(result))
}

pub async fn test_wakeup_proxy(
    State(state): State<Arc<AppState>>,
    _auth: AuthOwner,
    Json(payload): Json<TestProxyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = state
        .wakeup
        .test_proxy(payload.proxy_url.as_deref())
        .await?;
    Ok(Json(result))
}

/// Explicit guard so if any Manager/Worker hits `/delegations`, server returns 403 (§2.2).
pub async fn forbidden_delegations_for_agent() -> ApiError {
    ApiError::forbidden("Chỉ kênh Owner mới có quyền xem/tạo/sửa/xóa delegation")
}
