use crate::auth::{AuthAgent, Scope};
use crate::error::{parse_json_bytes, ApiError};
use crate::models::{AgentRole, AgentStatus, Task, TaskStatus};
use crate::security::scan_possible_secret;
use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct ProgressRequest {
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct ReasonRequest {
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct SubmitRequest {
    #[serde(default)]
    pub result_note: String,
}

pub async fn get_inbox(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require_scope(Scope::InboxRead)?;
    if auth.agent.role != AgentRole::Worker {
        // Spec §13.1 #2: Manager reading Worker inbox returns 404
        return Err(ApiError::not_found("Không tìm thấy inbox worker"));
    }

    let tasks = state.db.list_worker_inbox(&auth.agent.agent_id)?;
    let (global_stop, reason) = state.db.get_global_stop()?;

    Ok(Json(json!({
        "tasks": tasks,
        "global_stop": global_stop,
        "global_stop_reason": reason,
    })))
}

pub async fn get_inbox_version(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require_scope(Scope::InboxRead)?;
    if auth.agent.role != AgentRole::Worker {
        return Err(ApiError::not_found("Không tìm thấy inbox worker"));
    }

    let (count, version, global_stop) = state.db.get_inbox_version(&auth.agent.agent_id)?;
    Ok(Json(json!({
        "inbox_count": count,
        "inbox_version": version,
        "global_stop": global_stop,
    })))
}

pub async fn claim_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskClaim)?;

    let (global_stop, reason) = state.db.get_global_stop()?;
    if global_stop {
        return Err(ApiError::locked(
            reason.unwrap_or_else(|| "Hệ thống đang bật Global Stop".to_string()),
        ));
    }

    if auth.agent.status == AgentStatus::Paused {
        return Err(ApiError::forbidden(
            "Worker đang ở trạng thái tạm dừng (paused), không được claim task mới",
        ));
    }

    let task = state
        .db
        .claim_task(&id, &auth.agent, state.config.lease_duration_secs)?;
    Ok(Json(task))
}

pub async fn progress_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskProgress)?;
    let payload: ProgressRequest = parse_json_bytes(&body)?;
    if payload.note.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "note_too_long",
            "Ghi chú progress tối đa 1000 ký tự",
        ));
    }
    scan_possible_secret(&[payload.note.as_str()])?;
    let task = state.db.progress_task(
        &id,
        &auth.agent,
        payload.note.trim(),
        state.config.lease_duration_secs,
    )?;
    Ok(Json(task))
}

pub async fn needs_approval(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskProgress)?;
    let payload: ReasonRequest = parse_json_bytes(&body)?;
    let reason = payload.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "reason bắt buộc (1–1000 ký tự)",
        ));
    }
    scan_possible_secret(&[reason])?;
    let task = state.db.mark_needs_approval(&id, &auth.agent, reason)?;
    state.wakeup.trigger_async(
        state.db.clone(),
        state.config.session_secret.clone(),
        task.created_by.clone(),
        format!("needs_approval:{}", task.task_id),
    );
    Ok(Json(task))
}

pub async fn submit_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskSubmit)?;
    let payload: SubmitRequest = parse_json_bytes(&body)?;
    let note = payload.result_note.trim();
    if note.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "note_too_long",
            "result_note tối đa 1000 ký tự",
        ));
    }
    scan_possible_secret(&[note])?;
    let task = state.db.submit_task(&id, &auth.agent, note)?;
    state.wakeup.trigger_async(
        state.db.clone(),
        state.config.session_secret.clone(),
        task.created_by.clone(),
        format!("submitted:{}", task.task_id),
    );
    Ok(Json(task))
}

pub async fn fail_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskSubmit)?;
    let payload: ReasonRequest = parse_json_bytes(&body)?;
    let reason = payload.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "reason bắt buộc (1–1000 ký tự)",
        ));
    }
    scan_possible_secret(&[reason])?;
    let task = state
        .db
        .fail_or_reject_task(&id, &auth.agent, TaskStatus::Failed, reason)?;
    state.wakeup.trigger_async(
        state.db.clone(),
        state.config.session_secret.clone(),
        task.created_by.clone(),
        format!("failed:{}", task.task_id),
    );
    Ok(Json(task))
}

pub async fn reject_forbidden(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskSubmit)?;
    let payload: ReasonRequest = parse_json_bytes(&body)?;
    let reason = payload.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "reason bắt buộc (1–1000 ký tự)",
        ));
    }
    scan_possible_secret(&[reason])?;
    let task = state.db.fail_or_reject_task(
        &id,
        &auth.agent,
        TaskStatus::RejectedForbidden,
        reason,
    )?;
    state.wakeup.trigger_async(
        state.db.clone(),
        state.config.session_secret.clone(),
        task.created_by.clone(),
        format!("rejected_forbidden:{}", task.task_id),
    );
    Ok(Json(task))
}
