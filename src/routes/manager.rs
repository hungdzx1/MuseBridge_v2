use crate::auth::{AuthAgent, Scope};
use crate::db::generate_id;
use crate::drive::sanitize_filename;
use crate::error::{parse_json_bytes, ApiError};
use crate::models::{AgentRole, AgentStatus, RiskTier, Task, TaskStatus, YellowReason};
use crate::security::{
    collect_strings, compute_dedupe_hash, compute_payload_hash, contains_disallowed_url,
    scan_forbidden_content, scan_possible_secret,
};
use crate::templates::{validate_params, validate_upload_slot};
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct CreateTaskRequest {
    pub template_id: String,
    pub assigned_to: String,
    pub title: String,
    pub params: Value,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub deadline_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListTasksQuery {
    #[serde(default)]
    pub mine: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ReviewTaskRequest {
    pub decision: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct IngestOwnerInboxRequest {
    pub filename: String,
    pub content_type: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

pub async fn create_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_scope(Scope::TaskCreate)?;
    let payload: CreateTaskRequest = parse_json_bytes(&body)?;

    // 1. Global Stop check -> 423
    let (global_stop, reason) = state.db.get_global_stop()?;
    if global_stop {
        return Err(ApiError::locked(
            reason.unwrap_or_else(|| "Hệ thống đang bật Global Stop".to_string()),
        ));
    }

    // 2. Basic fields validation
    let title = payload.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::bad_request(
            "invalid_title",
            "title bắt buộc và tối đa 200 ký tự",
        ));
    }
    let idempotency_key = payload.idempotency_key.trim();
    if idempotency_key.is_empty() || idempotency_key.chars().count() > 128 {
        return Err(ApiError::bad_request(
            "invalid_idempotency_key",
            "idempotency_key là bắt buộc (1–128 ký tự)",
        ));
    }

    // 3. Validate template + strict JSON Schema of params
    let tpl = validate_params(&payload.template_id, &payload.params)?;

    // 4. Scan forbidden Red content & possible secrets in title + all params strings
    let mut strings_to_scan = vec![title];
    collect_strings(&payload.params, &mut strings_to_scan);
    scan_forbidden_content(&strings_to_scan, &state.config.forbidden_keywords_extra)?;
    scan_possible_secret(&strings_to_scan)?;

    // 5. Check assignee (must exist, must be Worker, must be active)
    let worker = state
        .db
        .get_agent(&payload.assigned_to)?
        .ok_or_else(|| ApiError::unprocessable("unknown_assignee", "Worker được giao không tồn tại"))?;

    if worker.role != AgentRole::Worker {
        return Err(ApiError::unprocessable(
            "invalid_assignee",
            "Chỉ được giao task cho tài khoản có vai trò Worker (Manager không tự giao cho mình)",
        ));
    }

    match worker.status {
        AgentStatus::Paused => {
            return Err(ApiError::unprocessable(
                "agent_paused",
                format!("Worker '{}' đang tạm dừng (paused)", worker.display_name),
            ));
        }
        AgentStatus::Revoked => {
            return Err(ApiError::unprocessable(
                "agent_revoked",
                format!("Worker '{}' đã bị thu hồi quyền (revoked)", worker.display_name),
            ));
        }
        AgentStatus::Active => {}
    }

    // 6. Check worker capabilities match template_id
    if !worker.capabilities.iter().any(|c| c == payload.template_id.as_str()) {
        return Err(ApiError::unprocessable(
            "capability_mismatch",
            format!(
                "Worker '{}' không có capability '{}'",
                worker.display_name, payload.template_id
            ),
        ));
    }

    // 7. Check active delegation for worker containing this template_id
    let latest_del = state
        .db
        .get_latest_delegation_for_agent(&worker.agent_id)?
        .ok_or_else(|| {
            ApiError::unprocessable(
                "no_delegation",
                format!("Worker '{}' chưa được Owner cấp delegation", worker.display_name),
            )
        })?;

    if latest_del.revoked_at.is_some() {
        return Err(ApiError::unprocessable(
            "delegation_revoked",
            "Delegation của Worker đã bị thu hồi",
        ));
    }

    let expires_dt = DateTime::parse_from_rfc3339(&latest_del.expires_at)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| ApiError::internal("Invalid delegation expires_at"))?;

    if expires_dt <= Utc::now() {
        return Err(ApiError::unprocessable(
            "delegation_expired",
            format!(
                "Delegation của Worker '{}' đã hết hạn lúc {}",
                worker.display_name, latest_del.expires_at
            ),
        ));
    }

    if !latest_del
        .template_ids
        .iter()
        .any(|t| t == payload.template_id.as_str())
    {
        return Err(ApiError::unprocessable(
            "template_not_delegated",
            format!(
                "Delegation của Worker '{}' không cho phép template '{}'",
                worker.display_name, payload.template_id
            ),
        ));
    }

    // 8. Compute risk_tier + yellow_reason (§6.2, §6.2.1 — VÀNG-bất-thường overrides VÀNG-thường)
    let has_external_url = contains_disallowed_url(&strings_to_scan, &state.config.url_allowlist);
    let is_first_template_use = !state
        .db
        .has_prior_task_for_delegation_template(&latest_del.delegation_id, &payload.template_id)?;

    let (risk_tier, yellow_reason) = if has_external_url {
        (RiskTier::Yellow, Some(YellowReason::ExternalUrl))
    } else if is_first_template_use {
        (RiskTier::Yellow, Some(YellowReason::FirstTemplateUse))
    } else if tpl.default_risk == RiskTier::Yellow {
        (RiskTier::Yellow, Some(YellowReason::FileProcessTemplate))
    } else {
        (RiskTier::Green, None)
    };

    // 9. Compute payload_hash & dedupe_hash
    let payload_hash = compute_payload_hash(
        &payload.template_id,
        &worker.agent_id,
        title,
        &payload.params,
        payload.deadline_at.as_deref(),
    );
    let dedupe_hash = compute_dedupe_hash(&payload.template_id, &payload.params);

    // 10. Create task (with idempotency & snapshot assigned_to_name)
    let (task, created_new) = state.db.create_task(
        &auth.agent.agent_id,
        &auth.agent.display_name,
        &payload.template_id,
        title,
        &worker.agent_id,
        &worker.display_name,
        &latest_del.delegation_id,
        risk_tier,
        yellow_reason,
        &payload.params,
        &tpl.output_slots,
        idempotency_key,
        &payload_hash,
        &dedupe_hash,
        payload.deadline_at.as_deref(),
    )?;

    let status_code = if created_new {
        state.wakeup.trigger_async(
            state.db.clone(),
            state.config.session_secret.clone(),
            task.assigned_to.clone(),
            format!("new_task:{}", task.task_id),
        );
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status_code, Json(task)))
}

pub async fn list_tasks(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Query(q): Query<ListTasksQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require_scope(Scope::InboxRead)?;
    let limit = q.limit.unwrap_or(20).clamp(1, 50);

    let tasks = match auth.agent.role {
        AgentRole::Manager => state.db.list_tasks_filtered(
            Some(&auth.agent.agent_id),
            None,
            None,
            q.status.as_deref(),
            None,
            limit,
        )?,
        AgentRole::Worker => {
            if q.mine.as_deref() == Some("created") {
                return Err(ApiError::not_found("Không tìm thấy tài nguyên"));
            }
            state.db.list_tasks_filtered(
                None,
                Some(&auth.agent.agent_id),
                None,
                q.status.as_deref(),
                None,
                limit,
            )?
        }
    };

    Ok(Json(json!({ "tasks": tasks })))
}

pub async fn get_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require_scope(Scope::InboxRead)?;
    let detail = state
        .db
        .get_task_detail(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;

    let allowed = match auth.agent.role {
        AgentRole::Manager => detail.task.created_by == auth.agent.agent_id,
        AgentRole::Worker => detail.task.assigned_to == auth.agent.agent_id,
    };
    if !allowed {
        return Err(ApiError::not_found("Không tìm thấy task"));
    }

    Ok(Json(serde_json::to_value(detail).unwrap_or(Value::Null)))
}

pub async fn review_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Task>, ApiError> {
    auth.require_scope(Scope::TaskReview)?;
    let payload: ReviewTaskRequest = parse_json_bytes(&body)?;
    if payload.note.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "note_too_long",
            "Ghi chú nghiệm thu không quá 1000 ký tự",
        ));
    }
    scan_possible_secret(&[payload.note.as_str()])?;

    let updated = state
        .db
        .review_task(&id, &auth.agent, payload.decision.trim(), payload.note.trim())?;
    if updated.status == TaskStatus::Revision {
        state.wakeup.trigger_async(
            state.db.clone(),
            state.config.session_secret.clone(),
            updated.assigned_to.clone(),
            format!("revision:{}", updated.task_id),
        );
    }
    Ok(Json(updated))
}

pub async fn cancel_task(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
) -> Result<Json<Task>, ApiError> {
    if auth.agent.role != AgentRole::Manager {
        return Err(ApiError::forbidden("Chỉ Manager tạo task mới được hủy"));
    }
    let updated = state.db.manager_cancel_task(&id, &auth.agent)?;
    Ok(Json(updated))
}

/// Optional secondary path from Spec v2.2 §1.4 point 3:
/// Manager tells BE to pull a large file that Owner placed in `Bridge-v2/_Owner-Inbox/`
/// directly into the task's `input/` folder on Drive.
pub async fn ingest_owner_inbox(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_scope(Scope::FileUpload)?;
    let payload: IngestOwnerInboxRequest = parse_json_bytes(&body)?;
    if auth.agent.role != AgentRole::Manager {
        return Err(ApiError::forbidden("Chỉ Manager mới được nhận file từ _Owner-Inbox"));
    }

    let task = state
        .db
        .get_task_raw(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
    if task.created_by != auth.agent.agent_id {
        return Err(ApiError::not_found("Không tìm thấy task"));
    }
    if task.status.is_terminal() {
        return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
    }

    let clean_name = sanitize_filename(&payload.filename);
    // Validate content_type against input slot rules (size checked after Drive lookup too)
    validate_upload_slot(&task.template_id, &task.output_slots, "input", &payload.content_type, 1, true)?;

    let slot_folder = state
        .drive
        .ensure_task_slot_folder(
            task.drive_folder_id.as_deref(),
            &task.task_id,
            &task.title,
            &task.assigned_to_name,
            "input",
        )
        .await?;

    if task.drive_folder_id.is_none() {
        state
            .db
            .set_task_drive_folder(&task.task_id, &slot_folder.task_folder_id)?;
    }

    let moved = state
        .drive
        .move_from_owner_inbox_to_task_input(&payload.filename, &slot_folder.slot_folder_id)
        .await?;

    // Re-validate actual Drive file size
    validate_upload_slot(
        &task.template_id,
        &task.output_slots,
        "input",
        &payload.content_type,
        moved.size,
        true,
    )?;

    let file_id = generate_id("fil");
    let drive_path = format!("{}/{}", slot_folder.drive_path_prefix, clean_name);
    state.db.insert_pending_file(
        &file_id,
        &task.task_id,
        "input",
        &clean_name,
        &payload.content_type,
        moved.size,
        &slot_folder.slot_folder_id,
        &drive_path,
        &auth.agent.agent_id,
        &auth.agent.display_name,
    )?;

    let rec = state.db.confirm_file(
        &file_id,
        &task.task_id,
        &moved.drive_file_id,
        payload.sha256.as_deref().unwrap_or(""),
        moved.size,
    )?;

    Ok((StatusCode::CREATED, Json(rec)))
}
