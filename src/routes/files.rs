use crate::auth::{AuthAgent, Scope};
use crate::db::generate_id;
use crate::drive::sanitize_filename;
use crate::error::{parse_json_bytes, ApiError};
use crate::models::{AgentRole, FileRecord, TaskStatus};
use crate::templates::validate_upload_slot;
use crate::AppState;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct CreateUploadSessionRequest {
    pub slot: String,
    pub filename: String,
    pub content_type: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmFileRequest {
    pub file_id: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub md5: Option<String>,
}

pub async fn create_upload_session(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_scope(Scope::FileUpload)?;
    let payload: CreateUploadSessionRequest = parse_json_bytes(&body)?;

    let task = state
        .db
        .get_task_raw(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;

    let is_manager = auth.agent.role == AgentRole::Manager;
    let owns_task = if is_manager {
        task.created_by == auth.agent.agent_id
    } else {
        task.assigned_to == auth.agent.agent_id
    };
    if !owns_task {
        return Err(ApiError::not_found("Không tìm thấy task"));
    }

    if task.status.is_terminal() {
        return Err(ApiError::conflict(
            "already_finalized",
            "Task đã kết thúc, không thể upload thêm file",
        ));
    }

    if !is_manager && !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        return Err(ApiError::conflict(
            "invalid_state",
            "Worker phải claim task trước khi xin upload-session",
        ));
    }

    validate_upload_slot(
        &task.template_id,
        &task.output_slots,
        payload.slot.trim(),
        &payload.content_type,
        payload.size,
        is_manager,
    )?;

    state.drive.check_quota(payload.size).await?;

    let slot_name = payload.slot.trim();
    let safe_filename = sanitize_filename(&payload.filename);
    let rand_prefix = Uuid::new_v4().simple().to_string()[..12].to_string();
    let stored_filename = if slot_name == "input" {
        format!("{rand_prefix}-{safe_filename}")
    } else {
        // v2.3 §11.2: Output files carry `{slot}--{random}-{filename}` directly under `output/`
        format!("{slot_name}--{rand_prefix}-{safe_filename}")
    };

    let folder_info = state
        .drive
        .ensure_task_slot_folder(
            task.drive_folder_id.as_deref(),
            &task.task_id,
            &task.title,
            &task.assigned_to_name,
            payload.slot.trim(),
        )
        .await?;

    if task.drive_folder_id.is_none() {
        state
            .db
            .set_task_drive_folder(&task.task_id, &folder_info.task_folder_id)?;
    }

    let upload_uri = state
        .drive
        .create_resumable_upload_session(
            &folder_info.slot_folder_id,
            &stored_filename,
            &payload.content_type,
            payload.size,
        )
        .await?;

    let file_id = generate_id("fil");
    let drive_path = format!("{}/{}", folder_info.drive_path_prefix, stored_filename);

    state.db.insert_pending_file(
        &file_id,
        &task.task_id,
        payload.slot.trim(),
        &safe_filename,
        &payload.content_type,
        payload.size,
        &folder_info.slot_folder_id,
        &drive_path,
        &auth.agent.agent_id,
        &auth.agent.display_name,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "file_id": file_id,
            "upload_uri": upload_uri,
            "drive_path": drive_path,
            "chunk_size_bytes": 8 * 1024 * 1024,
        })),
    ))
}

pub async fn confirm_file(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<FileRecord>, ApiError> {
    auth.require_scope(Scope::FileUpload)?;
    let payload: ConfirmFileRequest = parse_json_bytes(&body)?;

    let task = state
        .db
        .get_task_raw(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;

    let is_manager = auth.agent.role == AgentRole::Manager;
    let owns_task = if is_manager {
        task.created_by == auth.agent.agent_id
    } else {
        task.assigned_to == auth.agent.agent_id
    };
    if !owns_task {
        return Err(ApiError::not_found("Không tìm thấy task"));
    }

    if task.status.is_terminal() {
        return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
    }

    let clean_sha = payload.sha256.trim().to_ascii_lowercase();
    if clean_sha.len() != 64 || !clean_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(
            "invalid_sha256",
            "sha256 phải là chuỗi hex 64 ký tự hợp lệ",
        ));
    }

    let rec = state
        .db
        .get_file(&payload.file_id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy file_id"))?;

    if rec.task_id != id || rec.uploaded_by != auth.agent.agent_id {
        return Err(ApiError::not_found("Không tìm thấy file trong task này"));
    }

    if payload.size != rec.size {
        return Err(ApiError::bad_request(
            "size_mismatch",
            format!("size xác nhận ({}) khác size đã khai ({})", payload.size, rec.size),
        ));
    }

    let stored_filename = rec
        .drive_path
        .rsplit('/')
        .next()
        .unwrap_or(&rec.filename);

    let verified = state
        .drive
        .verify_uploaded_file(
            &rec.drive_folder_id,
            stored_filename,
            rec.size,
            payload.md5.as_deref(),
        )
        .await?;

    let confirmed = state.db.confirm_file(
        &rec.file_id,
        &rec.task_id,
        &verified.drive_file_id,
        &clean_sha,
        verified.size,
    )?;

    Ok(Json(confirmed))
}

pub async fn download_file(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Path((id, file_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_scope(Scope::InboxRead)?;

    let task = state
        .db
        .get_task_raw(&id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;

    let owns_task = match auth.agent.role {
        AgentRole::Manager => task.created_by == auth.agent.agent_id,
        AgentRole::Worker => task.assigned_to == auth.agent.agent_id,
    };
    if !owns_task {
        return Err(ApiError::not_found("Không tìm thấy task"));
    }

    let file = state
        .db
        .get_file(&file_id)?
        .ok_or_else(|| ApiError::not_found("Không tìm thấy file"))?;

    if file.task_id != id || !file.confirmed || file.drive_file_id.is_empty() {
        return Err(ApiError::not_found("File chưa sẵn sàng hoặc không thuộc task này"));
    }

    let dl = state.drive.download_file_stream(&file.drive_file_id).await?;
    let body = Body::from_stream(dl.stream);

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_str(&file.content_type)
            .unwrap_or_else(|_| header::HeaderValue::from_static("application/octet-stream")),
    );
    let len_val = dl.content_length.unwrap_or(file.size).to_string();
    if let Ok(hv) = header::HeaderValue::from_str(&len_val) {
        headers.insert(header::CONTENT_LENGTH, hv);
    }
    let disp = format!("attachment; filename=\"{}\"", file.filename.replace('"', "_"));
    if let Ok(hv) = header::HeaderValue::from_str(&disp) {
        headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("private, no-store"),
    );

    Ok((StatusCode::OK, headers, body))
}

pub async fn mock_drive_upload(
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<String>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let Some(ref mock) = state.mock_drive else {
        return Err(ApiError::not_found("Mock Drive không được bật"));
    };
    mock.receive_resumable_put(&session_id, body.to_vec())?;
    Ok((StatusCode::OK, Json(json!({ "ok": true }))))
}
