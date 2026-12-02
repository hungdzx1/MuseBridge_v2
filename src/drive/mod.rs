pub mod google;
pub mod mock;

use crate::error::ApiError;
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;
use serde::Serialize;
use std::pin::Pin;

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

#[derive(Debug, Clone, Serialize)]
pub struct DriveAccountInfo {
    pub connected: bool,
    pub backend: String,
    pub email: Option<String>,
    pub root_folder_id: Option<String>,
    pub inbox_folder_id: Option<String>,
    pub quota_limit_bytes: Option<u64>,
    pub quota_usage_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct TaskSlotFolder {
    pub task_folder_id: String,
    pub slot_folder_id: String,
    pub drive_path_prefix: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedDriveFile {
    pub drive_file_id: String,
    pub size: u64,
    pub md5_checksum: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerInboxItem {
    pub drive_file_id: String,
    pub name: String,
    pub mime_type: String,
    pub size: u64,
}

pub struct DriveDownloadStream {
    pub content_type: String,
    pub content_length: Option<u64>,
    pub stream: ByteStream,
}

#[async_trait]
pub trait DriveBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    async fn is_connected(&self) -> bool;

    async fn account_info(&self) -> Result<DriveAccountInfo, ApiError>;

    async fn check_quota(&self, required_bytes: u64) -> Result<(), ApiError>;

    async fn ensure_root_and_inbox(&self) -> Result<(String, String), ApiError>;

    async fn ensure_task_slot_folder(
        &self,
        existing_task_folder_id: Option<&str>,
        task_id: &str,
        title: &str,
        assigned_to_name: &str,
        slot: &str,
    ) -> Result<TaskSlotFolder, ApiError>;

    async fn create_resumable_upload_session(
        &self,
        slot_folder_id: &str,
        stored_filename: &str,
        content_type: &str,
        size: u64,
    ) -> Result<String, ApiError>;

    async fn verify_uploaded_file(
        &self,
        slot_folder_id: &str,
        stored_filename: &str,
        expected_size: u64,
        expected_md5: Option<&str>,
    ) -> Result<VerifiedDriveFile, ApiError>;

    async fn download_file_stream(&self, drive_file_id: &str) -> Result<DriveDownloadStream, ApiError>;

    async fn list_owner_inbox(&self) -> Result<Vec<OwnerInboxItem>, ApiError>;

    async fn move_from_owner_inbox_to_task_input(
        &self,
        filename: &str,
        dest_input_folder_id: &str,
    ) -> Result<VerifiedDriveFile, ApiError>;

    async fn trash_file(&self, drive_file_id: &str) -> Result<(), ApiError>;
}

pub fn sanitize_folder_segment(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let truncated: String = cleaned.chars().take(max_chars).collect();
    if truncated.is_empty() {
        "untitled".to_string()
    } else {
        truncated
    }
}

pub fn build_task_folder_name(task_id: &str, title: &str, assigned_to_name: &str) -> String {
    let short_title = sanitize_folder_segment(title, 40);
    let safe_worker = sanitize_folder_segment(assigned_to_name, 40);
    format!("{task_id} — {short_title} — {safe_worker}")
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(&['/', '\\'][..])
        .next()
        .unwrap_or("file")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let out = cleaned.trim_matches('.').to_string();
    if out.is_empty() {
        "file.bin".to_string()
    } else {
        out.chars().take(120).collect()
    }
}
