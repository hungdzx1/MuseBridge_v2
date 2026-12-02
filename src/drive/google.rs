use super::{
    build_task_folder_name, ByteStream, DriveAccountInfo, DriveBackend, DriveDownloadStream,
    OwnerInboxItem, TaskSlotFolder, VerifiedDriveFile,
};
use crate::config::AppConfig;
use crate::db::Db;
use crate::error::ApiError;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::sync::Mutex;

const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const ROOT_FOLDER_NAME: &str = "Bridge-v2";
const OWNER_INBOX_NAME: &str = "_Owner-Inbox";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";

struct CachedToken {
    access_token: String,
    expires_at: DateTime<Utc>,
}

pub struct GoogleDriveBackend {
    client: Client,
    db: Db,
    config: AppConfig,
    token_cache: Mutex<Option<CachedToken>>,
}

impl GoogleDriveBackend {
    pub fn new(db: Db, config: AppConfig) -> Self {
        Self {
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .unwrap_or_default(),
            db,
            config,
            token_cache: Mutex::new(None),
        }
    }

    pub fn build_oauth_authorize_url(&self, state: &str) -> Result<String, ApiError> {
        if self.config.google_client_id.is_empty() || self.config.google_client_secret.is_empty() {
            return Err(ApiError::bad_request(
                "google_oauth_not_configured",
                "Chưa cấu hình GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET trên server",
            ));
        }
        let redirect_uri = format!("{}/admin/oauth/google/callback", self.config.public_base_url);
        let enc_redirect = utf8_percent_encode(&redirect_uri, NON_ALPHANUMERIC).to_string();
        let enc_scope = utf8_percent_encode(DRIVE_SCOPE, NON_ALPHANUMERIC).to_string();
        let enc_state = utf8_percent_encode(state, NON_ALPHANUMERIC).to_string();
        let enc_client = utf8_percent_encode(&self.config.google_client_id, NON_ALPHANUMERIC).to_string();

        Ok(format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id={enc_client}&redirect_uri={enc_redirect}&response_type=code&scope={enc_scope}&access_type=offline&prompt=consent&state={enc_state}"
        ))
    }

    pub async fn exchange_oauth_code(&self, code: &str) -> Result<DriveAccountInfo, ApiError> {
        if self.config.google_client_id.is_empty() || self.config.google_client_secret.is_empty() {
            return Err(ApiError::storage_unavailable(
                "GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET chưa được cấu hình",
            ));
        }
        let redirect_uri = format!("{}/admin/oauth/google/callback", self.config.public_base_url);
        let resp = self
            .client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("code", code),
                ("client_id", self.config.google_client_id.as_str()),
                ("client_secret", self.config.google_client_secret.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Lỗi kết nối Google OAuth: {e}")))?;

        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Google OAuth lỗi HTTP {status}"
            )));
        }

        let access_token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::storage_unavailable("Google OAuth không trả access_token"))?;
        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3500);

        if let Some(refresh_tok) = body.get("refresh_token").and_then(|v| v.as_str()) {
            self.db.set_kv("drive_refresh_token", refresh_tok)?;
        } else if self.get_refresh_token()?.is_none() {
            return Err(ApiError::storage_unavailable(
                "Google không trả refresh_token (hãy thu hồi quyền app cũ trong Google Account rồi kết nối lại)",
            ));
        }

        {
            let mut cache = self.token_cache.lock().await;
            *cache = Some(CachedToken {
                access_token: access_token.to_string(),
                expires_at: Utc::now() + Duration::seconds((expires_in - 60).max(60)),
            });
        }

        let _ = self.ensure_root_and_inbox().await?;
        let info = self.account_info().await?;
        self.db.append_audit(
            "owner",
            "google_drive_connected",
            info.root_folder_id.as_deref(),
            json!({ "email": info.email }),
        )?;
        Ok(info)
    }

    fn get_refresh_token(&self) -> Result<Option<String>, ApiError> {
        if let Some(tok) = self.db.get_kv("drive_refresh_token")? {
            if !tok.trim().is_empty() {
                return Ok(Some(tok));
            }
        }
        Ok(self.config.drive_refresh_token.clone())
    }

    async fn access_token(&self) -> Result<String, ApiError> {
        {
            let cache = self.token_cache.lock().await;
            if let Some(ref c) = *cache {
                if c.expires_at > Utc::now() {
                    return Ok(c.access_token.clone());
                }
            }
        }

        let refresh_tok = self.get_refresh_token()?.ok_or_else(|| {
            ApiError::storage_unavailable(
                "Chưa kết nối Google Drive (Owner cần đăng nhập /admin để cấp OAuth)",
            )
        })?;

        if self.config.google_client_id.is_empty() || self.config.google_client_secret.is_empty() {
            return Err(ApiError::storage_unavailable(
                "Thiếu GOOGLE_CLIENT_ID hoặc GOOGLE_CLIENT_SECRET",
            ));
        }

        let resp = self
            .client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("client_id", self.config.google_client_id.as_str()),
                ("client_secret", self.config.google_client_secret.as_str()),
                ("refresh_token", refresh_tok.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Lỗi refresh Google token: {e}")))?;

        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let _ = self.db.append_audit(
                "system",
                "google_drive_auth_error",
                None,
                json!({ "http_status": status.as_u16() }),
            );
            return Err(ApiError::storage_unavailable(
                "Google Drive refresh token bị thu hồi hoặc hết hạn — Owner cần cấp lại OAuth trên /admin",
            ));
        }

        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::storage_unavailable("Google OAuth không trả access_token"))?
            .to_string();
        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3500);

        let mut cache = self.token_cache.lock().await;
        *cache = Some(CachedToken {
            access_token: token.clone(),
            expires_at: Utc::now() + Duration::seconds((expires_in - 60).max(60)),
        });
        Ok(token)
    }

    async fn find_child_folder(
        &self,
        token: &str,
        parent_id: Option<&str>,
        name: &str,
    ) -> Result<Option<String>, ApiError> {
        let escaped_name = name.replace('\\', "\\\\").replace('\'', "\\'");
        let q = match parent_id {
            Some(pid) => format!(
                "mimeType = '{FOLDER_MIME}' and name = '{escaped_name}' and '{pid}' in parents and trashed = false"
            ),
            None => format!(
                "mimeType = '{FOLDER_MIME}' and name = '{escaped_name}' and 'root' in parents and trashed = false"
            ),
        };

        let resp = self
            .client
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(token)
            .query(&[
                ("q", q.as_str()),
                ("fields", "files(id,name)"),
                ("pageSize", "5"),
            ])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive list error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive files.list HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp.json().await.unwrap_or_default();
        Ok(body
            .get("files")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string))
    }

    async fn create_folder(
        &self,
        token: &str,
        parent_id: Option<&str>,
        name: &str,
    ) -> Result<String, ApiError> {
        let mut meta = json!({
            "name": name,
            "mimeType": FOLDER_MIME,
        });
        if let Some(pid) = parent_id {
            meta["parents"] = json!([pid]);
        }

        let resp = self
            .client
            .post("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(token)
            .query(&[("fields", "id")])
            .json(&meta)
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive create folder error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive create folder HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp.json().await.unwrap_or_default();
        body.get("id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| ApiError::storage_unavailable("Drive create folder missing id"))
    }

    async fn ensure_child_folder(
        &self,
        token: &str,
        parent_id: Option<&str>,
        name: &str,
    ) -> Result<String, ApiError> {
        if let Some(id) = self.find_child_folder(token, parent_id, name).await? {
            return Ok(id);
        }
        self.create_folder(token, parent_id, name).await
    }

    async fn folder_exists(&self, token: &str, folder_id: &str) -> Result<bool, ApiError> {
        let resp = self
            .client
            .get(format!("https://www.googleapis.com/drive/v3/files/{folder_id}"))
            .bearer_auth(token)
            .query(&[("fields", "id,trashed")])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive get folder error: {e}")))?;

        if resp.status().as_u16() == 404 {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive folder check HTTP {}",
                resp.status()
            )));
        }
        let body: Value = resp.json().await.unwrap_or_default();
        let trashed = body
            .get("trashed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(!trashed)
    }

    async fn fetch_about(&self, token: &str) -> Result<Value, ApiError> {
        let resp = self
            .client
            .get("https://www.googleapis.com/drive/v3/about")
            .bearer_auth(token)
            .query(&[("fields", "user(emailAddress),storageQuota(limit,usage)")])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive about.get error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive about.get HTTP {}",
                resp.status()
            )));
        }
        resp.json::<Value>()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive about JSON error: {e}")))
    }
}

#[async_trait]
impl DriveBackend for GoogleDriveBackend {
    fn backend_name(&self) -> &'static str {
        "google"
    }

    async fn is_connected(&self) -> bool {
        self.get_refresh_token().ok().flatten().is_some()
    }

    async fn account_info(&self) -> Result<DriveAccountInfo, ApiError> {
        let root_id = self
            .db
            .get_kv("drive_root_folder_id")?
            .or_else(|| self.config.drive_root_folder_id.clone());
        let inbox_id = self.db.get_kv("drive_inbox_folder_id")?;

        if !self.is_connected().await {
            return Ok(DriveAccountInfo {
                connected: false,
                backend: "google".to_string(),
                email: self.db.get_kv("drive_account_email")?,
                root_folder_id: root_id,
                inbox_folder_id: inbox_id,
                quota_limit_bytes: None,
                quota_usage_bytes: None,
            });
        }

        let token = self.access_token().await?;
        let about = self.fetch_about(&token).await?;
        let email = about
            .get("user")
            .and_then(|u| u.get("emailAddress"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if let Some(ref em) = email {
            let _ = self.db.set_kv("drive_account_email", em);
        }

        let limit = about
            .get("storageQuota")
            .and_then(|q| q.get("limit"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok());
        let usage = about
            .get("storageQuota")
            .and_then(|q| q.get("usage"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok());

        Ok(DriveAccountInfo {
            connected: true,
            backend: "google".to_string(),
            email,
            root_folder_id: root_id,
            inbox_folder_id: inbox_id,
            quota_limit_bytes: limit,
            quota_usage_bytes: usage,
        })
    }

    async fn check_quota(&self, required_bytes: u64) -> Result<(), ApiError> {
        let token = self.access_token().await?;
        let about = self.fetch_about(&token).await?;
        let limit = about
            .get("storageQuota")
            .and_then(|q| q.get("limit"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok());
        let usage = about
            .get("storageQuota")
            .and_then(|q| q.get("usage"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok());

        if let (Some(lim), Some(use_)) = (limit, usage) {
            let remaining = lim.saturating_sub(use_);
            // Keep a 50 MB buffer + required_bytes
            if remaining < required_bytes.saturating_add(50 * 1024 * 1024) {
                return Err(ApiError::storage_full(
                    "Google Drive của Owner sắp hết dung lượng trống",
                ));
            }
        }
        Ok(())
    }

    async fn ensure_root_and_inbox(&self) -> Result<(String, String), ApiError> {
        let token = self.access_token().await?;
        let existing_root = self
            .db
            .get_kv("drive_root_folder_id")?
            .or_else(|| self.config.drive_root_folder_id.clone());

        let root_id = match existing_root {
            Some(id) if self.folder_exists(&token, &id).await? => id,
            _ => {
                let id = self.ensure_child_folder(&token, None, ROOT_FOLDER_NAME).await?;
                self.db.set_kv("drive_root_folder_id", &id)?;
                id
            }
        };

        let existing_inbox = self.db.get_kv("drive_inbox_folder_id")?;
        let inbox_id = match existing_inbox {
            Some(id) if self.folder_exists(&token, &id).await? => id,
            _ => {
                let id = self
                    .ensure_child_folder(&token, Some(&root_id), OWNER_INBOX_NAME)
                    .await?;
                self.db.set_kv("drive_inbox_folder_id", &id)?;
                id
            }
        };

        Ok((root_id, inbox_id))
    }

    async fn ensure_task_slot_folder(
        &self,
        existing_task_folder_id: Option<&str>,
        task_id: &str,
        title: &str,
        assigned_to_name: &str,
        slot: &str,
    ) -> Result<TaskSlotFolder, ApiError> {
        let token = self.access_token().await?;
        let (root_id, _) = self.ensure_root_and_inbox().await?;
        let task_folder_name = build_task_folder_name(task_id, title, assigned_to_name);

        let task_folder_id = match existing_task_folder_id {
            Some(fid) if self.folder_exists(&token, fid).await? => fid.to_string(),
            _ => self
                .create_folder(&token, Some(&root_id), &task_folder_name)
                .await?,
        };

        let (slot_folder_id, rel_path) = if slot == "input" {
            let input_id = self
                .ensure_child_folder(&token, Some(&task_folder_id), "input")
                .await?;
            (input_id, format!("{ROOT_FOLDER_NAME}/{task_folder_name}/input"))
        } else {
            let output_id = self
                .ensure_child_folder(&token, Some(&task_folder_id), "output")
                .await?;
            let slot_id = self
                .ensure_child_folder(&token, Some(&output_id), slot)
                .await?;
            (
                slot_id,
                format!("{ROOT_FOLDER_NAME}/{task_folder_name}/output/{slot}"),
            )
        };

        Ok(TaskSlotFolder {
            task_folder_id,
            slot_folder_id,
            drive_path_prefix: rel_path,
        })
    }

    async fn create_resumable_upload_session(
        &self,
        slot_folder_id: &str,
        stored_filename: &str,
        content_type: &str,
        size: u64,
    ) -> Result<String, ApiError> {
        let token = self.access_token().await?;
        let resp = self
            .client
            .post("https://www.googleapis.com/upload/drive/v3/files")
            .bearer_auth(&token)
            .query(&[("uploadType", "resumable")])
            .header("X-Upload-Content-Type", content_type)
            .header("X-Upload-Content-Length", size.to_string())
            .json(&json!({
                "name": stored_filename,
                "parents": [slot_folder_id],
            }))
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive upload session error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive upload session HTTP {}",
                resp.status()
            )));
        }

        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| {
                ApiError::storage_unavailable("Google Drive không trả Location header cho phiên upload")
            })?;

        Ok(location)
    }

    async fn verify_uploaded_file(
        &self,
        slot_folder_id: &str,
        stored_filename: &str,
        expected_size: u64,
        expected_md5: Option<&str>,
    ) -> Result<VerifiedDriveFile, ApiError> {
        let token = self.access_token().await?;
        let escaped = stored_filename.replace('\\', "\\\\").replace('\'', "\\'");
        let q = format!("name = '{escaped}' and '{slot_folder_id}' in parents and trashed = false");

        let resp = self
            .client
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(&token)
            .query(&[
                ("q", q.as_str()),
                ("fields", "files(id,name,size,md5Checksum,parents)"),
                ("pageSize", "5"),
            ])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive confirm lookup error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive confirm HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp.json().await.unwrap_or_default();
        let file = body
            .get("files")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .ok_or_else(|| {
                ApiError::bad_request(
                    "file_not_uploaded",
                    "Chưa tìm thấy file trong thư mục task trên Google Drive",
                )
            })?;

        let drive_file_id = file
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::storage_unavailable("Drive file thiếu id"))?
            .to_string();

        let actual_size = file
            .get("size")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        if actual_size != expected_size {
            return Err(ApiError::bad_request(
                "size_mismatch",
                format!(
                    "Dung lượng file trên Drive ({actual_size}) không khớp khai báo ({expected_size})"
                ),
            ));
        }

        let md5 = file
            .get("md5Checksum")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if let (Some(exp_m), Some(ref act_m)) = (expected_md5, &md5) {
            if !exp_m.eq_ignore_ascii_case(act_m) {
                return Err(ApiError::bad_request(
                    "checksum_mismatch",
                    "md5Checksum trên Drive không khớp",
                ));
            }
        }

        Ok(VerifiedDriveFile {
            drive_file_id,
            size: actual_size,
            md5_checksum: md5,
        })
    }

    async fn download_file_stream(&self, drive_file_id: &str) -> Result<DriveDownloadStream, ApiError> {
        let token = self.access_token().await?;
        let resp = self
            .client
            .get(format!(
                "https://www.googleapis.com/drive/v3/files/{drive_file_id}"
            ))
            .bearer_auth(&token)
            .query(&[("alt", "media")])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive download error: {e}")))?;

        if resp.status().as_u16() == 404 {
            return Err(ApiError::not_found("File không tồn tại trên Google Drive"));
        }
        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive download HTTP {}",
                resp.status()
            )));
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let content_length = resp.content_length();
        let byte_stream: ByteStream =
            Box::pin(resp.bytes_stream().map_err(std::io::Error::other));

        Ok(DriveDownloadStream {
            content_type,
            content_length,
            stream: byte_stream,
        })
    }

    async fn list_owner_inbox(&self) -> Result<Vec<OwnerInboxItem>, ApiError> {
        let token = self.access_token().await?;
        let (_, inbox_id) = self.ensure_root_and_inbox().await?;
        let q = format!("'{inbox_id}' in parents and mimeType != '{FOLDER_MIME}' and trashed = false");
        let resp = self
            .client
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(&token)
            .query(&[
                ("q", q.as_str()),
                ("fields", "files(id,name,mimeType,size)"),
                ("pageSize", "100"),
            ])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive list inbox error: {e}")))?;

        if !resp.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive inbox HTTP {}",
                resp.status()
            )));
        }
        let body: Value = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        if let Some(arr) = body.get("files").and_then(|v| v.as_array()) {
            for f in arr {
                out.push(OwnerInboxItem {
                    drive_file_id: f.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    name: f.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    mime_type: f
                        .get("mimeType")
                        .and_then(|v| v.as_str())
                        .unwrap_or("application/octet-stream")
                        .to_string(),
                    size: f
                        .get("size")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0),
                });
            }
        }
        Ok(out)
    }

    async fn move_from_owner_inbox_to_task_input(
        &self,
        filename: &str,
        dest_input_folder_id: &str,
    ) -> Result<VerifiedDriveFile, ApiError> {
        let token = self.access_token().await?;
        let (_, inbox_id) = self.ensure_root_and_inbox().await?;
        let escaped = filename.replace('\\', "\\\\").replace('\'', "\\'");
        let q = format!("name = '{escaped}' and '{inbox_id}' in parents and trashed = false");

        let resp = self
            .client
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(&token)
            .query(&[("q", q.as_str()), ("fields", "files(id,name,size,md5Checksum)")])
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive lookup error: {e}")))?;

        let body: Value = resp.json().await.unwrap_or_default();
        let file = body
            .get("files")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "Không tìm thấy file '{filename}' trong _Owner-Inbox"
                ))
            })?;

        let file_id = file
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::storage_unavailable("Drive file thiếu id"))?
            .to_string();
        let size = file
            .get("size")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let md5 = file
            .get("md5Checksum")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let patch = self
            .client
            .patch(format!("https://www.googleapis.com/drive/v3/files/{file_id}"))
            .bearer_auth(&token)
            .query(&[
                ("addParents", dest_input_folder_id),
                ("removeParents", inbox_id.as_str()),
                ("fields", "id"),
            ])
            .json(&json!({}))
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive move file error: {e}")))?;

        if !patch.status().is_success() {
            return Err(ApiError::storage_unavailable(format!(
                "Drive move file HTTP {}",
                patch.status()
            )));
        }

        Ok(VerifiedDriveFile {
            drive_file_id: file_id,
            size,
            md5_checksum: md5,
        })
    }

    async fn trash_file(&self, drive_file_id: &str) -> Result<(), ApiError> {
        let token = self.access_token().await?;
        let resp = self
            .client
            .patch(format!(
                "https://www.googleapis.com/drive/v3/files/{drive_file_id}"
            ))
            .bearer_auth(&token)
            .json(&json!({ "trashed": true }))
            .send()
            .await
            .map_err(|e| ApiError::storage_unavailable(format!("Drive trash error: {e}")))?;

        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            return Err(ApiError::storage_unavailable(format!(
                "Drive trash HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}
