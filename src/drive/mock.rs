use super::{
    build_task_folder_name, ByteStream, DriveAccountInfo, DriveBackend, DriveDownloadStream,
    OwnerInboxItem, TaskSlotFolder, VerifiedDriveFile,
};
use crate::error::ApiError;
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream;
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct MockFolder {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub is_public: bool,
}

#[derive(Debug, Clone)]
pub struct MockFile {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub is_public: bool,
    pub trashed: bool,
}

#[derive(Debug, Clone)]
pub struct MockUploadSession {
    pub session_id: String,
    pub folder_id: String,
    pub stored_filename: String,
    pub content_type: String,
    pub expected_size: u64,
}

pub struct MockDriveBackend {
    base_url: String,
    root_folder_id: String,
    inbox_folder_id: String,
    quota_limit_bytes: Mutex<u64>,
    folders: Mutex<HashMap<String, MockFolder>>,
    files: Mutex<HashMap<String, MockFile>>,
    sessions: Mutex<HashMap<String, MockUploadSession>>,
}

impl MockDriveBackend {
    pub fn new(base_url: String) -> Self {
        let root_id = "drv_root_bridge_v2".to_string();
        let inbox_id = "drv_inbox_owner".to_string();
        let mut folders = HashMap::new();
        folders.insert(
            root_id.clone(),
            MockFolder {
                id: root_id.clone(),
                name: "Bridge-v2".to_string(),
                parent_id: None,
                is_public: false,
            },
        );
        folders.insert(
            inbox_id.clone(),
            MockFolder {
                id: inbox_id.clone(),
                name: "_Owner-Inbox".to_string(),
                parent_id: Some(root_id.clone()),
                is_public: false,
            },
        );
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            root_folder_id: root_id,
            inbox_folder_id: inbox_id,
            quota_limit_bytes: Mutex::new(15 * 1024 * 1024 * 1024),
            folders: Mutex::new(folders),
            files: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_base_url(&mut self, base_url: String) {
        self.base_url = base_url.trim_end_matches('/').to_string();
    }

    pub fn get_folder(&self, id: &str) -> Option<MockFolder> {
        self.folders.lock().ok().and_then(|m| m.get(id).cloned())
    }

    pub fn get_file(&self, id: &str) -> Option<MockFile> {
        self.files.lock().ok().and_then(|m| m.get(id).cloned())
    }

    pub fn list_all_folders(&self) -> Vec<MockFolder> {
        self.folders
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn list_child_folders(&self, parent_id: &str) -> Vec<MockFolder> {
        self.folders
            .lock()
            .map(|m| {
                m.values()
                    .filter(|f| f.parent_id.as_deref() == Some(parent_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn list_files_in_folder(&self, folder_id: &str) -> Vec<MockFile> {
        self.files
            .lock()
            .map(|m| {
                m.values()
                    .filter(|f| !f.trashed && f.parent_id == folder_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn seed_owner_inbox_file(&self, name: &str, content_type: &str, bytes: Vec<u8>) -> String {
        let fid = format!("drv_file_{}", &Uuid::new_v4().simple().to_string()[..12]);
        if let Ok(mut map) = self.files.lock() {
            map.insert(
                fid.clone(),
                MockFile {
                    id: fid.clone(),
                    name: name.to_string(),
                    parent_id: self.inbox_folder_id.clone(),
                    content_type: content_type.to_string(),
                    bytes,
                    is_public: false,
                    trashed: false,
                },
            );
        }
        fid
    }

    pub fn receive_resumable_put(&self, session_id: &str, data: Vec<u8>) -> Result<(), ApiError> {
        let sess = {
            let map = self.sessions.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            map.get(session_id)
                .cloned()
                .ok_or_else(|| ApiError::not_found("Upload session không tồn tại"))?
        };
        let fid = format!("drv_file_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut files = self.files.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        files.insert(
            fid.clone(),
            MockFile {
                id: fid,
                name: sess.stored_filename,
                parent_id: sess.folder_id,
                content_type: sess.content_type,
                bytes: data,
                is_public: false,
                trashed: false,
            },
        );
        Ok(())
    }

    fn ensure_child_folder_sync(&self, parent_id: &str, name: &str) -> String {
        let mut map = self.folders.lock().unwrap();
        if let Some(found) = map
            .values()
            .find(|f| f.parent_id.as_deref() == Some(parent_id) && f.name == name)
        {
            return found.id.clone();
        }
        let id = format!("drv_fld_{}", &Uuid::new_v4().simple().to_string()[..12]);
        map.insert(
            id.clone(),
            MockFolder {
                id: id.clone(),
                name: name.to_string(),
                parent_id: Some(parent_id.to_string()),
                is_public: false,
            },
        );
        id
    }
}

#[async_trait]
impl DriveBackend for MockDriveBackend {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    async fn is_connected(&self) -> bool {
        true
    }

    async fn account_info(&self) -> Result<DriveAccountInfo, ApiError> {
        let usage: u64 = self
            .files
            .lock()
            .map(|m| m.values().filter(|f| !f.trashed).map(|f| f.bytes.len() as u64).sum())
            .unwrap_or(0);
        let limit = *self.quota_limit_bytes.lock().unwrap();
        Ok(DriveAccountInfo {
            connected: true,
            backend: "mock".to_string(),
            email: Some("owner-test@mock.drive.local".to_string()),
            root_folder_id: Some(self.root_folder_id.clone()),
            inbox_folder_id: Some(self.inbox_folder_id.clone()),
            quota_limit_bytes: Some(limit),
            quota_usage_bytes: Some(usage),
        })
    }

    async fn check_quota(&self, required_bytes: u64) -> Result<(), ApiError> {
        let info = self.account_info().await?;
        let lim = info.quota_limit_bytes.unwrap_or(u64::MAX);
        let use_ = info.quota_usage_bytes.unwrap_or(0);
        if lim.saturating_sub(use_) < required_bytes {
            return Err(ApiError::storage_full("Mock Drive storage full"));
        }
        Ok(())
    }

    async fn ensure_root_and_inbox(&self) -> Result<(String, String), ApiError> {
        Ok((self.root_folder_id.clone(), self.inbox_folder_id.clone()))
    }

    async fn ensure_task_slot_folder(
        &self,
        existing_task_folder_id: Option<&str>,
        task_id: &str,
        title: &str,
        assigned_to_name: &str,
        slot: &str,
    ) -> Result<TaskSlotFolder, ApiError> {
        let task_folder_name = build_task_folder_name(task_id, title, assigned_to_name);
        let task_folder_id = match existing_task_folder_id {
            Some(id) if self.get_folder(id).is_some() => id.to_string(),
            _ => {
                let mut map = self.folders.lock().unwrap();
                let id = format!("drv_fld_{}", &Uuid::new_v4().simple().to_string()[..12]);
                map.insert(
                    id.clone(),
                    MockFolder {
                        id: id.clone(),
                        name: task_folder_name.clone(),
                        parent_id: Some(self.root_folder_id.clone()),
                        is_public: false,
                    },
                );
                id
            }
        };

        let (slot_folder_id, rel_path) = if slot == "input" {
            let fid = self.ensure_child_folder_sync(&task_folder_id, "input");
            (fid, format!("Bridge-v2/{task_folder_name}/input"))
        } else {
            // v2.3 §11.2: Flatten output/ — all output files placed directly inside output/
            let out_id = self.ensure_child_folder_sync(&task_folder_id, "output");
            (
                out_id,
                format!("Bridge-v2/{task_folder_name}/output"),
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
        let sid = Uuid::new_v4().simple().to_string();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(
            sid.clone(),
            MockUploadSession {
                session_id: sid.clone(),
                folder_id: slot_folder_id.to_string(),
                stored_filename: stored_filename.to_string(),
                content_type: content_type.to_string(),
                expected_size: size,
            },
        );
        Ok(format!("{}/_mock_drive/upload/{sid}", self.base_url))
    }

    async fn verify_uploaded_file(
        &self,
        slot_folder_id: &str,
        stored_filename: &str,
        expected_size: u64,
        _expected_md5: Option<&str>,
    ) -> Result<VerifiedDriveFile, ApiError> {
        let map = self.files.lock().unwrap();
        let file = map
            .values()
            .find(|f| !f.trashed && f.parent_id == slot_folder_id && f.name == stored_filename)
            .ok_or_else(|| {
                ApiError::bad_request(
                    "file_not_uploaded",
                    "Chưa thấy file được tải lên Mock Drive",
                )
            })?;

        if file.bytes.len() as u64 != expected_size {
            return Err(ApiError::bad_request(
                "size_mismatch",
                format!(
                    "Dung lượng thực tế ({}) khác khai báo ({expected_size})",
                    file.bytes.len()
                ),
            ));
        }

        Ok(VerifiedDriveFile {
            drive_file_id: file.id.clone(),
            size: file.bytes.len() as u64,
            md5_checksum: None,
        })
    }

    async fn download_file_stream(&self, drive_file_id: &str) -> Result<DriveDownloadStream, ApiError> {
        let file = self
            .get_file(drive_file_id)
            .filter(|f| !f.trashed)
            .ok_or_else(|| ApiError::not_found("File không tồn tại trên Mock Drive"))?;
        let len = file.bytes.len() as u64;
        let s: ByteStream = Box::pin(stream::once(async move { Ok(Bytes::from(file.bytes)) }));
        Ok(DriveDownloadStream {
            content_type: file.content_type,
            content_length: Some(len),
            stream: s,
        })
    }

    async fn list_owner_inbox(&self) -> Result<Vec<OwnerInboxItem>, ApiError> {
        let map = self.files.lock().unwrap();
        Ok(map
            .values()
            .filter(|f| !f.trashed && f.parent_id == self.inbox_folder_id)
            .map(|f| OwnerInboxItem {
                drive_file_id: f.id.clone(),
                name: f.name.clone(),
                mime_type: f.content_type.clone(),
                size: f.bytes.len() as u64,
            })
            .collect())
    }

    async fn move_from_owner_inbox_to_task_input(
        &self,
        filename: &str,
        dest_input_folder_id: &str,
    ) -> Result<VerifiedDriveFile, ApiError> {
        let mut map = self.files.lock().unwrap();
        let target_id = map
            .values()
            .find(|f| !f.trashed && f.parent_id == self.inbox_folder_id && f.name == filename)
            .map(|f| f.id.clone())
            .ok_or_else(|| ApiError::not_found(format!("Không tìm thấy '{filename}' trong _Owner-Inbox")))?;
        let f = map.get_mut(&target_id).unwrap();
        f.parent_id = dest_input_folder_id.to_string();
        Ok(VerifiedDriveFile {
            drive_file_id: f.id.clone(),
            size: f.bytes.len() as u64,
            md5_checksum: None,
        })
    }

    async fn trash_file(&self, drive_file_id: &str) -> Result<(), ApiError> {
        let mut map = self.files.lock().unwrap();
        if let Some(f) = map.get_mut(drive_file_id) {
            f.trashed = true;
        }
        Ok(())
    }
}
