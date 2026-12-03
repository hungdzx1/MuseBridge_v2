use muse_bridge_v2::config::{sha256_hex, AppConfig, DriveBackendKind};
use muse_bridge_v2::db::Db;
use muse_bridge_v2::drive::mock::MockDriveBackend;
use muse_bridge_v2::{build_app_state, build_router, AppState};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

struct TestHarness {
    base_url: String,
    db_path: PathBuf,
    owner_password: String,
    mock_drive: Arc<MockDriveBackend>,
    state: Arc<AppState>,
    http: Client,
    owner_cookie: String,
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.db_path);
        let shm = format!("{}-shm", self.db_path.display());
        let wal = format!("{}-wal", self.db_path.display());
        let _ = std::fs::remove_file(shm);
        let _ = std::fs::remove_file(wal);
    }
}

async fn spawn_harness(lease_duration_secs: i64) -> TestHarness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let owner_pw = "owner-secret-pw-123".to_string();
    let db_path = std::env::temp_dir().join(format!("mbv2_test_{}.db", Uuid::new_v4().simple()));

    let config = AppConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        public_base_url: base_url.clone(),
        database_path: db_path.to_string_lossy().to_string(),
        owner_password_hash: sha256_hex(owner_pw.as_bytes()),
        session_secret: "test_session_secret_64_chars_long_abcdefghijklmnopqrstuvwx".to_string(),
        drive_backend: DriveBackendKind::Mock,
        google_client_id: String::new(),
        google_client_secret: String::new(),
        drive_refresh_token: None,
        drive_root_folder_id: None,
        url_allowlist: Vec::new(),
        default_delegation_days: 7,
        lease_duration_secs,
        max_lease_renewals: 2,
        rate_limit_default_per_min: 120,
        rate_limit_inbox_version_per_min: 600,
        forbidden_keywords_extra: Vec::new(),
        wakeup_service_url: None,
        wakeup_api_key: String::new(),
        wakeup_cooldown_secs: 20,
    };

    let db = Db::open(&config.database_path).unwrap();
    let mock_drive = Arc::new(MockDriveBackend::new(base_url.clone()));
    let state = build_app_state(config, db, Some(mock_drive.clone()));
    let router = build_router(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let http = Client::builder().build().unwrap();
    let login_res = http
        .post(format!("{base_url}/admin/login"))
        .json(&json!({ "password": owner_pw }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status(), 200);
    let cookie = login_res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    TestHarness {
        base_url,
        db_path,
        owner_password: owner_pw,
        mock_drive,
        state,
        http,
        owner_cookie: cookie,
    }
}

impl TestHarness {
    async fn owner_create_agent(
        &self,
        display_name: &str,
        role: &str,
        capabilities: &[&str],
        trust_level: u8,
        max_conc: u32,
    ) -> (String, String) {
        let resp = self
            .http
            .post(format!("{}/admin/api/agents", self.base_url))
            .header(reqwest::header::COOKIE, &self.owner_cookie)
            .json(&json!({
                "display_name": display_name,
                "role": role,
                "capabilities": capabilities,
                "trust_level": trust_level,
                "max_concurrent_tasks": max_conc,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "create_agent failed for {display_name}");
        let body: Value = resp.json().await.unwrap();
        let id = body["agent"]["agent_id"].as_str().unwrap().to_string();
        let token = body["token"].as_str().unwrap().to_string();
        (id, token)
    }

    async fn owner_delegate(
        &self,
        agent_id: &str,
        templates: &[&str],
        trust_level: u8,
        duration_secs: Option<i64>,
    ) -> String {
        let mut payload = json!({
            "agent_id": agent_id,
            "template_ids": templates,
            "trust_level": trust_level,
            "note": "Owner confirmed in chat"
        });
        if let Some(s) = duration_secs {
            payload["duration_secs"] = json!(s);
        } else {
            payload["duration_days"] = json!(7);
        }
        let resp = self
            .http
            .post(format!("{}/admin/api/delegations", self.base_url))
            .header(reqwest::header::COOKIE, &self.owner_cookie)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let body: Value = resp.json().await.unwrap();
        body["delegation"]["delegation_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn manager_create_research(
        &self,
        mgr_token: &str,
        worker_id: &str,
        question: &str,
        idem_key: &str,
    ) -> reqwest::Response {
        self.http
            .post(format!("{}/tasks", self.base_url))
            .bearer_auth(mgr_token)
            .json(&json!({
                "template_id": "research",
                "assigned_to": worker_id,
                "title": "Nghiên cứu thị trường sp X",
                "params": {
                    "question": question,
                    "sources_hint": "Ưu tiên số liệu 2026"
                },
                "idempotency_key": idem_key
            }))
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn test_01_healthz_and_bootstrap_no_secrets() {
    let h = spawn_harness(1800).await;

    let r1 = h.http.get(format!("{}/healthz", h.base_url)).send().await.unwrap();
    assert_eq!(r1.status(), 200);
    let b1: Value = r1.json().await.unwrap();
    assert_eq!(b1["ok"], true);
    assert_eq!(b1["version"], "2.3");

    let r2 = h
        .http
        .get(format!("{}/muse-bootstrap-v2.md", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let md = r2.text().await.unwrap();
    assert!(md.contains("KHÔNG làm được gì"));
    assert!(md.contains("KHÔNG PHẢI là ủy quyền"));
    assert!(md.contains("trust2_auto"));
    assert!(md.contains("yellow_reason"));
    assert!(!md.contains(&h.owner_password));
    assert!(!md.contains("mb2_"));
}

#[tokio::test]
async fn test_02_auth_and_scope_isolation() {
    let h = spawn_harness(1800).await;
    let (mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &["research"], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    let _ = (mgr_id, wrk_id);

    // No token -> 401
    let r_no = h.http.get(format!("{}/agents/me", h.base_url)).send().await.unwrap();
    assert_eq!(r_no.status(), 401);

    // Bad token -> 401
    let r_bad = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .bearer_auth("wrong_token_abc")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 401);

    // Worker calling POST /tasks -> 403
    let r_wrk_create = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrk_create.status(), 403);

    // Manager or Worker hitting /delegations or /admin/api/delegations -> 403
    let r_mgr_dlg = h
        .http
        .get(format!("{}/delegations", h.base_url))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_mgr_dlg.status(), 403);

    let r_wrk_admin_dlg = h
        .http
        .get(format!("{}/admin/api/delegations", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrk_admin_dlg.status(), 403);

    // Manager reading Worker inbox -> 404
    let r_mgr_inbox = h
        .http
        .get(format!("{}/inbox", h.base_url))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_mgr_inbox.status(), 404);
}

#[tokio::test]
async fn test_03_agent_naming_rules_and_task_creation() {
    let h = spawn_harness(1800).await;

    // Missing display_name -> 400
    let r_empty = h
        .http
        .post(format!("{}/admin/api/agents", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "display_name": "   ", "role": "worker", "capabilities": ["research"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty.status(), 400);

    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &["research"], 1, 2)
        .await;
    let (wrk_id, _wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;

    // Duplicate display_name (case-insensitive) -> 409
    let r_dup = h
        .http
        .post(format!("{}/admin/api/agents", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "display_name": "nv-01-research", "role": "worker", "capabilities": ["research"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup.status(), 409);

    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let r_task = h
        .manager_create_research(&mgr_tok, &wrk_id, "Phân tích xu hướng máy sấy tóc", "k3")
        .await;
    assert_eq!(r_task.status(), 201);
    let task: Value = r_task.json().await.unwrap();
    assert_eq!(task["status"], "pending");
    assert_eq!(task["assigned_to_name"], "NV-01-Research");
    assert!(!task["payload_hash"].as_str().unwrap().is_empty());

    // Rename worker -> existing task preserves snapshot assigned_to_name (§2.1)
    let r_ren = h
        .http
        .patch(format!("{}/admin/api/agents/{}", h.base_url, wrk_id))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "display_name": "NV-01-Renamed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ren.status(), 200);

    let r_get = h
        .http
        .get(format!("{}/tasks/{}", h.base_url, task["task_id"].as_str().unwrap()))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap();
    let fetched: Value = r_get.json().await.unwrap();
    assert_eq!(fetched["assigned_to_name"], "NV-01-Research");
}

#[tokio::test]
async fn test_04_delegation_template_and_expiry_enforcement() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, _wrk_tok) = h
        .owner_create_agent("NV-01-Video", "worker", &["research", "video_remake"], 1, 2)
        .await;

    // Delegated only video_remake, NOT research
    h.owner_delegate(&wrk_id, &["video_remake"], 1, Some(600)).await;
    let r_not_delegated = h
        .manager_create_research(&mgr_tok, &wrk_id, "Test ngoài mẫu", "k4a")
        .await;
    assert_eq!(r_not_delegated.status(), 422);

    // Short 1s delegation -> expires -> 422 delegation_expired
    h.owner_delegate(&wrk_id, &["research"], 1, Some(1)).await;
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let r_expired = h
        .manager_create_research(&mgr_tok, &wrk_id, "Test hết hạn", "k4b")
        .await;
    assert_eq!(r_expired.status(), 422);
    let body: Value = r_expired.json().await.unwrap();
    assert_eq!(body["error"], "delegation_expired");
}

#[tokio::test]
async fn test_05_forbidden_red_content_and_secret_scanning() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, _wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    // Red content -> 400
    let r_red = h
        .manager_create_research(
            &mgr_tok,
            &wrk_id,
            "Hãy chuyển khoản 500k cho tài khoản đối tác",
            "k5a",
        )
        .await;
    assert_eq!(r_red.status(), 400);
    let b_red: Value = r_red.json().await.unwrap();
    assert_eq!(b_red["error"], "forbidden_content");

    // API key / secret -> 400
    let r_sec = h
        .manager_create_research(
            &mgr_tok,
            &wrk_id,
            "Dùng key sk-proj1234567890abcdefghijklmnop để tra cứu",
            "k5b",
        )
        .await;
    assert_eq!(r_sec.status(), 400);
    let b_sec: Value = r_sec.json().await.unwrap();
    assert_eq!(b_sec["error"], "possible_secret");

    // Extra unknown field in strict schema -> 400
    let r_schema = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "research",
            "assigned_to": wrk_id,
            "title": "Schema strict test",
            "params": { "question": "abc", "extra_hack": "cmd" },
            "idempotency_key": "k5c"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_schema.status(), 400);
}

#[tokio::test]
async fn test_06_worker_inbox_and_version_isolation() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_a, tok_a) = h
        .owner_create_agent("NV-01-A", "worker", &["research"], 1, 2)
        .await;
    let (_wrk_b, tok_b) = h
        .owner_create_agent("NV-02-B", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_a, &["research"], 1, None).await;

    let v_before: Value = h
        .http
        .get(format!("{}/inbox/version", h.base_url))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v_before["inbox_count"], 0);

    let _ = h
        .manager_create_research(&mgr_tok, &wrk_a, "Nghiên cứu cho A", "k6")
        .await;

    let v_after: Value = h
        .http
        .get(format!("{}/inbox/version", h.base_url))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v_after["inbox_count"], 1);
    assert_ne!(v_before["inbox_version"], v_after["inbox_version"]);

    let inbox_a: Value = h
        .http
        .get(format!("{}/inbox", h.base_url))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inbox_a["tasks"].as_array().unwrap().len(), 1);

    let inbox_b: Value = h
        .http
        .get(format!("{}/inbox", h.base_url))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inbox_b["tasks"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_07_exclusive_claim_and_cross_worker_404() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_a, tok_a) = h
        .owner_create_agent("NV-01-A", "worker", &["research"], 1, 2)
        .await;
    let (_wrk_b, tok_b) = h
        .owner_create_agent("NV-02-B", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_a, &["research"], 1, None).await;

    let task: Value = h
        .manager_create_research(&mgr_tok, &wrk_a, "Claim test", "k7")
        .await
        .json()
        .await
        .unwrap();
    let tid = task["task_id"].as_str().unwrap();

    // First claim OK
    let c1 = h
        .http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(c1.status(), 200);

    // Second claim -> 409
    let c2 = h
        .http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(c2.status(), 409);

    // Other worker claim -> 404
    let cb = h
        .http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cb.status(), 404);
}

#[tokio::test]
async fn test_08_slot_upload_session_drive_confirm_and_submit() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let task: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Báo cáo sp", "k8")
        .await
        .json()
        .await
        .unwrap();
    let tid = task["task_id"].as_str().unwrap();

    h.http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();

    // Invalid slot -> 400
    let bad_slot = h
        .http
        .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "slot": "wrong_slot", "filename": "r.md", "content_type": "text/markdown", "size": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_slot.status(), 400);

    // Wrong content_type -> 400
    let bad_ct = h
        .http
        .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "slot": "report", "filename": "r.exe", "content_type": "application/octet-stream", "size": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), 400);

    // Oversize (> 5MB for research report) -> 413
    let big = h
        .http
        .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "slot": "report", "filename": "r.md", "content_type": "text/markdown", "size": 10 * 1024 * 1024 }))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);

    // Submit missing required output -> 400
    let miss_sub = h
        .http
        .post(format!("{}/tasks/{tid}/submit", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "result_note": "nộp chay" }))
        .send()
        .await
        .unwrap();
    assert_eq!(miss_sub.status(), 400);
    assert_eq!(miss_sub.json::<Value>().await.unwrap()["error"], "missing_output");

    // Valid upload-session -> PUT -> confirm -> submit
    let content = b"# Bao cao nghien cuu san pham X\nKet qua tot.".to_vec();
    let sha = sha256_hex(&content);
    let sess_res = h
        .http
        .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({
            "slot": "report",
            "filename": "report.md",
            "content_type": "text/markdown",
            "size": content.len()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_res.status(), 201);
    let sess: Value = sess_res.json().await.unwrap();
    let file_id = sess["file_id"].as_str().unwrap();
    let upload_uri = sess["upload_uri"].as_str().unwrap();
    let drive_path = sess["drive_path"].as_str().unwrap();
    assert!(drive_path.contains(&format!("{tid} — ")));
    assert!(drive_path.contains(" — NV-01-Research/output/report--"));

    let put_res = h
        .http
        .put(upload_uri)
        .body(content.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_res.status(), 200);

    let conf_res = h
        .http
        .post(format!("{}/tasks/{tid}/files/confirm", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "file_id": file_id, "sha256": sha, "size": content.len() }))
        .send()
        .await
        .unwrap();
    assert_eq!(conf_res.status(), 200);

    let sub_res = h
        .http
        .post(format!("{}/tasks/{tid}/submit", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "result_note": "Đã hoàn thành báo cáo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_res.status(), 200);
    assert_eq!(sub_res.json::<Value>().await.unwrap()["status"], "submitted");
}

async fn setup_submitted_research_task(h: &TestHarness, idem: &str) -> (String, String, String, String, Vec<u8>, String) {
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let task: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Nội dung nghiên cứu", idem)
        .await
        .json()
        .await
        .unwrap();
    let tid = task["task_id"].as_str().unwrap().to_string();

    h.http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();

    let bytes = b"# Report body".to_vec();
    let sha = sha256_hex(&bytes);
    let sess: Value = h
        .http
        .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({
            "slot": "report",
            "filename": "report.md",
            "content_type": "text/markdown",
            "size": bytes.len()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let file_id = sess["file_id"].as_str().unwrap().to_string();
    let upload_uri = sess["upload_uri"].as_str().unwrap().to_string();
    h.http.put(&upload_uri).body(bytes.clone()).send().await.unwrap();
    h.http
        .post(format!("{}/tasks/{tid}/files/confirm", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "file_id": file_id, "sha256": sha, "size": bytes.len() }))
        .send()
        .await
        .unwrap();
    h.http
        .post(format!("{}/tasks/{tid}/submit", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "result_note": "Done" }))
        .send()
        .await
        .unwrap();

    (mgr_tok, wrk_tok, tid, file_id, bytes, sha)
}

#[tokio::test]
async fn test_09_manager_review_revision_and_limit() {
    let h = spawn_harness(1800).await;
    let (mgr_tok, wrk_tok, tid, _, _, _) = setup_submitted_research_task(&h, "k9").await;

    // Revision 1 & 2 succeed; 3rd exceeds max_revisions (2) -> 409
    for rev in 1..=2 {
        let r_rev = h
            .http
            .post(format!("{}/tasks/{tid}/review", h.base_url))
            .bearer_auth(&mgr_tok)
            .json(&json!({ "decision": "revision", "note": format!("Cần bổ sung mục {rev}") }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_rev.status(), 200);
        assert_eq!(r_rev.json::<Value>().await.unwrap()["status"], "revision");

        // Worker reclaims & resubmits
        assert_eq!(
            h.http
                .post(format!("{}/tasks/{tid}/claim", h.base_url))
                .bearer_auth(&wrk_tok)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .post(format!("{}/tasks/{tid}/submit", h.base_url))
                .bearer_auth(&wrk_tok)
                .json(&json!({ "result_note": format!("Nộp lại lần {rev}") }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    let r_rev3 = h
        .http
        .post(format!("{}/tasks/{tid}/review", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({ "decision": "revision", "note": "Lần 3" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rev3.status(), 409);
    assert_eq!(r_rev3.json::<Value>().await.unwrap()["error"], "revision_limit");
}

#[tokio::test]
async fn test_10_manager_review_accepted_finalized() {
    let h = spawn_harness(1800).await;
    let (mgr_tok, wrk_tok, tid, _, _, _) = setup_submitted_research_task(&h, "k10").await;

    let acc = h
        .http
        .post(format!("{}/tasks/{tid}/review", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({ "decision": "accepted" }))
        .send()
        .await
        .unwrap();
    assert_eq!(acc.status(), 200);
    assert_eq!(acc.json::<Value>().await.unwrap()["status"], "done");

    // Any subsequent action -> 409 already_finalized
    let r_claim = h
        .http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim.status(), 409);
    assert_eq!(r_claim.json::<Value>().await.unwrap()["error"], "already_finalized");

    let r_sub = h
        .http
        .post(format!("{}/tasks/{tid}/submit", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "result_note": "late" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sub.status(), 409);
    assert_eq!(r_sub.json::<Value>().await.unwrap()["error"], "already_finalized");
}

#[tokio::test]
async fn test_11_restart_persistence_and_download_sha256() {
    let h = spawn_harness(1800).await;
    let (mgr_tok, wrk_tok, tid, file_id, orig_bytes, orig_sha) =
        setup_submitted_research_task(&h, "k11").await;

    // Simulate BE restart by reopening SQLite from same path and spinning up a new router
    let reopened_db = Db::open(h.db_path.to_str().unwrap()).unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let base2 = format!("http://{addr2}");
    let state2 = build_app_state(h.state.config.clone(), reopened_db, Some(h.mock_drive.clone()));
    let router2 = build_router(state2);
    tokio::spawn(async move {
        axum::serve(listener2, router2).await.unwrap();
    });

    let detail: Value = h
        .http
        .get(format!("{base2}/tasks/{tid}"))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["task_id"], tid);
    assert_eq!(detail["files"].as_array().unwrap().len(), 1);
    assert!(!detail["events"].as_array().unwrap().is_empty());

    let dl = h
        .http
        .get(format!("{base2}/tasks/{tid}/files/{file_id}/download"))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), 200);
    let dl_bytes = dl.bytes().await.unwrap().to_vec();
    assert_eq!(dl_bytes, orig_bytes);
    assert_eq!(sha256_hex(&dl_bytes), orig_sha);
}

#[tokio::test]
async fn test_12_drive_privacy_and_download_access_control() {
    let h = spawn_harness(1800).await;
    let (_mgr_tok, _wrk_tok, tid, file_id, _, _) = setup_submitted_research_task(&h, "k12").await;

    // Create Agent B who has NO ownership of this task
    let (_wrk_b, tok_b) = h
        .owner_create_agent("NV-02-Other", "worker", &["research"], 1, 2)
        .await;

    // Check Mock Drive folder tree & strict privacy (no folder/file is public)
    let folders = h.mock_drive.list_all_folders();
    assert!(folders.iter().all(|f| !f.is_public));
    assert!(folders.iter().any(|f| f.name.starts_with(&format!("{tid} — ")) && f.name.ends_with(" — NV-01-Research")));

    // Agent B trying to download Agent A's file -> 404
    let r_b = h
        .http
        .get(format!("{}/tasks/{tid}/files/{file_id}/download", h.base_url))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), 404);

    // No token -> 401
    let r_no = h
        .http
        .get(format!("{}/tasks/{tid}/files/{file_id}/download", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r_no.status(), 401);
}

#[tokio::test]
async fn test_13_idempotency_same_and_conflict() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, _) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let r1 = h
        .manager_create_research(&mgr_tok, &wrk_id, "Câu hỏi A", "idem-13")
        .await;
    assert_eq!(r1.status(), 201);
    let t1: Value = r1.json().await.unwrap();

    // Same key + same payload -> 200 returning exact same task_id
    let r2 = h
        .manager_create_research(&mgr_tok, &wrk_id, "Câu hỏi A", "idem-13")
        .await;
    assert_eq!(r2.status(), 200);
    let t2: Value = r2.json().await.unwrap();
    assert_eq!(t1["task_id"], t2["task_id"]);

    // Same key + different payload -> 409 idempotency_conflict
    let r3 = h
        .manager_create_research(&mgr_tok, &wrk_id, "Câu hỏi B khác", "idem-13")
        .await;
    assert_eq!(r3.status(), 409);
    assert_eq!(r3.json::<Value>().await.unwrap()["error"], "idempotency_conflict");
}

#[tokio::test]
async fn test_14_dedupe_possible_duplicate_warning() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, _) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let t1: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Nội dung y hệt", "idem-14-a")
        .await
        .json()
        .await
        .unwrap();
    let t2: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Nội dung y hệt", "idem-14-b")
        .await
        .json()
        .await
        .unwrap();

    assert_ne!(t1["task_id"], t2["task_id"]);
    assert_eq!(t2["possible_duplicate_of"], t1["task_id"]);
}

#[tokio::test]
async fn test_15_lease_expiry_recovery() {
    let h = spawn_harness(1).await; // 1-second lease for test
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let t: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Test lease", "idem-15")
        .await
        .json()
        .await
        .unwrap();
    let tid = t["task_id"].as_str().unwrap();

    let c = h
        .http
        .post(format!("{}/tasks/{tid}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(c.status(), 200);

    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let recovered = h.state.db.recover_expired_leases(2).unwrap();
    assert_eq!(recovered, 1);

    let detail: Value = h
        .http
        .get(format!("{}/tasks/{tid}", h.base_url))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["status"], "pending");
    assert!(detail["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|ev| ev["event"] == "lease_expired"));
}

#[tokio::test]
async fn test_16_pause_worker_blocks_create_and_claim() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    // Create 1 task before pause so we can also test claim block
    let t1: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Trước khi pause", "idem-16a")
        .await
        .json()
        .await
        .unwrap();
    let tid1 = t1["task_id"].as_str().unwrap();

    // Pause worker
    let p = h
        .http
        .post(format!("{}/admin/api/agents/{wrk_id}/pause", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(p.status(), 200);

    // Manager creating new task for paused worker -> 422 agent_paused
    let r_create = h
        .manager_create_research(&mgr_tok, &wrk_id, "Sau khi pause", "idem-16b")
        .await;
    assert_eq!(r_create.status(), 422);
    assert_eq!(r_create.json::<Value>().await.unwrap()["error"], "agent_paused");

    // Paused worker claiming pending task -> 403
    let r_claim = h
        .http
        .post(format!("{}/tasks/{tid1}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim.status(), 403);
}

#[tokio::test]
async fn test_17_revoke_and_rotate_token() {
    let h = spawn_harness(1800).await;
    let (wrk_id, old_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;

    // Revoke -> old token fails immediately with 401
    let r_rev = h
        .http
        .post(format!("{}/admin/api/agents/{wrk_id}/revoke", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_rev.status(), 200);

    let r_old = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .bearer_auth(&old_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_old.status(), 401);

    // Re-issue token -> new token works, old token still 401
    let r_rot = h
        .http
        .post(format!("{}/admin/api/agents/{wrk_id}/rotate-token", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "reactivate": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rot.status(), 200);
    let new_tok = r_rot.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let r_new = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .bearer_auth(&new_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_new.status(), 200);
}

#[tokio::test]
async fn test_18_global_stop_blocks_and_resumes() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Research", "worker", &["research"], 1, 2)
        .await;
    h.owner_delegate(&wrk_id, &["research"], 1, None).await;

    let t1: Value = h
        .manager_create_research(&mgr_tok, &wrk_id, "Trước global stop", "idem-18a")
        .await
        .json()
        .await
        .unwrap();
    let tid1 = t1["task_id"].as_str().unwrap();

    // Enable Global Stop -> create & claim return 423, poll still works and reports global_stop=true
    h.http
        .post(format!("{}/admin/api/global-stop", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "enabled": true, "reason": "Kiểm tra hệ thống" }))
        .send()
        .await
        .unwrap();

    let r_create = h
        .manager_create_research(&mgr_tok, &wrk_id, "Trong global stop", "idem-18b")
        .await;
    assert_eq!(r_create.status(), 423);

    let r_claim = h
        .http
        .post(format!("{}/tasks/{tid1}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim.status(), 423);

    let v: Value = h
        .http
        .get(format!("{}/inbox/version", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["global_stop"], true);

    // Disable Global Stop -> works again
    h.http
        .post(format!("{}/admin/api/global-stop", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();

    let r_claim_ok = h
        .http
        .post(format!("{}/tasks/{tid1}/claim", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim_ok.status(), 200);
}

#[tokio::test]
async fn test_19_media_generate_and_audio_generate_templates() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent(
            "NV-01-MediaAudio",
            "worker",
            &["media_generate", "audio_generate"],
            1,
            4,
        )
        .await;
    h.owner_delegate(&wrk_id, &["media_generate", "audio_generate"], 1, None)
        .await;

    // 1. media_generate: invalid extra field -> 400
    let bad_media = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "media_generate",
            "assigned_to": wrk_id,
            "title": "Tạo ảnh sản phẩm",
            "params": { "prompt": "Chụp studio", "unknown_x": 1 },
            "idempotency_key": "m19-bad"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_media.status(), 400);

    // Valid media_generate -> 201, upload image/png -> confirm -> submit
    let ok_media = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "media_generate",
            "assigned_to": wrk_id,
            "title": "Tạo ảnh sản phẩm A",
            "params": {
                "prompt": "Ảnh studio sản phẩm A nền tối tối giản",
                "format": "image_png",
                "aspect_ratio": "9:16",
                "count": 1
            },
            "idempotency_key": "m19-ok"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_media.status(), 201);
    let media_tid = ok_media.json::<Value>().await.unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        h.http
            .post(format!("{}/tasks/{media_tid}/claim", h.base_url))
            .bearer_auth(&wrk_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Wrong MIME type on output_media -> 400
    let wrong_mime = h
        .http
        .post(format!("{}/tasks/{media_tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({
            "slot": "output_media",
            "filename": "doc.pdf",
            "content_type": "application/pdf",
            "size": 100
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_mime.status(), 400);

    let img_bytes = b"fake-png-bytes".to_vec();
    let img_sha = sha256_hex(&img_bytes);
    let img_sess: Value = h
        .http
        .post(format!("{}/tasks/{media_tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({
            "slot": "output_media",
            "filename": "product.png",
            "content_type": "image/png",
            "size": img_bytes.len()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    h.http
        .put(img_sess["upload_uri"].as_str().unwrap())
        .body(img_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{media_tid}/files/confirm", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({
                "file_id": img_sess["file_id"].as_str().unwrap(),
                "sha256": img_sha,
                "size": img_bytes.len()
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{media_tid}/submit", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({ "result_note": "Đã tạo xong ảnh" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 2. audio_generate: valid task -> claim -> upload audio/mpeg -> confirm -> submit
    let ok_audio = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "audio_generate",
            "assigned_to": wrk_id,
            "title": "Đọc voiceover quảng cáo",
            "params": {
                "script": "Xin chào mọi người, hôm nay mình giới thiệu sản phẩm A.",
                "voice_style": "Nữ miền Nam, tự nhiên",
                "format": "mp3"
            },
            "idempotency_key": "a19-ok"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_audio.status(), 201);
    let audio_tid = ok_audio.json::<Value>().await.unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        h.http
            .post(format!("{}/tasks/{audio_tid}/claim", h.base_url))
            .bearer_auth(&wrk_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let aud_bytes = b"fake-mp3-audio-bytes".to_vec();
    let aud_sha = sha256_hex(&aud_bytes);
    let aud_sess: Value = h
        .http
        .post(format!("{}/tasks/{audio_tid}/upload-session", h.base_url))
        .bearer_auth(&wrk_tok)
        .json(&json!({
            "slot": "output_audio",
            "filename": "voice.mp3",
            "content_type": "audio/mpeg",
            "size": aud_bytes.len()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    h.http
        .put(aud_sess["upload_uri"].as_str().unwrap())
        .body(aud_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{audio_tid}/files/confirm", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({
                "file_id": aud_sess["file_id"].as_str().unwrap(),
                "sha256": aud_sha,
                "size": aud_bytes.len()
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{audio_tid}/submit", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({ "result_note": "Đã tạo xong audio" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn test_20_flexible_token_headers_view_token_and_delete_agent() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    let h = spawn_harness(1800).await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-Vault-Test", "worker", &["research"], 1, 2)
        .await;

    // 1. Various token header formats Muse / Secure Vault might send
    let formats = [
        ("Authorization", format!("Bearer {wrk_tok}")),
        ("Authorization", format!("BEARER {wrk_tok}")),
        ("Authorization", format!("Bearer Bearer {wrk_tok}")),
        ("Authorization", format!("Bearer \"{wrk_tok}\"")),
        ("Authorization", format!("Basic {}", B64.encode(format!("user:{wrk_tok}")))),
        ("Authorization", format!("Basic {}", B64.encode(format!(":{wrk_tok}")))),
        ("Authorization", wrk_tok.clone()),
        ("X-API-Key", wrk_tok.clone()),
    ];
    for (hdr, val) in &formats {
        let r = h
            .http
            .get(format!("{}/agents/me", h.base_url))
            .header(*hdr, val)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "Header {hdr}: {val} should succeed");
    }

    // Wrong token must still fail 401
    let r_bad = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .header("X-API-Key", "invalid_tok_123")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 401);

    // 2. Owner can view token again; Worker calling view token gets 403
    let r_view_worker = h
        .http
        .get(format!("{}/admin/api/agents/{wrk_id}/token", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_view_worker.status(), 403);

    let r_view_owner = h
        .http
        .get(format!("{}/admin/api/agents/{wrk_id}/token", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_view_owner.status(), 200);
    let view_body: Value = r_view_owner.json().await.unwrap();
    assert_eq!(view_body["token"], wrk_tok);

    // 3. Owner deletes agent -> token immediately invalidated (401) and agent gone from list
    let r_del = h
        .http
        .delete(format!("{}/admin/api/agents/{wrk_id}", h.base_url))
        .header(reqwest::header::COOKIE, &h.owner_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_del.status(), 200);
    assert_eq!(r_del.json::<Value>().await.unwrap()["deleted"], true);

    let r_after = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .bearer_auth(&wrk_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r_after.status(), 401);
}

#[tokio::test]
async fn test_21_trust_level_2_and_yellow_reason_rules() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk2_id, wrk2_tok) = h
        .owner_create_agent("NV-02-Trust2", "worker", &["research", "video_remake"], 2, 4)
        .await;
    let (wrk1_id, wrk1_tok) = h
        .owner_create_agent("NV-01-Trust1", "worker", &["research"], 1, 2)
        .await;

    h.owner_delegate(&wrk2_id, &["research", "video_remake"], 2, None)
        .await;
    h.owner_delegate(&wrk1_id, &["research"], 1, None).await;

    // 1. Worker trust_level=2: first task of `research` -> yellow with yellow_reason=first_template_use
    let t1_res = h
        .manager_create_research(&mgr_tok, &wrk2_id, "Phân tích ngành gia dụng", "v23-21a")
        .await;
    assert_eq!(t1_res.status(), 201);
    let t1: Value = t1_res.json().await.unwrap();
    assert_eq!(t1["risk_tier"], "yellow");
    assert_eq!(t1["yellow_reason"], "first_template_use");
    let t1_id = t1["task_id"].as_str().unwrap();

    // Trust 2 worker claims, logs trust2_auto progress note, uploads & submits WITHOUT needs_approval
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{t1_id}/claim", h.base_url))
            .bearer_auth(&wrk2_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{t1_id}/progress", h.base_url))
            .bearer_auth(&wrk2_tok)
            .json(&json!({ "note": "trust2_auto: yellow_reason=first_template_use" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let rep = b"# Report".to_vec();
    let rep_sha = sha256_hex(&rep);
    let sess: Value = h
        .http
        .post(format!("{}/tasks/{t1_id}/upload-session", h.base_url))
        .bearer_auth(&wrk2_tok)
        .json(&json!({
            "slot": "report",
            "filename": "report.md",
            "content_type": "text/markdown",
            "size": rep.len()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    h.http
        .put(sess["upload_uri"].as_str().unwrap())
        .body(rep.clone())
        .send()
        .await
        .unwrap();
    h.http
        .post(format!("{}/tasks/{t1_id}/files/confirm", h.base_url))
        .bearer_auth(&wrk2_tok)
        .json(&json!({
            "file_id": sess["file_id"].as_str().unwrap(),
            "sha256": rep_sha,
            "size": rep.len()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{t1_id}/submit", h.base_url))
            .bearer_auth(&wrk2_tok)
            .json(&json!({ "result_note": "Xong mức 2" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let t1_detail: Value = h
        .http
        .get(format!("{}/tasks/{t1_id}", h.base_url))
        .bearer_auth(&mgr_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let events = t1_detail["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["event"] == "progress"
            && e["note"]
                .as_str()
                .unwrap()
                .contains("trust2_auto: yellow_reason=first_template_use")));
    assert!(!events.iter().any(|e| e["event"] == "needs_approval"));

    // 2. Second task of `research` (no URL) -> green, yellow_reason: null
    let t2: Value = h
        .manager_create_research(&mgr_tok, &wrk2_id, "Câu hỏi lần 2", "v23-21b")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(t2["risk_tier"], "green");
    assert!(t2["yellow_reason"].is_null());

    // 3. Task with external URL (even on first use of video_remake) -> yellow_reason = "external_url" (VÀNG-bất-thường)
    let t_url: Value = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "video_remake",
            "assigned_to": wrk2_id,
            "title": "Remake theo link ngoài",
            "params": {
                "brief": "Tham khảo https://example.com/demo-video",
                "product_info": "Sản phẩm Y"
            },
            "idempotency_key": "v23-21c"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t_url["risk_tier"], "yellow");
    assert_eq!(t_url["yellow_reason"], "external_url");

    // 4. Worker trust_level=1: first_template_use -> yellow, stays needs_approval when worker escalates
    let t_w1: Value = h
        .manager_create_research(&mgr_tok, &wrk1_id, "Task đầu của trust 1", "v23-21d")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(t_w1["risk_tier"], "yellow");
    assert_eq!(t_w1["yellow_reason"], "first_template_use");
    let t_w1_id = t_w1["task_id"].as_str().unwrap();
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{t_w1_id}/needs-approval", h.base_url))
            .bearer_auth(&wrk1_tok)
            .json(&json!({ "reason": "trust 1 cần Owner duyệt task vàng" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 5. Downgrade wrk2 from trust_level 2 -> 1 via new delegation; verify /agents/me reflects trust_level 1
    let t2_id = t2["task_id"].as_str().unwrap();
    assert_eq!(
        h.http
            .post(format!("{}/tasks/{t2_id}/claim", h.base_url))
            .bearer_auth(&wrk2_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    h.owner_delegate(&wrk2_id, &["research", "video_remake"], 1, None)
        .await;
    let me2: Value = h
        .http
        .get(format!("{}/agents/me", h.base_url))
        .bearer_auth(&wrk2_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me2["agent"]["trust_level"], 1);
    assert_eq!(me2["delegation"]["trust_level"], 1);

    // 6. Trust 2 still rejects Red forbidden content with 400
    let r_red = h
        .manager_create_research(
            &mgr_tok,
            &wrk2_id,
            "Chuyển khoản thanh toán hóa đơn ngay",
            "v23-21e",
        )
        .await;
    assert_eq!(r_red.status(), 400);
    assert_eq!(r_red.json::<Value>().await.unwrap()["error"], "forbidden_content");
}

#[tokio::test]
async fn test_22_flattened_drive_output_folder_v23() {
    let h = spawn_harness(1800).await;
    let (_mgr_id, mgr_tok) = h
        .owner_create_agent("QL-QuanLy", "manager", &[], 1, 2)
        .await;
    let (wrk_id, wrk_tok) = h
        .owner_create_agent("NV-01-Video", "worker", &["video_remake"], 2, 2)
        .await;
    h.owner_delegate(&wrk_id, &["video_remake"], 2, None).await;

    let t: Value = h
        .http
        .post(format!("{}/tasks", h.base_url))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "video_remake",
            "assigned_to": wrk_id,
            "title": "Remake clip máy xay",
            "params": {
                "brief": "Làm clip 20s",
                "product_info": "Máy xay mini",
                "rules": ["clean_version_required"]
            },
            "idempotency_key": "v23-flat-22"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tid = t["task_id"].as_str().unwrap();

    assert_eq!(
        h.http
            .post(format!("{}/tasks/{tid}/claim", h.base_url))
            .bearer_auth(&wrk_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let v1 = b"video-main-mp4-data".to_vec();
    let v1_sha = sha256_hex(&v1);
    let v2 = b"video-clean-mp4-data".to_vec();
    let v2_sha = sha256_hex(&v2);

    let mut uploaded_ids = Vec::new();
    for (slot, fname, data, sha) in [
        ("final_video", "remake.mp4", v1.clone(), v1_sha.clone()),
        ("final_video_clean", "remake.mp4", v2.clone(), v2_sha.clone()),
    ] {
        let sess: Value = h
            .http
            .post(format!("{}/tasks/{tid}/upload-session", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({
                "slot": slot,
                "filename": fname,
                "content_type": "video/mp4",
                "size": data.len()
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dp = sess["drive_path"].as_str().unwrap();
        assert!(
            dp.contains(&format!("/output/{slot}--")),
            "drive_path '{dp}' missing flattened slot prefix"
        );
        h.http
            .put(sess["upload_uri"].as_str().unwrap())
            .body(data.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            h.http
                .post(format!("{}/tasks/{tid}/files/confirm", h.base_url))
                .bearer_auth(&wrk_tok)
                .json(&json!({
                    "file_id": sess["file_id"].as_str().unwrap(),
                    "sha256": sha,
                    "size": data.len()
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        uploaded_ids.push((sess["file_id"].as_str().unwrap().to_string(), data, sha));
    }

    assert_eq!(
        h.http
            .post(format!("{}/tasks/{tid}/submit", h.base_url))
            .bearer_auth(&wrk_tok)
            .json(&json!({ "result_note": "Đủ 2 slot" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Inspect MockDriveBackend tree directly:
    // 1. Task folder exists under root
    let all_folders = h.mock_drive.list_all_folders();
    let task_folder = all_folders
        .iter()
        .find(|f| f.name.starts_with(&format!("{tid} — ")) && f.name.ends_with(" — NV-01-Video"))
        .expect("task folder missing");

    // 2. Output folder exists under task folder and has ZERO subfolders!
    let task_children = h.mock_drive.list_child_folders(&task_folder.id);
    let output_folder = task_children
        .iter()
        .find(|f| f.name == "output")
        .expect("output folder missing");
    let output_subfolders = h.mock_drive.list_child_folders(&output_folder.id);
    assert!(
        output_subfolders.is_empty(),
        "output/ must be flat (no slot subfolders), found: {:?}",
        output_subfolders.iter().map(|f| &f.name).collect::<Vec<_>>()
    );

    // 3. Output folder contains BOTH files directly with `{slot}--` prefixes
    let output_files = h.mock_drive.list_files_in_folder(&output_folder.id);
    assert_eq!(output_files.len(), 2);
    assert!(output_files.iter().any(|f| f.name.starts_with("final_video--")));
    assert!(output_files.iter().any(|f| f.name.starts_with("final_video_clean--")));

    // 4. Both files download cleanly via BE stream endpoint with exact sha256
    for (fid, orig_data, orig_sha) in uploaded_ids {
        let dl = h
            .http
            .get(format!("{}/tasks/{tid}/files/{fid}/download", h.base_url))
            .bearer_auth(&mgr_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), 200);
        let got = dl.bytes().await.unwrap().to_vec();
        assert_eq!(got, orig_data);
        assert_eq!(sha256_hex(&got), orig_sha);
    }
}

#[tokio::test]
async fn test_26_push_wakeup_config_and_triggers() {
    use axum::{routing::{get, post}, Json, Router};
    use std::sync::{Arc, Mutex};

    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = received.clone();

    let mock_wakeup_app = Router::new()
        .route("/healthz", get(|| async { Json(json!({ "ok": true, "service": "mock-wakeup" })) }))
        .route(
            "/wakeup",
            post(move |Json(payload): Json<Value>| {
                let rec = rec_clone.clone();
                async move {
                    rec.lock().unwrap().push(payload);
                    Json(json!({ "ok": true, "status": "sent", "detail": "mock sent", "elapsed_ms": 12 }))
                }
            }),
        )
        .route(
            "/test-proxy",
            post(|Json(_p): Json<Value>| async {
                Json(json!({ "ok": true, "ip": "1.2.3.4", "country": "SG", "warning_vn": false }))
            }),
        );

    let wk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_addr = wk_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(wk_listener, mock_wakeup_app).await.unwrap();
    });
    let wk_url = format!("http://127.0.0.1:{}", wk_addr.port());

    // Build custom harness wired to mock wakeup sidecar
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let db_path = std::env::temp_dir().join(format!(
        "muse_bridge_v2_wk_test_{}.db",
        uuid::Uuid::new_v4().simple()
    ));
    let owner_pw = "test-owner-pass-wakeup";
    let config = AppConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        public_base_url: base_url.clone(),
        database_path: db_path.to_string_lossy().to_string(),
        owner_password_hash: sha256_hex(owner_pw.as_bytes()),
        session_secret: "wakeup_test_session_secret_32_chars_minimum".to_string(),
        drive_backend: DriveBackendKind::Mock,
        google_client_id: String::new(),
        google_client_secret: String::new(),
        drive_refresh_token: None,
        drive_root_folder_id: None,
        url_allowlist: Vec::new(),
        default_delegation_days: 7,
        lease_duration_secs: 1800,
        max_lease_renewals: 2,
        rate_limit_default_per_min: 1000,
        rate_limit_inbox_version_per_min: 2000,
        forbidden_keywords_extra: Vec::new(),
        wakeup_service_url: Some(wk_url),
        wakeup_api_key: "wk-secret".to_string(),
        wakeup_cooldown_secs: 3,
    };
    let db = Db::open(&config.database_path).unwrap();
    let mock_drive = Arc::new(MockDriveBackend::new(base_url.clone()));
    let state = build_app_state(config, db, Some(mock_drive));
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = Client::new();
    let login = http
        .post(format!("{base_url}/admin/login"))
        .json(&json!({ "password": owner_pw }))
        .send()
        .await
        .unwrap();
    let owner_cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Create Manager & Worker
    let mgr_res: Value = http
        .post(format!("{base_url}/admin/api/agents"))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .json(&json!({ "display_name": "QL-WK", "role": "manager", "capabilities": [], "trust_level": 1, "max_concurrent_tasks": 2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mgr_id = mgr_res["agent"]["agent_id"].as_str().unwrap().to_string();
    let mgr_tok = mgr_res["token"].as_str().unwrap().to_string();

    let wrk_res: Value = http
        .post(format!("{base_url}/admin/api/agents"))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .json(&json!({ "display_name": "NV-WK", "role": "worker", "capabilities": ["research"], "trust_level": 1, "max_concurrent_tasks": 2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wrk_id = wrk_res["agent"]["agent_id"].as_str().unwrap().to_string();
    let wrk_tok = wrk_res["token"].as_str().unwrap().to_string();

    http.post(format!("{base_url}/admin/api/delegations"))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .json(&json!({ "agent_id": wrk_id, "template_ids": ["research"], "trust_level": 1, "duration_days": 7, "note": "ok" }))
        .send()
        .await
        .unwrap();

    // Configure Push Wakeup for BOTH Worker and Manager (encrypted cookie + proxy)
    for (aid, ck, px) in [
        (&wrk_id, "hatch_sess=wrk_secret_cookie", "http://u:p@10.0.0.1:8080"),
        (&mgr_id, "hatch_sess=mgr_secret_cookie", "socks5://u:p@10.0.0.2:1080"),
    ] {
        let up = http
            .put(format!("{base_url}/admin/api/agents/{aid}/wakeup"))
            .header(reqwest::header::COOKIE, &owner_cookie)
            .json(&json!({
                "enabled": true,
                "cookie": ck,
                "proxy_url": px,
                "skip_if_busy": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(up.status(), 200);
        let body: Value = up.json().await.unwrap();
        assert_eq!(body["wakeup"]["enabled"], true);
        assert_eq!(body["wakeup"]["has_cookie"], true);
        // Proxy password must never be exposed in proxy_hint
        assert!(!body["wakeup"]["proxy_hint"].as_str().unwrap().contains("u:p"));
    }

    // 1. Manager creates task -> should automatically wake up Worker
    let t_res = http
        .post(format!("{base_url}/tasks"))
        .bearer_auth(&mgr_tok)
        .json(&json!({
            "template_id": "research",
            "assigned_to": wrk_id,
            "title": "Test wakeup worker",
            "params": { "question": "Check wakeup", "sources_hint": "2026" },
            "idempotency_key": "wk-idem-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t_res.status(), 201);
    let tid = t_res.json::<Value>().await.unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    {
        let calls = received.lock().unwrap();
        assert_eq!(calls.len(), 1, "Worker should be woken up once on task creation");
        assert_eq!(calls[0]["agent_id"], wrk_id);
        assert_eq!(calls[0]["cookie"], "hatch_sess=wrk_secret_cookie");
        assert_eq!(calls[0]["proxy_url"], "http://u:p@10.0.0.1:8080");
        assert!(calls[0]["message"].as_str().unwrap().contains("GET /inbox"));
    }

    // 2. Worker marks needs_approval -> should automatically wake up Manager
    let na = http
        .post(format!("{base_url}/tasks/{tid}/needs-approval"))
        .bearer_auth(&wrk_tok)
        .json(&json!({ "reason": "Cần Owner duyệt lần đầu" }))
        .send()
        .await
        .unwrap();
    assert_eq!(na.status(), 200);

    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    {
        let calls = received.lock().unwrap();
        assert_eq!(calls.len(), 2, "Manager should be woken up when Worker updates task");
        assert_eq!(calls[1]["agent_id"], mgr_id);
        assert_eq!(calls[1]["cookie"], "hatch_sess=mgr_secret_cookie");
        assert_eq!(calls[1]["skip_if_busy"], true);
        assert!(calls[1]["message"].as_str().unwrap().contains("GET /tasks?mine=created"));
    }

    // 3. Test proxy endpoint works through sidecar
    let tp: Value = http
        .post(format!("{base_url}/admin/api/wakeup/test-proxy"))
        .header(reqwest::header::COOKIE, &owner_cookie)
        .json(&json!({ "proxy_url": "http://u:p@10.0.0.1:8080" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tp["ok"], true);
    assert_eq!(tp["country"], "SG");
}
