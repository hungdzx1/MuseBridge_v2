use crate::auth::decrypt_token_for_owner;
use crate::db::Db;
use crate::error::ApiError;
use crate::models::{AgentRole, AgentStatus};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct WakeupDispatcher {
    service_url: Option<String>,
    api_key: String,
    cooldown_secs: u64,
    http: reqwest::Client,
    last_triggered: Arc<Mutex<HashMap<String, Instant>>>,
    trailing_scheduled: Arc<Mutex<HashMap<String, String>>>,
}

impl WakeupDispatcher {
    pub fn new(service_url: Option<String>, api_key: String, cooldown_secs: u64) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_default();
        Self {
            service_url: service_url.map(|u| u.trim_end_matches('/').to_string()),
            api_key,
            cooldown_secs,
            http,
            last_triggered: Arc::new(Mutex::new(HashMap::new())),
            trailing_scheduled: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.service_url.is_some()
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.api_key.is_empty() {
            req
        } else {
            req.header("X-Wakeup-Key", &self.api_key)
        }
    }

    pub async fn health(&self) -> Value {
        let Some(ref base) = self.service_url else {
            return json!({
                "configured": false,
                "ok": false,
                "detail": "Chưa cấu hình WAKEUP_SERVICE_URL"
            });
        };
        let url = format!("{base}/healthz");
        match self.http.get(&url).timeout(Duration::from_secs(5)).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("configured".into(), json!(true));
                        obj.insert("url".into(), json!(base));
                    }
                    v
                }
                Err(e) => json!({
                    "configured": true,
                    "ok": false,
                    "url": base,
                    "detail": format!("Phản hồi không hợp lệ: {e}")
                }),
            },
            Ok(resp) => json!({
                "configured": true,
                "ok": false,
                "url": base,
                "detail": format!("HTTP {}", resp.status())
            }),
            Err(e) => json!({
                "configured": true,
                "ok": false,
                "url": base,
                "detail": format!("Không kết nối được service Wakeup: {e}")
            }),
        }
    }

    pub async fn test_proxy(&self, proxy_url: Option<&str>) -> Result<Value, ApiError> {
        let base = self.service_url.as_deref().ok_or_else(|| {
            ApiError::bad_request(
                "wakeup_not_configured",
                "Chưa cấu hình WAKEUP_SERVICE_URL trên server",
            )
        })?;
        let url = format!("{base}/test-proxy");
        let resp = self
            .apply_auth(self.http.post(&url))
            .json(&json!({ "proxy_url": proxy_url }))
            .send()
            .await
            .map_err(|e| {
                ApiError::storage_unavailable(format!("Không gọi được service Wakeup: {e}"))
            })?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "ok": false, "error": "Invalid JSON response" }));
        if !status.is_success() {
            let msg = body
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("Lỗi kiểm tra proxy");
            return Err(ApiError::bad_request("proxy_test_failed", msg));
        }
        Ok(body)
    }

    /// Fire-and-forget asynchronous wakeup with trailing cooldown & retry-on-busy.
    pub fn trigger_async(
        &self,
        db: Db,
        session_secret: String,
        agent_id: String,
        reason: String,
    ) {
        if !self.is_configured() {
            return;
        }

        // Check debounce / cooldown in memory; if inside cooldown, schedule 1 trailing wakeup
        // instead of dropping the notification permanently.
        let wait_secs = {
            let mut map = match self.last_triggered.lock() {
                Ok(m) => m,
                Err(_) => return,
            };
            let now = Instant::now();
            if let Some(prev) = map.get(&agent_id) {
                let elapsed = now.duration_since(*prev);
                let cd = Duration::from_secs(self.cooldown_secs);
                if elapsed < cd {
                    let rem = (cd - elapsed).as_secs().max(1);
                    let mut trailing = match self.trailing_scheduled.lock() {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let already = trailing.contains_key(&agent_id);
                    trailing.insert(agent_id.clone(), reason.clone());
                    if already {
                        tracing::debug!(
                            agent_id = %agent_id,
                            reason = %reason,
                            "Wakeup coalesced into existing trailing retry"
                        );
                        return;
                    }
                    Some(rem)
                } else {
                    map.insert(agent_id.clone(), now);
                    None
                }
            } else {
                map.insert(agent_id.clone(), now);
                None
            }
        };

        let this = self.clone();
        tokio::spawn(async move {
            let mut active_reason = reason;
            if let Some(delay) = wait_secs {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                if let Ok(mut trailing) = this.trailing_scheduled.lock() {
                    if let Some(latest) = trailing.remove(&agent_id) {
                        active_reason = latest;
                    }
                }
                if let Ok(mut map) = this.last_triggered.lock() {
                    map.insert(agent_id.clone(), Instant::now());
                }
                if !has_pending_work(&db, &agent_id) {
                    return;
                }
            }

            // Up to 4 automatic retries if the agent is currently busy (`skipped_busy` / `skipped_in_flight`)
            for attempt in 0..=4u8 {
                match this
                    .execute_wakeup(&db, &session_secret, &agent_id, &active_reason, false)
                    .await
                {
                    Ok(body) => {
                        let st = body.get("status").and_then(|v| v.as_str()).unwrap_or("");
                        if matches!(st, "skipped_busy" | "skipped_in_flight") && attempt < 4 {
                            let retry_delay = this.cooldown_secs.clamp(15, 30);
                            tracing::info!(
                                agent_id = %agent_id,
                                status = %st,
                                attempt = attempt + 1,
                                retry_delay,
                                "Agent busy; scheduling automatic wakeup retry"
                            );
                            tokio::time::sleep(Duration::from_secs(retry_delay)).await;
                            if !has_pending_work(&db, &agent_id) {
                                tracing::debug!(
                                    agent_id = %agent_id,
                                    "Pending work already handled before wakeup retry"
                                );
                                break;
                            }
                            continue;
                        }
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %agent_id,
                            reason = %active_reason,
                            error = %e.message,
                            "Background push wakeup failed"
                        );
                        break;
                    }
                }
            }
        });
    }

    /// Synchronous wakeup used by Owner's manual "Test đánh thức" button in /admin.
    pub async fn trigger_now(
        &self,
        db: &Db,
        session_secret: &str,
        agent_id: &str,
        reason: &str,
    ) -> Result<Value, ApiError> {
        self.execute_wakeup(db, session_secret, agent_id, reason, true)
            .await
    }

    async fn execute_wakeup(
        &self,
        db: &Db,
        session_secret: &str,
        agent_id: &str,
        reason: &str,
        manual: bool,
    ) -> Result<Value, ApiError> {
        let base = self.service_url.as_deref().ok_or_else(|| {
            ApiError::bad_request(
                "wakeup_not_configured",
                "Chưa cấu hình WAKEUP_SERVICE_URL trên server",
            )
        })?;

        if !manual {
            if let Ok((true, _)) = db.get_global_stop() {
                return Ok(json!({ "ok": true, "status": "skipped_global_stop" }));
            }
        }

        let agent = db
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

        if !manual && agent.status != AgentStatus::Active {
            return Ok(json!({ "ok": true, "status": "skipped_inactive" }));
        }

        let Some(creds) = db.get_agent_wakeup_credentials(agent_id)? else {
            if manual {
                return Err(ApiError::bad_request(
                    "wakeup_not_setup",
                    "Agent chưa cấu hình cookie Push Wakeup",
                ));
            }
            return Ok(json!({ "ok": true, "status": "skipped_disabled" }));
        };

        if !manual && !creds.enabled {
            return Ok(json!({ "ok": true, "status": "skipped_disabled" }));
        }

        if creds.cookie_enc.trim().is_empty() {
            if manual {
                return Err(ApiError::bad_request(
                    "wakeup_missing_cookie",
                    "Agent chưa có cookie hatch_sess cho Push Wakeup",
                ));
            }
            return Ok(json!({ "ok": true, "status": "skipped_no_cookie" }));
        }

        let cookie = decrypt_token_for_owner(session_secret, &creds.cookie_enc).ok_or_else(|| {
            ApiError::internal("Không giải mã được cookie Wakeup (kiểm tra SESSION_SECRET)")
        })?;

        let proxy_url = if creds.proxy_enc.trim().is_empty() {
            None
        } else {
            decrypt_token_for_owner(session_secret, &creds.proxy_enc)
        };

        // Strictly Zero-Trust wake-up notification: NO free-text commands or untrusted payload.
        let message = match agent.role {
            AgentRole::Worker => format!(
                "[Bridge Wakeup] Có cập nhật công việc mới trên MuseBridge ({reason}). Hãy gọi GET /inbox để kiểm tra và xử lý theo đúng quy tắc ủy quyền."
            ),
            AgentRole::Manager => format!(
                "[Bridge Wakeup] Có cập nhật task từ nhân viên trên MuseBridge ({reason}). Hãy gọi GET /tasks?mine=created để kiểm tra và nghiệm thu."
            ),
        };

        let url = format!("{base}/wakeup");
        let resp = self
            .apply_auth(self.http.post(&url))
            .json(&json!({
                "agent_id": agent.agent_id,
                "display_name": agent.display_name,
                "cookie": cookie,
                "proxy_url": proxy_url,
                "message": message,
                "skip_if_busy": creds.skip_if_busy,
            }))
            .send()
            .await
            .map_err(|e| {
                let err_msg = format!("Không gọi được service Wakeup: {e}");
                let _ = db.record_agent_wakeup_result(agent_id, "error", &err_msg);
                ApiError::storage_unavailable(err_msg)
            })?;

        let status_code = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "ok": false, "status": "error", "detail": "Invalid JSON" }));

        let wk_status = body
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or(if status_code.is_success() { "sent" } else { "error" });
        let wk_detail = body
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let _ = db.record_agent_wakeup_result(agent_id, wk_status, wk_detail);
        let _ = db.append_audit(
            if manual { "owner" } else { "system" },
            "agent_wakeup",
            Some(agent_id),
            json!({
                "reason": reason,
                "status": wk_status,
                "detail": wk_detail,
                "manual": manual,
            }),
        );

        Ok(body)
    }
}

fn has_pending_work(db: &Db, agent_id: &str) -> bool {
    let Ok(Some(agent)) = db.get_agent(agent_id) else {
        return false;
    };
    if agent.status != AgentStatus::Active {
        return false;
    }
    match agent.role {
        AgentRole::Worker => db
            .get_inbox_version(agent_id)
            .map(|(count, _, global_stop)| !global_stop && count > 0)
            .unwrap_or(false),
        AgentRole::Manager => {
            if let Ok((true, _)) = db.get_global_stop() {
                return false;
            }
            let has_submitted = db
                .list_tasks_filtered(Some(agent_id), None, None, Some("submitted"), None, 1)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            if has_submitted {
                return true;
            }
            db.list_tasks_filtered(Some(agent_id), None, None, Some("needs_approval"), None, 1)
                .map(|v| !v.is_empty())
                .unwrap_or(false)
        }
    }
}
