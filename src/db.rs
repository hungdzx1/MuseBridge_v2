use crate::config::sha256_hex;
use crate::error::ApiError;
use crate::models::{
    Agent, AgentRole, AgentStatus, AgentWakeupInfo, AuditLog, Delegation, FileRecord,
    OutputSlotSpec, RiskTier, Task, TaskDetailResponse, TaskEvent, TaskStatus, YellowReason,
};

#[derive(Debug, Clone)]
pub struct WakeupCredentialsRow {
    pub enabled: bool,
    pub cookie_enc: String,
    pub proxy_enc: String,
    pub skip_if_busy: bool,
}
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn generate_id(prefix: &str) -> String {
    let part = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    format!("{prefix}_{}", &part[..20])
}

pub fn generate_raw_agent_token() -> String {
    let part = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    format!("mb2_{}", &part[..40])
}

impl Db {
    pub fn open(path: &str) -> Result<Self, String> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create DB parent dir: {e}"))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("Cannot open SQLite DB: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| format!("Failed to set SQLite pragmas: {e}"))?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS system_kv (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                trust_level INTEGER NOT NULL DEFAULT 0,
                max_concurrent_tasks INTEGER NOT NULL DEFAULT 2,
                token_hash TEXT NOT NULL,
                token_hint TEXT NOT NULL,
                token_enc TEXT NOT NULL DEFAULT '',
                last_heartbeat_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_display_name_ci
                ON agents(lower(display_name));
            CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token_hash
                ON agents(token_hash);

            CREATE TABLE IF NOT EXISTS delegations (
                delegation_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL REFERENCES agents(agent_id),
                template_ids_json TEXT NOT NULL,
                trust_level INTEGER NOT NULL DEFAULT 0,
                issued_by TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                note TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_delegations_agent ON delegations(agent_id, issued_at DESC);

            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                template_id TEXT NOT NULL,
                title TEXT NOT NULL,
                created_by TEXT NOT NULL,
                assigned_to TEXT NOT NULL REFERENCES agents(agent_id),
                assigned_to_name TEXT NOT NULL,
                delegation_id TEXT NOT NULL REFERENCES delegations(delegation_id),
                risk_tier TEXT NOT NULL,
                yellow_reason TEXT,
                params_json TEXT NOT NULL,
                output_slots_json TEXT NOT NULL,
                status TEXT NOT NULL,
                revision_count INTEGER NOT NULL DEFAULT 0,
                max_revisions INTEGER NOT NULL DEFAULT 2,
                idempotency_key TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                dedupe_hash TEXT NOT NULL,
                possible_duplicate_of TEXT,
                lease_owner TEXT,
                lease_expires_at TEXT,
                lease_renew_count INTEGER NOT NULL DEFAULT 0,
                drive_folder_id TEXT,
                deadline_at TEXT,
                result_note TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency
                ON tasks(created_by, idempotency_key);
            CREATE INDEX IF NOT EXISTS idx_tasks_assigned_status
                ON tasks(assigned_to, status, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_tasks_created_by
                ON tasks(created_by, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tasks_dedupe
                ON tasks(dedupe_hash);

            CREATE TABLE IF NOT EXISTS task_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL REFERENCES tasks(task_id),
                actor TEXT NOT NULL,
                actor_name TEXT NOT NULL,
                event TEXT NOT NULL,
                note TEXT NOT NULL,
                at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_task_events_task
                ON task_events(task_id, seq ASC);

            CREATE TABLE IF NOT EXISTS files (
                file_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES tasks(task_id),
                slot TEXT NOT NULL,
                filename TEXT NOT NULL,
                content_type TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL DEFAULT '',
                drive_file_id TEXT NOT NULL DEFAULT '',
                drive_folder_id TEXT NOT NULL DEFAULT '',
                drive_path TEXT NOT NULL DEFAULT '',
                confirmed INTEGER NOT NULL DEFAULT 0,
                uploaded_by TEXT NOT NULL,
                uploaded_by_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_files_task_slot
                ON files(task_id, slot, confirmed);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target_id TEXT,
                detail_json TEXT NOT NULL,
                at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_at
                ON audit_logs(id DESC);

            CREATE TABLE IF NOT EXISTS agent_wakeup (
                agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id) ON DELETE CASCADE,
                enabled INTEGER NOT NULL DEFAULT 0,
                cookie_enc TEXT NOT NULL DEFAULT '',
                proxy_enc TEXT NOT NULL DEFAULT '',
                proxy_hint TEXT NOT NULL DEFAULT '',
                skip_if_busy INTEGER NOT NULL DEFAULT 1,
                last_wakeup_at TEXT,
                last_wakeup_status TEXT,
                last_wakeup_detail TEXT,
                updated_at TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| format!("DB migration failed: {e}"))?;

        // Idempotent column migrations for existing SQLite databases
        let _ = conn.execute(
            "ALTER TABLE agents ADD COLUMN token_enc TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN yellow_reason TEXT",
            [],
        );

        Ok(())
    }

    // -------------------------------------------------------------------------
    // system_kv helpers
    // -------------------------------------------------------------------------

    pub fn get_kv(&self, key: &str) -> Result<Option<String>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row("SELECT v FROM system_kv WHERE k = ?1", params![key], |r| r.get(0))
            .optional()
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn set_kv(&self, key: &str, val: &str) -> Result<(), ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO system_kv(k, v) VALUES(?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, val],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn get_global_stop(&self) -> Result<(bool, Option<String>), ApiError> {
        let enabled = self
            .get_kv("global_stop")?
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let reason = self.get_kv("global_stop_reason")?;
        Ok((enabled, reason))
    }

    pub fn set_global_stop(
        &self,
        enabled: bool,
        reason: Option<&str>,
        actor: &str,
    ) -> Result<(), ApiError> {
        self.set_kv("global_stop", if enabled { "1" } else { "0" })?;
        if let Some(r) = reason {
            self.set_kv("global_stop_reason", r)?;
        }
        self.append_audit(
            actor,
            if enabled { "global_stop_enabled" } else { "global_stop_disabled" },
            None,
            serde_json::json!({ "enabled": enabled, "reason": reason }),
        )
    }

    // -------------------------------------------------------------------------
    // Audit Log (append-only)
    // -------------------------------------------------------------------------

    pub fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target_id: Option<&str>,
        detail: Value,
    ) -> Result<(), ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let at = now_iso();
        let detail_json = serde_json::to_string(&detail).unwrap_or_else(|_| "{}".to_string());
        conn.execute(
            "INSERT INTO audit_logs(actor, action, target_id, detail_json, at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![actor, action, target_id, detail_json, at],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn list_audit_logs(
        &self,
        actor_filter: Option<&str>,
        action_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLog>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let lim = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT id, actor, action, target_id, detail_json, at
                 FROM audit_logs
                 WHERE (?1 IS NULL OR actor = ?1)
                   AND (?2 IS NULL OR action = ?2)
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let rows = stmt
            .query_map(params![actor_filter, action_filter, lim], |r| {
                let detail_s: String = r.get(4)?;
                Ok(AuditLog {
                    id: r.get(0)?,
                    actor: r.get(1)?,
                    action: r.get(2)?,
                    target_id: r.get(3)?,
                    detail: serde_json::from_str(&detail_s).unwrap_or(Value::Null),
                    at: r.get(5)?,
                })
            })
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| ApiError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Agents
    // -------------------------------------------------------------------------

    pub fn create_agent(
        &self,
        display_name: &str,
        role: AgentRole,
        capabilities: &[String],
        trust_level: u8,
        max_concurrent_tasks: u32,
        session_secret: &str,
        owner_actor: &str,
    ) -> Result<(Agent, String), ApiError> {
        let clean_name = validate_display_name(display_name)?;
        let raw_token = generate_raw_agent_token();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let token_enc = crate::auth::encrypt_token_for_owner(session_secret, &raw_token);
        let token_hint = raw_token
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();

        let agent_id = generate_id("agt");
        let now = now_iso();
        let caps_json = serde_json::to_string(capabilities).unwrap_or_else(|_| "[]".to_string());
        let trust = trust_level.min(2) as i64;
        let max_conc = max_concurrent_tasks.clamp(1, 20) as i64;

        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let dup: Option<String> = tx
                .query_row(
                    "SELECT agent_id FROM agents WHERE lower(display_name) = lower(?1)",
                    params![clean_name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ApiError::internal(e.to_string()))?;

            if dup.is_some() {
                return Err(ApiError::conflict(
                    "duplicate_display_name",
                    format!("Tên '{clean_name}' đã tồn tại trong hệ thống (không tái sử dụng tên cũ)"),
                ));
            }

            tx.execute(
                "INSERT INTO agents(
                    agent_id, display_name, role, status, capabilities_json,
                    trust_level, max_concurrent_tasks, token_hash, token_hint, token_enc,
                    last_heartbeat_at, created_at, updated_at
                 ) VALUES(?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?10)",
                params![
                    agent_id,
                    clean_name,
                    role.as_str(),
                    caps_json,
                    trust,
                    max_conc,
                    token_hash,
                    token_hint,
                    token_enc,
                    now,
                ],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }

        self.append_audit(
            owner_actor,
            "agent_created",
            Some(&agent_id),
            serde_json::json!({
                "display_name": clean_name,
                "role": role.as_str(),
                "capabilities": capabilities,
                "trust_level": trust_level.min(2),
            }),
        )?;

        let agent = self
            .get_agent(&agent_id)?
            .ok_or_else(|| ApiError::internal("Created agent missing"))?;
        Ok((agent, raw_token))
    }

    pub fn get_agent(&self, agent_id: &str) -> Result<Option<Agent>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut agent = conn
            .query_row(
                "SELECT agent_id, display_name, role, status, capabilities_json,
                        trust_level, max_concurrent_tasks, last_heartbeat_at,
                        created_at, updated_at, token_hint
                 FROM agents WHERE agent_id = ?1",
                params![agent_id],
                row_to_agent,
            )
            .optional()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if let Some(ref mut a) = agent {
            a.wakeup = load_agent_wakeup_info(&conn, &a.agent_id)?;
        }
        Ok(agent)
    }

    pub fn find_agent_by_token_hash(&self, token_hash: &str) -> Result<Option<(Agent, String)>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row(
            "SELECT agent_id, display_name, role, status, capabilities_json,
                    trust_level, max_concurrent_tasks, last_heartbeat_at,
                    created_at, updated_at, token_hint, token_hash
             FROM agents WHERE token_hash = ?1",
            params![token_hash],
            |r| {
                let agent = row_to_agent(r)?;
                let hash: String = r.get(11)?;
                Ok((agent, hash))
            },
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn list_agents(&self) -> Result<Vec<Agent>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT agent_id, display_name, role, status, capabilities_json,
                        trust_level, max_concurrent_tasks, last_heartbeat_at,
                        created_at, updated_at, token_hint
                 FROM agents ORDER BY created_at ASC",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = stmt
            .query_map([], row_to_agent)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            let mut a = item.map_err(|e| ApiError::internal(e.to_string()))?;
            a.wakeup = load_agent_wakeup_info(&conn, &a.agent_id)?;
            out.push(a);
        }
        Ok(out)
    }

    pub fn get_agent_wakeup_credentials(
        &self,
        agent_id: &str,
    ) -> Result<Option<WakeupCredentialsRow>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row(
            "SELECT enabled, cookie_enc, proxy_enc, skip_if_busy
             FROM agent_wakeup WHERE agent_id = ?1",
            params![agent_id],
            |r| {
                Ok(WakeupCredentialsRow {
                    enabled: r.get::<_, i64>(0)? != 0,
                    cookie_enc: r.get(1)?,
                    proxy_enc: r.get(2)?,
                    skip_if_busy: r.get::<_, i64>(3)? != 0,
                })
            },
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn upsert_agent_wakeup(
        &self,
        agent_id: &str,
        enabled: bool,
        cookie: Option<&str>,
        clear_cookie: bool,
        proxy_url: Option<&str>,
        clear_proxy: bool,
        skip_if_busy: bool,
        session_secret: &str,
        owner_actor: &str,
    ) -> Result<AgentWakeupInfo, ApiError> {
        let _agent = self
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

        let now = now_iso();
        let existing = self.get_agent_wakeup_credentials(agent_id)?;

        let new_cookie_enc = if clear_cookie {
            String::new()
        } else if let Some(raw) = cookie.map(str::trim).filter(|s| !s.is_empty()) {
            crate::auth::encrypt_token_for_owner(session_secret, raw)
        } else {
            existing.as_ref().map(|e| e.cookie_enc.clone()).unwrap_or_default()
        };

        let (new_proxy_enc, new_proxy_hint) = if clear_proxy {
            (String::new(), String::new())
        } else if let Some(raw) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            let enc = crate::auth::encrypt_token_for_owner(session_secret, raw);
            let hint = mask_proxy_hint(raw);
            (enc, hint)
        } else {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let prev_hint: String = conn
                .query_row(
                    "SELECT proxy_hint FROM agent_wakeup WHERE agent_id = ?1",
                    params![agent_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ApiError::internal(e.to_string()))?
                .unwrap_or_default();
            (
                existing.as_ref().map(|e| e.proxy_enc.clone()).unwrap_or_default(),
                prev_hint,
            )
        };

        {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            conn.execute(
                "INSERT INTO agent_wakeup (
                    agent_id, enabled, cookie_enc, proxy_enc, proxy_hint, skip_if_busy, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(agent_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    cookie_enc = excluded.cookie_enc,
                    proxy_enc = excluded.proxy_enc,
                    proxy_hint = excluded.proxy_hint,
                    skip_if_busy = excluded.skip_if_busy,
                    updated_at = excluded.updated_at",
                params![
                    agent_id,
                    if enabled { 1 } else { 0 },
                    new_cookie_enc,
                    new_proxy_enc,
                    new_proxy_hint,
                    if skip_if_busy { 1 } else { 0 },
                    now,
                ],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        }

        self.append_audit(
            owner_actor,
            "agent_wakeup_updated",
            Some(agent_id),
            serde_json::json!({
                "enabled": enabled,
                "has_cookie": !new_cookie_enc.is_empty(),
                "proxy_hint": new_proxy_hint,
                "skip_if_busy": skip_if_busy,
            }),
        )?;

        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        load_agent_wakeup_info(&conn, agent_id)
    }

    pub fn record_agent_wakeup_result(
        &self,
        agent_id: &str,
        status: &str,
        detail: &str,
    ) -> Result<(), ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let now = now_iso();
        conn.execute(
            "UPDATE agent_wakeup
             SET last_wakeup_at = ?1, last_wakeup_status = ?2, last_wakeup_detail = ?3, updated_at = ?1
             WHERE agent_id = ?4",
            params![now, status, detail, agent_id],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn update_agent(
        &self,
        agent_id: &str,
        new_display_name: Option<&str>,
        new_capabilities: Option<&[String]>,
        new_trust_level: Option<u8>,
        new_max_concurrent: Option<u32>,
        owner_actor: &str,
    ) -> Result<Agent, ApiError> {
        let current = self
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

        let next_name = match new_display_name {
            Some(n) => validate_display_name(n)?,
            None => current.display_name.clone(),
        };
        let next_caps = match new_capabilities {
            Some(c) => serde_json::to_string(c).unwrap_or_else(|_| "[]".to_string()),
            None => serde_json::to_string(&current.capabilities).unwrap_or_else(|_| "[]".to_string()),
        };
        let next_trust = new_trust_level.unwrap_or(current.trust_level).min(2) as i64;
        let next_conc = new_max_concurrent
            .unwrap_or(current.max_concurrent_tasks)
            .clamp(1, 20) as i64;
        let now = now_iso();

        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            if !next_name.eq_ignore_ascii_case(&current.display_name) {
                let dup: Option<String> = tx
                    .query_row(
                        "SELECT agent_id FROM agents WHERE lower(display_name) = lower(?1) AND agent_id != ?2",
                        params![next_name, agent_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if dup.is_some() {
                    return Err(ApiError::conflict(
                        "duplicate_display_name",
                        format!("Tên '{next_name}' đã được sử dụng"),
                    ));
                }
            }

            tx.execute(
                "UPDATE agents
                 SET display_name = ?1, capabilities_json = ?2, trust_level = ?3,
                     max_concurrent_tasks = ?4, updated_at = ?5
                 WHERE agent_id = ?6",
                params![next_name, next_caps, next_trust, next_conc, now, agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }

        if next_name != current.display_name {
            self.append_audit(
                owner_actor,
                "agent_renamed",
                Some(agent_id),
                serde_json::json!({
                    "old_display_name": current.display_name,
                    "new_display_name": next_name,
                    "note": "Task cũ và thư mục Drive cũ giữ nguyên tên cũ"
                }),
            )?;
        } else {
            self.append_audit(
                owner_actor,
                "agent_updated",
                Some(agent_id),
                serde_json::json!({ "trust_level": next_trust, "max_concurrent_tasks": next_conc }),
            )?;
        }

        self.get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Agent missing"))
    }

    pub fn set_agent_status(
        &self,
        agent_id: &str,
        status: AgentStatus,
        owner_actor: &str,
    ) -> Result<Agent, ApiError> {
        let now = now_iso();
        let affected = {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            conn.execute(
                "UPDATE agents SET status = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![status.as_str(), now, agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?
        };
        if affected == 0 {
            return Err(ApiError::not_found("Không tìm thấy agent"));
        }

        if status == AgentStatus::Revoked {
            // Invalidate active delegations on revoke and cancel pending tasks for this agent
            let pending_ids: Vec<String> = {
                let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
                let _ = conn.execute(
                    "UPDATE delegations SET revoked_at = ?1 WHERE agent_id = ?2 AND revoked_at IS NULL",
                    params![now, agent_id],
                );
                let mut stmt = conn
                    .prepare("SELECT task_id FROM tasks WHERE assigned_to = ?1 AND status = 'pending'")
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(params![agent_id], |r| r.get::<_, String>(0))
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                rows.filter_map(Result::ok).collect()
            };
            for tid in pending_ids {
                let _ = self.owner_cancel_task(&tid, owner_actor, "Agent bị thu hồi quyền (revoked)");
            }
        }

        self.append_audit(
            owner_actor,
            &format!("agent_{}", status.as_str()),
            Some(agent_id),
            serde_json::json!({ "status": status.as_str() }),
        )?;

        self.get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Agent missing"))
    }

    pub fn rotate_agent_token(
        &self,
        agent_id: &str,
        reactivate: bool,
        session_secret: &str,
        owner_actor: &str,
    ) -> Result<(Agent, String), ApiError> {
        let raw_token = generate_raw_agent_token();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let token_enc = crate::auth::encrypt_token_for_owner(session_secret, &raw_token);
        let token_hint = raw_token
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();
        let now = now_iso();

        let affected = {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            if reactivate {
                conn.execute(
                    "UPDATE agents SET token_hash = ?1, token_hint = ?2, token_enc = ?3, status = 'active', updated_at = ?4 WHERE agent_id = ?5",
                    params![token_hash, token_hint, token_enc, now, agent_id],
                )
            } else {
                conn.execute(
                    "UPDATE agents SET token_hash = ?1, token_hint = ?2, token_enc = ?3, updated_at = ?4 WHERE agent_id = ?5",
                    params![token_hash, token_hint, token_enc, now, agent_id],
                )
            }
            .map_err(|e| ApiError::internal(e.to_string()))?
        };
        if affected == 0 {
            return Err(ApiError::not_found("Không tìm thấy agent"));
        }

        self.append_audit(
            owner_actor,
            "agent_token_rotated",
            Some(agent_id),
            serde_json::json!({ "token_hint": token_hint, "reactivated": reactivate }),
        )?;

        let agent = self
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Agent missing"))?;
        Ok((agent, raw_token))
    }

    pub fn get_agent_token_enc(&self, agent_id: &str) -> Result<Option<(Agent, String)>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row(
            "SELECT agent_id, display_name, role, status, capabilities_json,
                    trust_level, max_concurrent_tasks, last_heartbeat_at,
                    created_at, updated_at, token_hint, token_enc
             FROM agents WHERE agent_id = ?1",
            params![agent_id],
            |r| {
                let agent = row_to_agent(r)?;
                let enc: String = r.get(11)?;
                Ok((agent, enc))
            },
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn delete_agent(&self, agent_id: &str, owner_actor: &str) -> Result<Agent, ApiError> {
        let agent = self
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute(
                "DELETE FROM task_events WHERE task_id IN (SELECT task_id FROM tasks WHERE assigned_to = ?1 OR created_by = ?1)",
                params![agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute(
                "DELETE FROM files WHERE task_id IN (SELECT task_id FROM tasks WHERE assigned_to = ?1 OR created_by = ?1)",
                params![agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute(
                "DELETE FROM tasks WHERE assigned_to = ?1 OR created_by = ?1",
                params![agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute(
                "DELETE FROM delegations WHERE agent_id = ?1",
                params![agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute(
                "DELETE FROM agent_wakeup WHERE agent_id = ?1",
                params![agent_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.execute("DELETE FROM agents WHERE agent_id = ?1", params![agent_id])
                .map_err(|e| ApiError::internal(e.to_string()))?;

            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }

        self.append_audit(
            owner_actor,
            "agent_deleted",
            Some(agent_id),
            serde_json::json!({
                "display_name": agent.display_name,
                "role": agent.role.as_str(),
            }),
        )?;

        Ok(agent)
    }

    pub fn update_heartbeat(&self, agent_id: &str) -> Result<(), ApiError> {
        let now = now_iso();
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.execute(
            "UPDATE agents SET last_heartbeat_at = ?1, updated_at = ?1 WHERE agent_id = ?2",
            params![now, agent_id],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Delegations
    // -------------------------------------------------------------------------

    pub fn create_delegation(
        &self,
        agent_id: &str,
        template_ids: &[String],
        trust_level: u8,
        duration_secs: i64,
        note: &str,
        owner_actor: &str,
    ) -> Result<Delegation, ApiError> {
        let _agent = self
            .get_agent(agent_id)?
            .ok_or_else(|| ApiError::not_found("Không tìm thấy agent"))?;

        let delegation_id = generate_id("dlg");
        let now = Utc::now();
        let issued_at = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let expires_at = (now + Duration::seconds(duration_secs.max(1)))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let tpls_json = serde_json::to_string(template_ids).unwrap_or_else(|_| "[]".to_string());
        let trust = trust_level.min(2) as i64;

        {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            conn.execute(
                "INSERT INTO delegations(
                    delegation_id, agent_id, template_ids_json, trust_level,
                    issued_by, issued_at, expires_at, revoked_at, note
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)",
                params![
                    delegation_id,
                    agent_id,
                    tpls_json,
                    trust,
                    owner_actor,
                    issued_at,
                    expires_at,
                    note.trim(),
                ],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            // Also sync agent's current trust_level to match latest delegation
            let _ = conn.execute(
                "UPDATE agents SET trust_level = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![trust, issued_at, agent_id],
            );
        }

        self.append_audit(
            owner_actor,
            "delegation_created",
            Some(&delegation_id),
            serde_json::json!({
                "agent_id": agent_id,
                "template_ids": template_ids,
                "trust_level": trust_level.min(2),
                "expires_at": expires_at,
            }),
        )?;

        self.get_delegation(&delegation_id)?
            .ok_or_else(|| ApiError::internal("Created delegation missing"))
    }

    pub fn get_delegation(&self, delegation_id: &str) -> Result<Option<Delegation>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row(
            "SELECT delegation_id, agent_id, template_ids_json, trust_level,
                    issued_by, issued_at, expires_at, revoked_at, note
             FROM delegations WHERE delegation_id = ?1",
            params![delegation_id],
            row_to_delegation,
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn get_active_delegation_for_agent(&self, agent_id: &str) -> Result<Option<Delegation>, ApiError> {
        let list = self.list_delegations(Some(agent_id))?;
        let now = Utc::now();
        for d in list {
            if d.revoked_at.is_none() {
                if let Ok(exp) = DateTime::parse_from_rfc3339(&d.expires_at) {
                    if exp.with_timezone(&Utc) > now {
                        return Ok(Some(d));
                    }
                }
            }
        }
        Ok(None)
    }

    pub fn get_latest_delegation_for_agent(&self, agent_id: &str) -> Result<Option<Delegation>, ApiError> {
        let list = self.list_delegations(Some(agent_id))?;
        Ok(list.into_iter().next())
    }

    pub fn list_delegations(&self, agent_id: Option<&str>) -> Result<Vec<Delegation>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT delegation_id, agent_id, template_ids_json, trust_level,
                        issued_by, issued_at, expires_at, revoked_at, note
                 FROM delegations
                 WHERE (?1 IS NULL OR agent_id = ?1)
                 ORDER BY issued_at DESC, rowid DESC",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![agent_id], row_to_delegation)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| ApiError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn revoke_delegation(&self, delegation_id: &str, owner_actor: &str) -> Result<Delegation, ApiError> {
        let now = now_iso();
        let affected = {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            conn.execute(
                "UPDATE delegations SET revoked_at = ?1 WHERE delegation_id = ?2 AND revoked_at IS NULL",
                params![now, delegation_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?
        };
        if affected == 0 {
            return Err(ApiError::not_found("Không tìm thấy delegation hoặc đã bị thu hồi"));
        }
        self.append_audit(
            owner_actor,
            "delegation_revoked",
            Some(delegation_id),
            serde_json::json!({ "revoked_at": now }),
        )?;
        self.get_delegation(delegation_id)?
            .ok_or_else(|| ApiError::not_found("Delegation missing"))
    }

    // -------------------------------------------------------------------------
    // Task Creation, Idempotency & Dedupe
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_task(
        &self,
        creator_id: &str,
        creator_name: &str,
        template_id: &str,
        title: &str,
        assigned_to: &str,
        assigned_to_name: &str,
        delegation_id: &str,
        risk_tier: RiskTier,
        yellow_reason: Option<YellowReason>,
        params_val: &Value,
        output_slots: &[OutputSlotSpec],
        idempotency_key: &str,
        payload_hash: &str,
        dedupe_hash: &str,
        deadline_at: Option<&str>,
    ) -> Result<(Task, bool), ApiError> {
        let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

        // Check idempotency first
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT task_id, payload_hash FROM tasks WHERE created_by = ?1 AND idempotency_key = ?2",
                params![creator_id, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| ApiError::internal(e.to_string()))?;

        if let Some((existing_id, existing_hash)) = existing {
            if existing_hash != payload_hash {
                return Err(ApiError::conflict(
                    "idempotency_conflict",
                    "idempotency_key đã được dùng cho một nội dung task khác",
                ));
            }
            drop(tx);
            drop(conn);
            let task = self
                .get_task_raw(&existing_id)?
                .ok_or_else(|| ApiError::internal("Existing idempotent task missing"))?;
            return Ok((task, false));
        }

        // Check duplicate warning against currently open tasks
        let possible_duplicate_of: Option<String> = tx
            .query_row(
                "SELECT task_id FROM tasks
                 WHERE dedupe_hash = ?1
                   AND status NOT IN ('done', 'rejected_forbidden', 'failed', 'cancelled', 'expired')
                 ORDER BY created_at DESC LIMIT 1",
                params![dedupe_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let task_id = generate_id("tsk");
        let now = now_iso();
        let params_json = serde_json::to_string(params_val).unwrap_or_else(|_| "{}".to_string());
        let slots_json = serde_json::to_string(output_slots).unwrap_or_else(|_| "[]".to_string());

        tx.execute(
            "INSERT INTO tasks(
                task_id, template_id, title, created_by, assigned_to, assigned_to_name,
                delegation_id, risk_tier, yellow_reason, params_json, output_slots_json, status,
                revision_count, max_revisions, idempotency_key, payload_hash, dedupe_hash,
                possible_duplicate_of, lease_owner, lease_expires_at, lease_renew_count,
                drive_folder_id, deadline_at, result_note, created_at, updated_at
             ) VALUES(
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, 'pending',
                0, 2, ?12, ?13, ?14,
                ?15, NULL, NULL, 0,
                NULL, ?16, NULL, ?17, ?17
             )",
            params![
                task_id,
                template_id,
                title,
                creator_id,
                assigned_to,
                assigned_to_name,
                delegation_id,
                risk_tier.as_str(),
                yellow_reason.map(|r| r.as_str()),
                params_json,
                slots_json,
                idempotency_key,
                payload_hash,
                dedupe_hash,
                possible_duplicate_of,
                deadline_at,
                now,
            ],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;

        append_event_tx(
            &tx,
            &task_id,
            creator_id,
            creator_name,
            "created",
            &format!(
                "Tạo task {} cho {} ({})",
                template_id, assigned_to_name, risk_tier.as_str()
            ),
            &now,
        )?;

        tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        drop(conn);

        let task = self
            .get_task_raw(&task_id)?
            .ok_or_else(|| ApiError::internal("Created task missing"))?;
        Ok((task, true))
    }

    pub fn has_prior_task_for_delegation_template(
        &self,
        delegation_id: &str,
        template_id: &str,
    ) -> Result<bool, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM tasks WHERE delegation_id = ?1 AND template_id = ?2",
                params![delegation_id, template_id],
                |r| r.get(0),
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(count > 0)
    }

    pub fn get_task_raw(&self, task_id: &str) -> Result<Option<Task>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        get_task_with_conn(&conn, task_id)
    }

    pub fn get_task_detail(&self, task_id: &str) -> Result<Option<TaskDetailResponse>, ApiError> {
        let Some(task) = self.get_task_raw(task_id)? else {
            return Ok(None);
        };
        let events = self.list_task_events(task_id)?;
        let files = self.list_task_files(task_id, true)?;
        let delegation = self.get_delegation(&task.delegation_id)?;
        Ok(Some(TaskDetailResponse {
            task,
            events,
            files,
            delegation,
        }))
    }

    pub fn list_tasks_filtered(
        &self,
        created_by: Option<&str>,
        assigned_to: Option<&str>,
        assigned_to_name: Option<&str>,
        status: Option<&str>,
        template_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Task>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let lim = limit.clamp(1, 50) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT task_id FROM tasks
                 WHERE (?1 IS NULL OR created_by = ?1)
                   AND (?2 IS NULL OR assigned_to = ?2)
                   AND (?3 IS NULL OR lower(assigned_to_name) = lower(?3))
                   AND (?4 IS NULL OR status = ?4)
                   AND (?5 IS NULL OR template_id = ?5)
                 ORDER BY created_at DESC, rowid DESC LIMIT ?6",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let ids: Vec<String> = stmt
            .query_map(
                params![
                    created_by,
                    assigned_to,
                    assigned_to_name,
                    status,
                    template_id,
                    lim
                ],
                |r| r.get(0),
            )
            .map_err(|e| ApiError::internal(e.to_string()))?
            .filter_map(Result::ok)
            .collect();

        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(t) = get_task_with_conn(&conn, &id)? {
                out.push(t);
            }
        }
        Ok(out)
    }

    pub fn list_worker_inbox(&self, worker_id: &str) -> Result<Vec<TaskDetailResponse>, ApiError> {
        let ids: Vec<String> = {
            let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let mut stmt = conn
                .prepare(
                    "SELECT task_id FROM tasks
                     WHERE assigned_to = ?1 AND status IN ('pending', 'revision')
                     ORDER BY created_at ASC, rowid ASC LIMIT 20",
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![worker_id], |r| r.get(0))
                .map_err(|e| ApiError::internal(e.to_string()))?;
            rows.filter_map(Result::ok).collect()
        };

        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(detail) = self.get_task_detail(&id)? {
                out.push(detail);
            }
        }
        Ok(out)
    }

    pub fn get_inbox_version(&self, worker_id: &str) -> Result<(usize, String, bool), ApiError> {
        let (global_stop, _) = self.get_global_stop()?;
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT task_id, updated_at, status FROM tasks
                 WHERE assigned_to = ?1 AND status IN ('pending', 'revision')
                 ORDER BY created_at ASC, rowid ASC LIMIT 20",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let items: Vec<String> = stmt
            .query_map(params![worker_id], |r| {
                let id: String = r.get(0)?;
                let up: String = r.get(1)?;
                let st: String = r.get(2)?;
                Ok(format!("{id}:{st}:{up}"))
            })
            .map_err(|e| ApiError::internal(e.to_string()))?
            .filter_map(Result::ok)
            .collect();

        let count = items.len();
        let raw = format!("{global_stop}|{}", items.join("|"));
        let version = sha256_hex(raw.as_bytes())[..16].to_string();
        Ok((count, version, global_stop))
    }

    pub fn list_task_events(&self, task_id: &str) -> Result<Vec<TaskEvent>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, task_id, actor, actor_name, event, note, at, prev_hash, event_hash
                 FROM task_events WHERE task_id = ?1 ORDER BY seq ASC",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![task_id], |r| {
                Ok(TaskEvent {
                    seq: r.get(0)?,
                    task_id: r.get(1)?,
                    actor: r.get(2)?,
                    actor_name: r.get(3)?,
                    event: r.get(4)?,
                    note: r.get(5)?,
                    at: r.get(6)?,
                    prev_hash: r.get(7)?,
                    event_hash: r.get(8)?,
                })
            })
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| ApiError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Worker Lifecycle Actions
    // -------------------------------------------------------------------------

    pub fn claim_task(
        &self,
        task_id: &str,
        worker: &Agent,
        lease_secs: i64,
    ) -> Result<Task, ApiError> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let lease_exp = (now_dt + Duration::seconds(lease_secs.max(1)))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;

            if task.assigned_to != worker.agent_id {
                return Err(ApiError::not_found("Task không thuộc về worker này"));
            }

            if task.status.is_terminal() {
                return Err(ApiError::conflict(
                    "already_finalized",
                    "Task đã kết thúc, không thể claim",
                ));
            }

            // Check existing valid lease or already claimed/in_progress
            if matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                if let Some(ref exp_s) = task.lease_expires_at {
                    if let Ok(exp) = DateTime::parse_from_rfc3339(exp_s) {
                        if exp.with_timezone(&Utc) > now_dt {
                            return Err(ApiError::conflict(
                                "already_claimed",
                                "Task đang có người giữ lease còn hạn",
                            )
                            .with_extra(serde_json::json!({
                                "claimed_by": task.lease_owner
                            })));
                        }
                    }
                }
                return Err(ApiError::conflict(
                    "already_claimed",
                    "Task đã được claim rồi",
                )
                .with_extra(serde_json::json!({
                    "claimed_by": task.lease_owner
                })));
            }

            if !matches!(task.status, TaskStatus::Pending | TaskStatus::Revision) {
                return Err(ApiError::conflict(
                    "invalid_state",
                    format!("Không thể claim task ở trạng thái '{}'", task.status.as_str()),
                ));
            }

            // Check worker's max_concurrent_tasks
            let active_leases: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM tasks
                     WHERE assigned_to = ?1
                       AND status IN ('claimed', 'in_progress')
                       AND lease_expires_at > ?2",
                    params![worker.agent_id, now],
                    |r| r.get(0),
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;

            if active_leases >= worker.max_concurrent_tasks as i64 {
                return Err(ApiError::conflict(
                    "concurrency_limit",
                    format!(
                        "Worker đã đạt giới hạn {}/{} task đang giữ lease",
                        active_leases, worker.max_concurrent_tasks
                    ),
                ));
            }

            tx.execute(
                "UPDATE tasks
                 SET status = 'claimed', lease_owner = ?1, lease_expires_at = ?2, updated_at = ?3
                 WHERE task_id = ?4",
                params![worker.agent_id, lease_exp, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            append_event_tx(
                &tx,
                task_id,
                &worker.agent_id,
                &worker.display_name,
                "claimed",
                &format!("Claimed với lease tới {lease_exp}"),
                &now,
            )?;

            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }

        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Claimed task missing"))
    }

    pub fn progress_task(
        &self,
        task_id: &str,
        worker: &Agent,
        note: &str,
        lease_secs: i64,
    ) -> Result<Task, ApiError> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let new_exp = (now_dt + Duration::seconds(lease_secs.max(1)))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.assigned_to != worker.agent_id {
                return Err(ApiError::not_found("Task không thuộc về worker này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }
            if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                return Err(ApiError::conflict(
                    "invalid_state",
                    format!("Cần claim trước khi báo progress (hiện tại: '{}')", task.status.as_str()),
                ));
            }

            tx.execute(
                "UPDATE tasks
                 SET status = 'in_progress', lease_expires_at = ?1,
                     lease_renew_count = lease_renew_count + 1, updated_at = ?2
                 WHERE task_id = ?3",
                params![new_exp, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            append_event_tx(
                &tx,
                task_id,
                &worker.agent_id,
                &worker.display_name,
                "progress",
                note,
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }

        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn mark_needs_approval(
        &self,
        task_id: &str,
        worker: &Agent,
        reason: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.assigned_to != worker.agent_id {
                return Err(ApiError::not_found("Task không thuộc về worker này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }

            tx.execute(
                "UPDATE tasks SET status = 'needs_approval', result_note = ?1, updated_at = ?2 WHERE task_id = ?3",
                params![reason, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            append_event_tx(
                &tx,
                task_id,
                &worker.agent_id,
                &worker.display_name,
                "needs_approval",
                reason,
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn submit_task(
        &self,
        task_id: &str,
        worker: &Agent,
        result_note: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.assigned_to != worker.agent_id {
                return Err(ApiError::not_found("Task không thuộc về worker này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }
            if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                return Err(ApiError::conflict(
                    "invalid_state",
                    format!("Task phải ở trạng thái claimed/in_progress mới submit được (hiện tại: '{}')", task.status.as_str()),
                ));
            }

            // Ensure every required output slot has at least 1 confirmed file
            for slot_spec in &task.output_slots {
                if slot_spec.required {
                    let count: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM files
                             WHERE task_id = ?1 AND slot = ?2 AND confirmed = 1",
                            params![task_id, slot_spec.slot],
                            |r| r.get(0),
                        )
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    if count == 0 {
                        return Err(ApiError::bad_request(
                            "missing_output",
                            format!("Thiếu file đã xác nhận cho output slot bắt buộc '{}'", slot_spec.slot),
                        ));
                    }
                }
            }

            tx.execute(
                "UPDATE tasks SET status = 'submitted', result_note = ?1, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?2 WHERE task_id = ?3",
                params![result_note, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            append_event_tx(
                &tx,
                task_id,
                &worker.agent_id,
                &worker.display_name,
                "submitted",
                result_note,
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn fail_or_reject_task(
        &self,
        task_id: &str,
        worker: &Agent,
        final_status: TaskStatus,
        reason: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        let event_name = match final_status {
            TaskStatus::RejectedForbidden => "rejected_forbidden",
            _ => "failed",
        };
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.assigned_to != worker.agent_id {
                return Err(ApiError::not_found("Task không thuộc về worker này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }

            tx.execute(
                "UPDATE tasks SET status = ?1, result_note = ?2, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?3 WHERE task_id = ?4",
                params![final_status.as_str(), reason, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;

            append_event_tx(
                &tx,
                task_id,
                &worker.agent_id,
                &worker.display_name,
                event_name,
                reason,
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    // -------------------------------------------------------------------------
    // Manager / Owner Review, Approve & Cancel
    // -------------------------------------------------------------------------

    pub fn review_task(
        &self,
        task_id: &str,
        manager: &Agent,
        decision: &str,
        note: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.created_by != manager.agent_id {
                return Err(ApiError::not_found("Task không thuộc quyền quản lý của Manager này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }
            if task.status != TaskStatus::Submitted {
                return Err(ApiError::conflict(
                    "invalid_state",
                    format!("Chỉ review được task ở trạng thái 'submitted' (hiện tại: '{}')", task.status.as_str()),
                ));
            }

            match decision {
                "accepted" => {
                    tx.execute(
                        "UPDATE tasks SET status = 'done', updated_at = ?1 WHERE task_id = ?2",
                        params![now, task_id],
                    )
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                    append_event_tx(
                        &tx,
                        task_id,
                        &manager.agent_id,
                        &manager.display_name,
                        "accepted",
                        if note.is_empty() { "Nghiệm thu đạt yêu cầu" } else { note },
                        &now,
                    )?;
                }
                "revision" => {
                    if note.trim().is_empty() {
                        return Err(ApiError::bad_request(
                            "note_required",
                            "Yêu cầu làm lại (revision) bắt buộc kèm ghi chú",
                        ));
                    }
                    if task.revision_count >= task.max_revisions {
                        return Err(ApiError::conflict(
                            "revision_limit",
                            format!("Đã vượt quá giới hạn {} lần làm lại — cần leo thang lên Owner", task.max_revisions),
                        ));
                    }
                    tx.execute(
                        "UPDATE tasks
                         SET status = 'revision', revision_count = revision_count + 1,
                             lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1
                         WHERE task_id = ?2",
                        params![now, task_id],
                    )
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                    append_event_tx(
                        &tx,
                        task_id,
                        &manager.agent_id,
                        &manager.display_name,
                        "revision_requested",
                        note,
                        &now,
                    )?;
                }
                _ => {
                    return Err(ApiError::bad_request(
                        "invalid_decision",
                        "decision phải là 'accepted' hoặc 'revision'",
                    ));
                }
            }

            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn manager_cancel_task(&self, task_id: &str, manager: &Agent) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;
            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.created_by != manager.agent_id {
                return Err(ApiError::not_found("Task không thuộc quyền quản lý của Manager này"));
            }
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }
            tx.execute(
                "UPDATE tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1 WHERE task_id = ?2",
                params![now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
            append_event_tx(
                &tx,
                task_id,
                &manager.agent_id,
                &manager.display_name,
                "cancelled",
                "Manager hủy task",
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn owner_cancel_task(
        &self,
        task_id: &str,
        owner_actor: &str,
        note: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;
            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.status.is_terminal() {
                return Err(ApiError::conflict("already_finalized", "Task đã kết thúc"));
            }
            tx.execute(
                "UPDATE tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1 WHERE task_id = ?2",
                params![now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
            append_event_tx(
                &tx,
                task_id,
                owner_actor,
                "Owner",
                "cancelled",
                note,
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.append_audit(
            owner_actor,
            "task_cancelled",
            Some(task_id),
            serde_json::json!({ "note": note }),
        )?;
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    pub fn owner_approve_task(
        &self,
        task_id: &str,
        owner_actor: &str,
        note: &str,
    ) -> Result<Task, ApiError> {
        let now = now_iso();
        {
            let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
            let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;
            let task = get_task_with_conn(&tx, task_id)?
                .ok_or_else(|| ApiError::not_found("Không tìm thấy task"))?;
            if task.status != TaskStatus::NeedsApproval {
                return Err(ApiError::conflict(
                    "invalid_state",
                    "Chỉ duyệt được task ở trạng thái needs_approval",
                ));
            }
            let next_status = if task.lease_owner.is_some() {
                "in_progress"
            } else {
                "pending"
            };
            tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2 WHERE task_id = ?3",
                params![next_status, now, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
            append_event_tx(
                &tx,
                task_id,
                owner_actor,
                "Owner",
                "owner_approved",
                if note.is_empty() { "Owner đã duyệt thực hiện" } else { note },
                &now,
            )?;
            tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        }
        self.append_audit(
            owner_actor,
            "task_owner_approved",
            Some(task_id),
            serde_json::json!({ "note": note }),
        )?;
        self.get_task_raw(task_id)?
            .ok_or_else(|| ApiError::internal("Task missing"))
    }

    // -------------------------------------------------------------------------
    // Lease Recovery Sweeper (§7.4)
    // -------------------------------------------------------------------------

    pub fn recover_expired_leases(&self, max_renewals: u32) -> Result<usize, ApiError> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut recovered = 0usize;

        let mut conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let tx = conn.transaction().map_err(|e| ApiError::internal(e.to_string()))?;

        let candidates: Vec<(String, String, u32)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT task_id, lease_expires_at, lease_renew_count FROM tasks
                     WHERE status IN ('claimed', 'in_progress')
                       AND lease_expires_at IS NOT NULL",
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| ApiError::internal(e.to_string()))?;
            rows.filter_map(Result::ok).collect()
        };

        for (task_id, exp_s, renew_count) in candidates {
            let expired = DateTime::parse_from_rfc3339(&exp_s)
                .map(|dt| dt.with_timezone(&Utc) <= now_dt)
                .unwrap_or(true);
            if !expired {
                continue;
            }
            if renew_count > max_renewals {
                tx.execute(
                    "UPDATE tasks SET status = 'expired', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1 WHERE task_id = ?2",
                    params![now, task_id],
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
                append_event_tx(
                    &tx,
                    &task_id,
                    "system",
                    "System",
                    "expired",
                    "Quá số lần gia hạn lease tối đa",
                    &now,
                )?;
            } else {
                tx.execute(
                    "UPDATE tasks SET status = 'pending', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?1 WHERE task_id = ?2",
                    params![now, task_id],
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
                append_event_tx(
                    &tx,
                    &task_id,
                    "system",
                    "System",
                    "lease_expired",
                    "Lease hết hạn — tự động trả task về pending",
                    &now,
                )?;
            }
            recovered += 1;
        }

        tx.commit().map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(recovered)
    }

    // -------------------------------------------------------------------------
    // Files metadata
    // -------------------------------------------------------------------------

    pub fn set_task_drive_folder(&self, task_id: &str, folder_id: &str) -> Result<(), ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.execute(
            "UPDATE tasks SET drive_folder_id = ?1 WHERE task_id = ?2",
            params![folder_id, task_id],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_pending_file(
        &self,
        file_id: &str,
        task_id: &str,
        slot: &str,
        filename: &str,
        content_type: &str,
        size: u64,
        drive_folder_id: &str,
        drive_path: &str,
        uploaded_by: &str,
        uploaded_by_name: &str,
    ) -> Result<(), ApiError> {
        let now = now_iso();
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO files(
                file_id, task_id, slot, filename, content_type, size, sha256,
                drive_file_id, drive_folder_id, drive_path, confirmed,
                uploaded_by, uploaded_by_name, created_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, '', '', ?7, ?8, 0, ?9, ?10, ?11)",
            params![
                file_id,
                task_id,
                slot,
                filename,
                content_type,
                size as i64,
                drive_folder_id,
                drive_path,
                uploaded_by,
                uploaded_by_name,
                now,
            ],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn confirm_file(
        &self,
        file_id: &str,
        task_id: &str,
        drive_file_id: &str,
        sha256: &str,
        confirmed_size: u64,
    ) -> Result<FileRecord, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let affected = conn
            .execute(
                "UPDATE files
                 SET drive_file_id = ?1, sha256 = ?2, size = ?3, confirmed = 1
                 WHERE file_id = ?4 AND task_id = ?5",
                params![drive_file_id, sha256, confirmed_size as i64, file_id, task_id],
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if affected == 0 {
            return Err(ApiError::not_found("Không tìm thấy file record"));
        }
        drop(conn);
        self.get_file(file_id)?
            .ok_or_else(|| ApiError::not_found("File missing"))
    }

    pub fn get_file(&self, file_id: &str) -> Result<Option<FileRecord>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.query_row(
            "SELECT file_id, task_id, slot, filename, content_type, size, sha256,
                    drive_file_id, drive_folder_id, drive_path, confirmed,
                    uploaded_by, uploaded_by_name, created_at
             FROM files WHERE file_id = ?1",
            params![file_id],
            row_to_file,
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))
    }

    pub fn list_task_files(&self, task_id: &str, only_confirmed: bool) -> Result<Vec<FileRecord>, ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let sql = if only_confirmed {
            "SELECT file_id, task_id, slot, filename, content_type, size, sha256,
                    drive_file_id, drive_folder_id, drive_path, confirmed,
                    uploaded_by, uploaded_by_name, created_at
             FROM files WHERE task_id = ?1 AND confirmed = 1 ORDER BY created_at ASC"
        } else {
            "SELECT file_id, task_id, slot, filename, content_type, size, sha256,
                    drive_file_id, drive_folder_id, drive_path, confirmed,
                    uploaded_by, uploaded_by_name, created_at
             FROM files WHERE task_id = ?1 ORDER BY created_at ASC"
        };
        let mut stmt = conn.prepare(sql).map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![task_id], row_to_file)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| ApiError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    /// List Drive file IDs belonging to finalized tasks older than `days` (for 30-day trash cleanup).
    pub fn list_old_finalized_drive_files(&self, days: i64) -> Result<Vec<(String, String)>, ApiError> {
        let cutoff = (Utc::now() - Duration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT f.file_id, f.drive_file_id
                 FROM files f
                 JOIN tasks t ON t.task_id = f.task_id
                 WHERE t.status IN ('done', 'rejected_forbidden', 'failed', 'cancelled', 'expired')
                   AND t.updated_at < ?1
                   AND f.confirmed = 1
                   AND f.drive_file_id != ''",
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn mark_file_trashed(&self, file_id: &str) -> Result<(), ApiError> {
        let conn = self.conn.lock().map_err(|e| ApiError::internal(e.to_string()))?;
        conn.execute(
            "UPDATE files SET drive_file_id = '' WHERE file_id = ?1",
            params![file_id],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    }
}

pub fn validate_display_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_display_name",
            "display_name là bắt buộc và không được để trống (§2.1)",
        ));
    }
    let len = trimmed.chars().count();
    if len > 40 {
        return Err(ApiError::bad_request(
            "invalid_display_name",
            "display_name không được vượt quá 40 ký tự",
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
        return Err(ApiError::bad_request(
            "invalid_display_name",
            "display_name chứa ký tự không hợp lệ cho tên thư mục",
        ));
    }
    Ok(trimmed.to_string())
}

fn append_event_tx(
    tx: &rusqlite::Transaction<'_>,
    task_id: &str,
    actor: &str,
    actor_name: &str,
    event: &str,
    note: &str,
    at: &str,
) -> Result<(), ApiError> {
    let truncated_note: String = note.chars().take(1000).collect();
    let prev_hash: String = tx
        .query_row(
            "SELECT event_hash FROM task_events WHERE task_id = ?1 ORDER BY seq DESC LIMIT 1",
            params![task_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?
        .unwrap_or_else(|| "GENESIS".to_string());

    let raw = format!("{prev_hash}|{task_id}|{actor}|{event}|{truncated_note}|{at}");
    let event_hash = sha256_hex(raw.as_bytes());

    tx.execute(
        "INSERT INTO task_events(task_id, actor, actor_name, event, note, at, prev_hash, event_hash)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            task_id,
            actor,
            actor_name,
            event,
            truncated_note,
            at,
            prev_hash,
            event_hash
        ],
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(())
}

fn row_to_agent(r: &Row<'_>) -> rusqlite::Result<Agent> {
    let role_s: String = r.get(2)?;
    let status_s: String = r.get(3)?;
    let caps_s: String = r.get(4)?;
    Ok(Agent {
        agent_id: r.get(0)?,
        display_name: r.get(1)?,
        role: AgentRole::from_str(&role_s).unwrap_or(AgentRole::Worker),
        status: AgentStatus::from_str(&status_s).unwrap_or(AgentStatus::Paused),
        capabilities: serde_json::from_str(&caps_s).unwrap_or_default(),
        trust_level: r.get::<_, i64>(5)? as u8,
        max_concurrent_tasks: r.get::<_, i64>(6)? as u32,
        last_heartbeat_at: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
        token_hint: r.get(10)?,
        wakeup: AgentWakeupInfo::default(),
    })
}

fn load_agent_wakeup_info(conn: &Connection, agent_id: &str) -> Result<AgentWakeupInfo, ApiError> {
    let info = conn
        .query_row(
            "SELECT enabled, cookie_enc, proxy_hint, skip_if_busy,
                    last_wakeup_at, last_wakeup_status, last_wakeup_detail
             FROM agent_wakeup WHERE agent_id = ?1",
            params![agent_id],
            |r| {
                let cookie_enc: String = r.get(1)?;
                Ok(AgentWakeupInfo {
                    enabled: r.get::<_, i64>(0)? != 0,
                    has_cookie: !cookie_enc.trim().is_empty(),
                    proxy_hint: r.get(2)?,
                    skip_if_busy: r.get::<_, i64>(3)? != 0,
                    last_wakeup_at: r.get(4)?,
                    last_wakeup_status: r.get(5)?,
                    last_wakeup_detail: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(info.unwrap_or_default())
}

fn mask_proxy_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let host_part = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
        format!("{scheme}://{host_part}")
    } else {
        trimmed.rsplit_once('@').map(|(_, h)| h).unwrap_or(trimmed).to_string()
    }
}

fn row_to_delegation(r: &Row<'_>) -> rusqlite::Result<Delegation> {
    let tpls_s: String = r.get(2)?;
    Ok(Delegation {
        delegation_id: r.get(0)?,
        agent_id: r.get(1)?,
        template_ids: serde_json::from_str(&tpls_s).unwrap_or_default(),
        trust_level: r.get::<_, i64>(3)? as u8,
        issued_by: r.get(4)?,
        issued_at: r.get(5)?,
        expires_at: r.get(6)?,
        revoked_at: r.get(7)?,
        note: r.get(8)?,
    })
}

fn row_to_file(r: &Row<'_>) -> rusqlite::Result<FileRecord> {
    Ok(FileRecord {
        file_id: r.get(0)?,
        task_id: r.get(1)?,
        slot: r.get(2)?,
        filename: r.get(3)?,
        content_type: r.get(4)?,
        size: r.get::<_, i64>(5)? as u64,
        sha256: r.get(6)?,
        drive_file_id: r.get(7)?,
        drive_folder_id: r.get(8)?,
        drive_path: r.get(9)?,
        confirmed: r.get::<_, i64>(10)? != 0,
        uploaded_by: r.get(11)?,
        uploaded_by_name: r.get(12)?,
        created_at: r.get(13)?,
    })
}

fn get_task_with_conn(conn: &Connection, task_id: &str) -> Result<Option<Task>, ApiError> {
    let row = conn
        .query_row(
            "SELECT task_id, template_id, title, created_by, assigned_to, assigned_to_name,
                    delegation_id, risk_tier, yellow_reason, params_json, output_slots_json, status,
                    revision_count, max_revisions, idempotency_key, payload_hash,
                    possible_duplicate_of, lease_owner, lease_expires_at, lease_renew_count,
                    drive_folder_id, deadline_at, result_note, created_at, updated_at
             FROM tasks WHERE task_id = ?1",
            params![task_id],
            |r| {
                let risk_s: String = r.get(7)?;
                let yellow_s: Option<String> = r.get(8)?;
                let params_s: String = r.get(9)?;
                let slots_s: String = r.get(10)?;
                let status_s: String = r.get(11)?;
                Ok(Task {
                    task_id: r.get(0)?,
                    template_id: r.get(1)?,
                    title: r.get(2)?,
                    created_by: r.get(3)?,
                    assigned_to: r.get(4)?,
                    assigned_to_name: r.get(5)?,
                    delegation_id: r.get(6)?,
                    risk_tier: RiskTier::from_str(&risk_s),
                    yellow_reason: yellow_s.as_deref().and_then(YellowReason::from_str),
                    params: serde_json::from_str(&params_s).unwrap_or(Value::Object(Default::default())),
                    input_files: Vec::new(),
                    output_slots: serde_json::from_str(&slots_s).unwrap_or_default(),
                    status: TaskStatus::from_str(&status_s).unwrap_or(TaskStatus::Pending),
                    revision_count: r.get::<_, i64>(12)? as u32,
                    max_revisions: r.get::<_, i64>(13)? as u32,
                    idempotency_key: r.get(14)?,
                    payload_hash: r.get(15)?,
                    possible_duplicate_of: r.get(16)?,
                    lease_owner: r.get(17)?,
                    lease_expires_at: r.get(18)?,
                    lease_renew_count: r.get::<_, i64>(19)? as u32,
                    drive_folder_id: r.get(20)?,
                    deadline_at: r.get(21)?,
                    result_note: r.get(22)?,
                    created_at: r.get(23)?,
                    updated_at: r.get(24)?,
                })
            },
        )
        .optional()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let Some(mut task) = row else {
        return Ok(None);
    };

    let mut stmt = conn
        .prepare("SELECT file_id FROM files WHERE task_id = ?1 AND slot = 'input' AND confirmed = 1 ORDER BY created_at ASC")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let input_ids: Vec<String> = stmt
        .query_map(params![task_id], |r| r.get(0))
        .map_err(|e| ApiError::internal(e.to_string()))?
        .filter_map(Result::ok)
        .collect();
    task.input_files = input_ids;

    Ok(Some(task))
}
