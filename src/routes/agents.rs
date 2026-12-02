use crate::auth::{AuthAgent, Scope};
use crate::error::ApiError;
use crate::AppState;
use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    #[serde(default)]
    pub busy_tasks: u32,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn get_me(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
) -> Result<Json<serde_json::Value>, ApiError> {
    let delegation = state
        .db
        .get_active_delegation_for_agent(&auth.agent.agent_id)?;
    let (global_stop, global_stop_reason) = state.db.get_global_stop()?;

    Ok(Json(json!({
        "agent": auth.agent,
        "delegation": delegation,
        "global_stop": global_stop,
        "global_stop_reason": global_stop_reason,
    })))
}

pub async fn post_heartbeat(
    State(state): State<Arc<AppState>>,
    auth: AuthAgent,
    Json(payload): Json<HeartbeatRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require_scope(Scope::HeartbeatWrite)?;
    state.db.update_heartbeat(&auth.agent.agent_id)?;

    let delegation = state
        .db
        .get_active_delegation_for_agent(&auth.agent.agent_id)?;
    let (global_stop, global_stop_reason) = state.db.get_global_stop()?;

    let _ = (payload.busy_tasks, &payload.note);
    Ok(Json(json!({
        "ok": true,
        "agent_id": auth.agent.agent_id,
        "display_name": auth.agent.display_name,
        "status": auth.agent.status,
        "global_stop": global_stop,
        "global_stop_reason": global_stop_reason,
        "delegation_expires_at": delegation.map(|d| d.expires_at),
    })))
}
