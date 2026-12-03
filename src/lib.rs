pub mod auth;
pub mod config;
pub mod db;
pub mod drive;
pub mod error;
pub mod models;
pub mod rate_limit;
pub mod routes;
pub mod security;
pub mod templates;
pub mod wakeup;

use crate::auth::HasAppState;
use crate::config::AppConfig;
use crate::db::Db;
use crate::drive::google::GoogleDriveBackend;
use crate::drive::mock::MockDriveBackend;
use crate::drive::DriveBackend;
use crate::rate_limit::RateLimiter;
use crate::wakeup::WakeupDispatcher;
use axum::{
    extract::DefaultBodyLimit,
    routing::{get, patch, post, put},
    Router,
};
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

pub const JSON_BODY_LIMIT_BYTES: usize = 256 * 1024; // 256 KB (§10.2)

pub struct AppState {
    pub config: AppConfig,
    pub db: Db,
    pub rate_limiter: RateLimiter,
    pub drive: Arc<dyn DriveBackend>,
    pub google_drive: Option<Arc<GoogleDriveBackend>>,
    pub mock_drive: Option<Arc<MockDriveBackend>>,
    pub wakeup: WakeupDispatcher,
}

impl HasAppState for AppState {
    fn db(&self) -> &Db {
        &self.db
    }

    fn config(&self) -> &AppConfig {
        &self.config
    }

    fn rate_limiter(&self) -> &RateLimiter {
        &self.rate_limiter
    }
}

pub fn build_app_state(
    config: AppConfig,
    db: Db,
    mock_override: Option<Arc<MockDriveBackend>>,
) -> Arc<AppState> {
    let rate_limiter = RateLimiter::new(
        config.rate_limit_default_per_min,
        config.rate_limit_inbox_version_per_min,
    );
    let wakeup = WakeupDispatcher::new(
        config.wakeup_service_url.clone(),
        config.wakeup_api_key.clone(),
        config.wakeup_cooldown_secs,
    );

    if let Some(mock) = mock_override {
        return Arc::new(AppState {
            config,
            db,
            rate_limiter,
            drive: mock.clone(),
            google_drive: None,
            mock_drive: Some(mock),
            wakeup,
        });
    }

    match config.drive_backend {
        config::DriveBackendKind::Mock => {
            let mock = Arc::new(MockDriveBackend::new(config.public_base_url.clone()));
            Arc::new(AppState {
                config,
                db,
                rate_limiter,
                drive: mock.clone(),
                google_drive: None,
                mock_drive: Some(mock),
                wakeup,
            })
        }
        config::DriveBackendKind::Google => {
            let g = Arc::new(GoogleDriveBackend::new(db.clone(), config.clone()));
            Arc::new(AppState {
                config,
                db,
                rate_limiter,
                drive: g.clone(),
                google_drive: Some(g),
                mock_drive: None,
                wakeup,
            })
        }
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api_routes = Router::new()
        // Public endpoints (§8.1)
        .route("/healthz", get(routes::public::healthz))
        .route("/muse-bootstrap-v2.md", get(routes::public::bootstrap_v2))
        // Agent common (§8.1)
        .route("/agents/me", get(routes::agents::get_me))
        .route("/agents/me/heartbeat", post(routes::agents::post_heartbeat))
        // Manager endpoints (§8.2)
        .route(
            "/tasks",
            post(routes::manager::create_task).get(routes::manager::list_tasks),
        )
        .route("/tasks/{id}", get(routes::manager::get_task))
        .route("/tasks/{id}/review", post(routes::manager::review_task))
        .route("/tasks/{id}/cancel", post(routes::manager::cancel_task))
        .route(
            "/tasks/{id}/ingest-owner-inbox",
            post(routes::manager::ingest_owner_inbox),
        )
        // Worker endpoints (§8.3)
        .route("/inbox", get(routes::worker::get_inbox))
        .route("/inbox/version", get(routes::worker::get_inbox_version))
        .route("/tasks/{id}/claim", post(routes::worker::claim_task))
        .route("/tasks/{id}/progress", post(routes::worker::progress_task))
        .route(
            "/tasks/{id}/needs-approval",
            post(routes::worker::needs_approval),
        )
        .route("/tasks/{id}/submit", post(routes::worker::submit_task))
        .route("/tasks/{id}/fail", post(routes::worker::fail_task))
        .route(
            "/tasks/{id}/reject-forbidden",
            post(routes::worker::reject_forbidden),
        )
        // File metadata & stream download endpoints (§8.4)
        .route(
            "/tasks/{id}/upload-session",
            post(routes::files::create_upload_session),
        )
        .route("/tasks/{id}/files/confirm", post(routes::files::confirm_file))
        .route(
            "/tasks/{id}/files/{file_id}/download",
            get(routes::files::download_file),
        )
        // Explicit 403 guard on `/delegations` (§2.2)
        .route(
            "/delegations",
            get(routes::owner::forbidden_delegations_for_agent)
                .post(routes::owner::forbidden_delegations_for_agent),
        )
        .route(
            "/delegations/{id}",
            get(routes::owner::forbidden_delegations_for_agent)
                .patch(routes::owner::forbidden_delegations_for_agent)
                .delete(routes::owner::forbidden_delegations_for_agent),
        )
        // Owner channel & Web /admin (§8.5)
        .route("/admin", get(routes::owner::admin_page))
        .route("/admin/login", post(routes::owner::login))
        .route("/admin/logout", post(routes::owner::logout))
        .route("/admin/api/me", get(routes::owner::owner_me))
        .route("/admin/api/overview", get(routes::owner::overview))
        .route(
            "/admin/api/agents",
            get(routes::owner::list_agents).post(routes::owner::create_agent),
        )
        .route(
            "/admin/api/agents/{id}",
            patch(routes::owner::update_agent).delete(routes::owner::delete_agent),
        )
        .route(
            "/admin/api/agents/{id}/token",
            get(routes::owner::get_agent_token),
        )
        .route(
            "/admin/api/agents/{id}/pause",
            post(routes::owner::pause_agent),
        )
        .route(
            "/admin/api/agents/{id}/resume",
            post(routes::owner::resume_agent),
        )
        .route(
            "/admin/api/agents/{id}/revoke",
            post(routes::owner::revoke_agent),
        )
        .route(
            "/admin/api/agents/{id}/rotate-token",
            post(routes::owner::rotate_agent_token),
        )
        .route(
            "/admin/api/agents/{id}/wakeup",
            put(routes::owner::update_agent_wakeup),
        )
        .route(
            "/admin/api/agents/{id}/wakeup/test",
            post(routes::owner::test_agent_wakeup),
        )
        .route(
            "/admin/api/wakeup/test-proxy",
            post(routes::owner::test_wakeup_proxy),
        )
        .route(
            "/admin/api/delegations",
            get(routes::owner::list_delegations).post(routes::owner::create_delegation),
        )
        .route(
            "/admin/api/delegations/{id}/revoke",
            post(routes::owner::revoke_delegation),
        )
        .route("/admin/api/tasks", get(routes::owner::admin_list_tasks))
        .route("/admin/api/tasks/{id}", get(routes::owner::admin_get_task))
        .route(
            "/admin/api/tasks/{id}/cancel",
            post(routes::owner::admin_cancel_task),
        )
        .route(
            "/admin/api/tasks/{id}/approve",
            post(routes::owner::admin_approve_task),
        )
        .route(
            "/admin/api/audit-logs",
            get(routes::owner::admin_audit_logs),
        )
        .route(
            "/admin/api/global-stop",
            post(routes::owner::set_global_stop),
        )
        .route(
            "/admin/oauth/google/start",
            get(routes::owner::google_oauth_start),
        )
        .route(
            "/admin/oauth/google/callback",
            get(routes::owner::google_oauth_callback),
        )
        .layer(DefaultBodyLimit::max(JSON_BODY_LIMIT_BYTES));

    let mock_upload = Router::new()
        .route(
            "/_mock_drive/upload/{session_id}",
            put(routes::files::mock_drive_upload),
        )
        .layer(DefaultBodyLimit::max(210 * 1024 * 1024));

    Router::new()
        .merge(api_routes)
        .merge(mock_upload)
        .with_state(state)
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
}

pub async fn cleanup_old_drive_files(state: &AppState) -> usize {
    let Ok(items) = state.db.list_old_finalized_drive_files(30) else {
        return 0;
    };
    let mut trashed = 0usize;
    for (file_id, drive_file_id) in items {
        if state.drive.trash_file(&drive_file_id).await.is_ok() {
            let _ = state.db.mark_file_trashed(&file_id);
            trashed += 1;
        }
    }
    trashed
}
