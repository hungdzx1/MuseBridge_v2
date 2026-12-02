use muse_bridge_v2::config::AppConfig;
use muse_bridge_v2::db::Db;
use muse_bridge_v2::{build_app_state, build_router, cleanup_old_drive_files};
use std::net::SocketAddr;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,muse_bridge_v2=info")),
        )
        .init();

    let config = AppConfig::from_env();
    let db = Db::open(&config.database_path).expect("Failed to initialize SQLite database");
    let state = build_app_state(config.clone(), db, None);

    // Startup Drive quota / connectivity check (non-fatal if Owner hasn't connected OAuth yet)
    if state.drive.is_connected().await {
        match state.drive.ensure_root_and_inbox().await {
            Ok((root_id, inbox_id)) => {
                tracing::info!(
                    "Google Drive connected (root_folder_id={root_id}, inbox_folder_id={inbox_id})"
                );
            }
            Err(e) => {
                tracing::warn!("Google Drive startup check warning: {}", e.message);
            }
        }
    } else {
        tracing::info!(
            "Google Drive chưa kết nối — hãy mở {}/admin để Owner cấp quyền OAuth 2.0",
            config.public_base_url
        );
    }

    // Background sweeper 1: Recover expired leases every 60s
    let lease_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            match lease_state
                .db
                .recover_expired_leases(lease_state.config.max_lease_renewals)
            {
                Ok(n) if n > 0 => {
                    tracing::info!("Recovered/expired {n} stale task lease(s)");
                }
                Err(e) => tracing::warn!("Lease sweeper error: {}", e.message),
                _ => {}
            }
        }
    });

    // Background sweeper 2: Trash Drive files of tasks finalized > 30 days ago (every 24h)
    let clean_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(86400));
        loop {
            interval.tick().await;
            let n = cleanup_old_drive_files(&clean_state).await;
            if n > 0 {
                tracing::info!("Moved {n} old task file(s) (>30d) to Google Drive Trash");
            }
        }
    });

    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .expect("Invalid HOST:PORT");

    tracing::info!(
        "MuseBridge v2.2 listening on http://{addr} (public={})",
        config.public_base_url
    );

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("Server exited with error");
}
