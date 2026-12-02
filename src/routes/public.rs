use axum::{http::header, response::IntoResponse, Json};
use serde_json::json;

const BOOTSTRAP_V2_MD: &str = include_str!("../bootstrap_v2.md");

pub async fn healthz() -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "muse-bridge-v2",
        "version": "2.2"
    }))
}

pub async fn bootstrap_v2() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        BOOTSTRAP_V2_MD,
    )
}
