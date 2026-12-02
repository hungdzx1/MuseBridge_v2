use crate::error::ApiError;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Per-agent sliding-window rate limiter (§10.2):
/// - `/inbox/version`: default 600 req/min
/// - all other agent APIs: default 120 req/min
pub struct RateLimiter {
    default_per_min: usize,
    inbox_version_per_min: usize,
    windows: Mutex<HashMap<(String, &'static str), VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(default_per_min: u32, inbox_version_per_min: u32) -> Self {
        Self {
            default_per_min: default_per_min as usize,
            inbox_version_per_min: inbox_version_per_min as usize,
            windows: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, agent_id: &str, path: &str) -> Result<(), ApiError> {
        let (bucket, limit) = if path == "/inbox/version" {
            ("inbox_version", self.inbox_version_per_min)
        } else {
            ("default", self.default_per_min)
        };

        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);

        let mut map = self
            .windows
            .lock()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let queue = map.entry((agent_id.to_string(), bucket)).or_default();

        while let Some(&front) = queue.front() {
            if front < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= limit {
            return Err(ApiError::too_many_requests(format!(
                "Vượt giới hạn {limit} request/phút cho '{bucket}'"
            )));
        }

        queue.push_back(now);
        Ok(())
    }
}
