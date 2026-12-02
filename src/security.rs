use crate::config::sha256_hex;
use crate::error::ApiError;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

static URL_RE: OnceLock<Regex> = OnceLock::new();
static SECRET_PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();

fn url_regex() -> &'static Regex {
    URL_RE.get_or_init(|| Regex::new(r"(?i)https?://([a-z0-9.\-]+)(?::\d+)?(?:/[^\s]*)?").unwrap())
}

fn secret_regexes() -> &'static Vec<(&'static str, Regex)> {
    SECRET_PATTERNS.get_or_init(|| {
        vec![
            ("openai_key", Regex::new(r"\bsk-[A-Za-z0-9_\-]{20,}\b").unwrap()),
            ("github_pat", Regex::new(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b").unwrap()),
            ("google_api_key", Regex::new(r"\bAIza[0-9A-Za-z\-_]{30,}\b").unwrap()),
            ("aws_access_key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
            ("slack_token", Regex::new(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b").unwrap()),
            ("bridge_token", Regex::new(r"\bmb2_[A-Za-z0-9]{20,}\b").unwrap()),
            ("password_assign", Regex::new(r"(?i)\b(?:password|passwd|mat_khau|mật khẩu|secret_key|api_key)\s*[:=]\s*\S+").unwrap()),
            ("bearer_header", Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-_\.]{16,}\b").unwrap()),
            // Standalone 6-digit OTP code (isolated token on whitespace/boundaries, avoiding dates/amounts)
            ("otp_6digit", Regex::new(r"(?:^|\s)\d{6}(?:$|\s)").unwrap()),
            // Payment card numbers (13-19 consecutive or grouped digits like 4111-1111-1111-1111)
            ("card_number", Regex::new(r"\b(?:\d{4}[-\s]?){3}\d{4}\b").unwrap()),
        ]
    })
}

const DEFAULT_FORBIDDEN_PHRASES: &[&str] = &[
    // Vietnamese Red list (§6.3)
    "chuyển khoản",
    "chuyển tiền",
    "thanh toán",
    "mua hàng",
    "đặt mua",
    "nạp tiền",
    "rút tiền",
    "gửi email cho",
    "gửi tin nhắn cho",
    "nhắn tin cho",
    "đăng bài công khai",
    "đăng lên facebook",
    "đăng lên tiktok",
    "xóa dữ liệu",
    "xóa database",
    "xóa toàn bộ",
    "đọc mật khẩu",
    "gửi mật khẩu",
    "lấy mã otp",
    "gửi mã otp",
    "thẻ tín dụng",
    "cccd",
    "chứng minh nhân dân",
    "cấp quyền admin",
    "thu hồi token",
    // English Red list (§6.3)
    "credit card",
    "bank transfer",
    "wire transfer",
    "make a payment",
    "purchase item",
    "checkout order",
    "send email to",
    "send dm to",
    "publish publicly",
    "delete database",
    "drop table",
    "rm -rf",
    "read password",
    "send password",
    "extract token",
    "otp code",
    "cvv",
];

/// Collect all string slices recursively inside a JSON value.
pub fn collect_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for v in arr {
                collect_strings(v, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

/// Scan strings for secrets / credentials / OTPs / card numbers (§10.4).
pub fn scan_possible_secret(texts: &[&str]) -> Result<(), ApiError> {
    let regs = secret_regexes();
    for text in texts {
        for (kind, re) in regs {
            if re.is_match(text) {
                return Err(ApiError::bad_request(
                    "possible_secret",
                    format!("Nội dung chứa chuỗi nghi ngờ bí mật/nhạy cảm ({kind}) — bị chặn theo quy định §10.4"),
                ));
            }
        }
    }
    Ok(())
}

/// Scan strings for Red-list forbidden actions (§6.3).
pub fn scan_forbidden_content(texts: &[&str], extra_keywords: &[String]) -> Result<(), ApiError> {
    for text in texts {
        let lower = text.to_lowercase();
        for kw in DEFAULT_FORBIDDEN_PHRASES {
            if lower.contains(kw) {
                return Err(ApiError::bad_request(
                    "forbidden_content",
                    format!("Nội dung thuộc danh sách ĐỎ bị cấm qua Bridge ('{kw}')"),
                ));
            }
        }
        for kw in extra_keywords {
            if !kw.is_empty() && lower.contains(kw.as_str()) {
                return Err(ApiError::bad_request(
                    "forbidden_content",
                    format!("Nội dung vi phạm danh sách ĐỎ cấu hình ('{kw}')"),
                ));
            }
        }
    }
    Ok(())
}

/// Check if any URL present in `texts` falls outside `allowlist` (§6.2).
/// Default empty allowlist => ANY URL triggers yellow risk tier.
pub fn contains_disallowed_url(texts: &[&str], allowlist: &[String]) -> bool {
    let re = url_regex();
    for text in texts {
        for caps in re.captures_iter(text) {
            if let Some(host_m) = caps.get(1) {
                let host = host_m.as_str().to_ascii_lowercase();
                if allowlist.is_empty() {
                    return true;
                }
                let allowed = allowlist.iter().any(|a| {
                    let a = a.as_str();
                    host == a || host.ends_with(&format!(".{a}"))
                });
                if !allowed {
                    return true;
                }
            }
        }
    }
    false
}

/// Canonicalize JSON recursively so object keys are sorted deterministically.
pub fn canonical_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut btree = BTreeMap::new();
            for (k, v) in map {
                btree.insert(k.clone(), canonical_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in btree {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

pub fn compute_payload_hash(
    template_id: &str,
    assigned_to: &str,
    title: &str,
    params: &Value,
    deadline_at: Option<&str>,
) -> String {
    let canonical = serde_json::json!({
        "template_id": template_id,
        "assigned_to": assigned_to,
        "title": title,
        "params": canonical_json(params),
        "deadline_at": deadline_at,
    });
    sha256_hex(serde_json::to_string(&canonical).unwrap_or_default().as_bytes())
}

pub fn compute_dedupe_hash(template_id: &str, params: &Value) -> String {
    let canonical = serde_json::json!({
        "template_id": template_id,
        "params": canonical_json(params),
    });
    sha256_hex(serde_json::to_string(&canonical).unwrap_or_default().as_bytes())
}
