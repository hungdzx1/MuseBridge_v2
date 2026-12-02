use crate::error::ApiError;
use crate::models::{OutputSlotSpec, RiskTier};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

pub const DEFAULT_MAX_FILE_BYTES: u64 = 200 * 1024 * 1024; // 200 MB

#[derive(Debug, Clone, Serialize)]
pub struct TemplateInfo {
    pub template_id: &'static str,
    pub description: &'static str,
    pub default_risk: RiskTier,
    pub output_slots: Vec<OutputSlotSpec>,
    pub allowed_input_types: Vec<&'static str>,
    pub max_input_bytes: u64,
}

pub fn list_templates() -> Vec<TemplateInfo> {
    vec![
        get_template("video_remake").unwrap(),
        get_template("video_edit_ffmpeg").unwrap(),
        get_template("research").unwrap(),
    ]
}

pub fn get_template(template_id: &str) -> Option<TemplateInfo> {
    match template_id {
        "video_remake" => Some(TemplateInfo {
            template_id: "video_remake",
            description: "Remake video bán hàng với sản phẩm khác, theo ảnh/video tham chiếu đính kèm",
            default_risk: RiskTier::Green,
            output_slots: vec![
                OutputSlotSpec {
                    slot: "final_video".to_string(),
                    content_type: "video/mp4".to_string(),
                    max_bytes: DEFAULT_MAX_FILE_BYTES,
                    required: true,
                },
                OutputSlotSpec {
                    slot: "final_video_clean".to_string(),
                    content_type: "video/mp4".to_string(),
                    max_bytes: DEFAULT_MAX_FILE_BYTES,
                    required: false,
                },
            ],
            allowed_input_types: vec![
                "video/mp4",
                "video/quicktime",
                "video/webm",
                "image/jpeg",
                "image/png",
                "image/webp",
                "audio/mpeg",
                "audio/wav",
            ],
            max_input_bytes: DEFAULT_MAX_FILE_BYTES,
        }),
        "video_edit_ffmpeg" => Some(TemplateInfo {
            template_id: "video_edit_ffmpeg",
            description: "Edit video có sẵn bằng ffmpeg (cắt/ghép/đổi tốc độ/gắn giọng/thu phóng)",
            default_risk: RiskTier::Green,
            output_slots: vec![OutputSlotSpec {
                slot: "final_video".to_string(),
                content_type: "video/mp4".to_string(),
                max_bytes: DEFAULT_MAX_FILE_BYTES,
                required: true,
            }],
            allowed_input_types: vec![
                "video/mp4",
                "video/quicktime",
                "video/webm",
                "image/jpeg",
                "image/png",
                "image/webp",
                "audio/mpeg",
                "audio/wav",
            ],
            max_input_bytes: DEFAULT_MAX_FILE_BYTES,
        }),
        "research" => Some(TemplateInfo {
            template_id: "research",
            description: "Nghiên cứu/tra cứu thông tin và trả về báo cáo chữ",
            default_risk: RiskTier::Green,
            output_slots: vec![OutputSlotSpec {
                slot: "report".to_string(),
                content_type: "text/markdown".to_string(),
                max_bytes: 5 * 1024 * 1024, // 5 MB
                required: true,
            }],
            allowed_input_types: vec![
                "text/plain",
                "text/markdown",
                "application/pdf",
                "image/png",
                "image/jpeg",
            ],
            max_input_bytes: 20 * 1024 * 1024, // 20 MB
        }),
        _ => None,
    }
}

/// Strictly validate `params` against the fixed JSON schema for `template_id`.
/// Rejects unknown fields (`additionalProperties: false`), wrong types, invalid enums, and excessive lengths.
pub fn validate_params(template_id: &str, params: &Value) -> Result<TemplateInfo, ApiError> {
    let tpl = get_template(template_id).ok_or_else(|| {
        ApiError::bad_request(
            "unknown_template",
            format!("Template '{template_id}' không tồn tại trong registry"),
        )
    })?;

    let obj = params
        .as_object()
        .ok_or_else(|| ApiError::bad_request("invalid_params", "params phải là JSON object"))?;

    match template_id {
        "video_remake" => {
            check_allowed_keys(obj, &["brief", "product_info", "rules"])?;
            req_string(obj, "brief", 1, 4000)?;
            req_string(obj, "product_info", 1, 4000)?;
            if let Some(rules) = obj.get("rules") {
                check_enum_array(
                    rules,
                    "rules",
                    false,
                    &[
                        "no_on_screen_text",
                        "same_face",
                        "voiceover_required",
                        "clean_version_required",
                    ],
                )?;
            }
        }
        "video_edit_ffmpeg" => {
            check_allowed_keys(obj, &["brief", "operations"])?;
            req_string(obj, "brief", 1, 4000)?;
            let ops = obj.get("operations").ok_or_else(|| {
                ApiError::bad_request("invalid_params", "Thiếu field bắt buộc 'operations'")
            })?;
            check_enum_array(
                ops,
                "operations",
                true,
                &[
                    "trim",
                    "concat",
                    "speed",
                    "add_voiceover",
                    "crop_zoom",
                    "normalize_audio",
                ],
            )?;
        }
        "research" => {
            check_allowed_keys(obj, &["question", "sources_hint"])?;
            req_string(obj, "question", 1, 2000)?;
            if let Some(hint) = obj.get("sources_hint") {
                let s = hint.as_str().ok_or_else(|| {
                    ApiError::bad_request("invalid_params", "'sources_hint' phải là chuỗi")
                })?;
                if s.chars().count() > 1000 {
                    return Err(ApiError::bad_request(
                        "invalid_params",
                        "'sources_hint' vượt quá 1000 ký tự",
                    ));
                }
            }
        }
        _ => unreachable!(),
    }

    Ok(tpl)
}

fn check_allowed_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ApiError> {
    let set: HashSet<&str> = allowed.iter().copied().collect();
    for k in obj.keys() {
        if !set.contains(k.as_str()) {
            return Err(ApiError::bad_request(
                "invalid_params",
                format!("Field '{k}' không nằm trong schema cho phép của template"),
            ));
        }
    }
    Ok(())
}

fn req_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    min_chars: usize,
    max_chars: usize,
) -> Result<(), ApiError> {
    let v = obj.get(field).ok_or_else(|| {
        ApiError::bad_request("invalid_params", format!("Thiếu field bắt buộc '{field}'"))
    })?;
    let s = v.as_str().ok_or_else(|| {
        ApiError::bad_request("invalid_params", format!("'{field}' phải là chuỗi"))
    })?;
    let trimmed_len = s.trim().chars().count();
    let full_len = s.chars().count();
    if trimmed_len < min_chars {
        return Err(ApiError::bad_request(
            "invalid_params",
            format!("'{field}' không được để trống"),
        ));
    }
    if full_len > max_chars {
        return Err(ApiError::bad_request(
            "invalid_params",
            format!("'{field}' vượt quá giới hạn {max_chars} ký tự"),
        ));
    }
    Ok(())
}

fn check_enum_array(
    val: &Value,
    field: &str,
    require_non_empty: bool,
    allowed: &[&str],
) -> Result<(), ApiError> {
    let arr = val.as_array().ok_or_else(|| {
        ApiError::bad_request("invalid_params", format!("'{field}' phải là mảng"))
    })?;
    if require_non_empty && arr.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_params",
            format!("'{field}' phải có ít nhất 1 phần tử"),
        ));
    }
    let allowed_set: HashSet<&str> = allowed.iter().copied().collect();
    let mut seen = HashSet::new();
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ApiError::bad_request(
                "invalid_params",
                format!("Phần tử trong '{field}' phải là chuỗi"),
            )
        })?;
        if !allowed_set.contains(s) {
            return Err(ApiError::bad_request(
                "invalid_params",
                format!("Giá trị '{s}' không hợp lệ trong '{field}'"),
            ));
        }
        if !seen.insert(s) {
            return Err(ApiError::bad_request(
                "invalid_params",
                format!("Giá trị '{s}' bị lặp trong '{field}'"),
            ));
        }
    }
    Ok(())
}

/// Validate upload slot name, content_type, and size limit per role.
pub fn validate_upload_slot(
    template_id: &str,
    output_slots: &[OutputSlotSpec],
    slot: &str,
    content_type: &str,
    size: u64,
    is_manager_input: bool,
) -> Result<(), ApiError> {
    let tpl = get_template(template_id).ok_or_else(|| {
        ApiError::bad_request("unknown_template", "Template không tồn tại")
    })?;
    let clean_ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if clean_ct.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_content_type",
            "Thiếu content_type hợp lệ",
        ));
    }

    if slot == "input" {
        if !is_manager_input {
            return Err(ApiError::forbidden(
                "Worker không được upload vào slot 'input'",
            ));
        }
        if size > tpl.max_input_bytes {
            return Err(ApiError::payload_too_large(format!(
                "File input vượt quá giới hạn {} bytes",
                tpl.max_input_bytes
            )));
        }
        if !tpl.allowed_input_types.iter().any(|t| *t == clean_ct) {
            return Err(ApiError::bad_request(
                "invalid_content_type",
                format!("content_type '{clean_ct}' không được phép cho slot 'input' của {template_id}"),
            ));
        }
        return Ok(());
    }

    if is_manager_input {
        return Err(ApiError::forbidden(
            "Manager chỉ được upload vào slot 'input'",
        ));
    }

    let spec = output_slots.iter().find(|s| s.slot == slot).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_slot",
            format!("Output slot '{slot}' không tồn tại trong task"),
        )
    })?;

    if size > spec.max_bytes {
        return Err(ApiError::payload_too_large(format!(
            "File vượt quá giới hạn {} bytes của slot '{slot}'",
            spec.max_bytes
        )));
    }

    if !clean_ct.eq_ignore_ascii_case(&spec.content_type) {
        return Err(ApiError::bad_request(
            "invalid_content_type",
            format!(
                "Slot '{slot}' yêu cầu content_type '{}', nhận được '{clean_ct}'",
                spec.content_type
            ),
        ));
    }

    Ok(())
}
