use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Manager,
    Worker,
}

impl AgentRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentRole::Manager => "manager",
            AgentRole::Worker => "worker",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "manager" => Some(AgentRole::Manager),
            "worker" => Some(AgentRole::Worker),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Paused,
    Revoked,
}

impl AgentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentStatus::Active => "active",
            AgentStatus::Paused => "paused",
            AgentStatus::Revoked => "revoked",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(AgentStatus::Active),
            "paused" => Some(AgentStatus::Paused),
            "revoked" => Some(AgentStatus::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentWakeupInfo {
    pub enabled: bool,
    pub has_cookie: bool,
    pub proxy_hint: String,
    pub skip_if_busy: bool,
    pub last_wakeup_at: Option<String>,
    pub last_wakeup_status: Option<String>,
    pub last_wakeup_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: String,
    pub display_name: String,
    pub role: AgentRole,
    pub status: AgentStatus,
    pub capabilities: Vec<String>,
    pub trust_level: u8,
    pub max_concurrent_tasks: u32,
    pub last_heartbeat_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub token_hint: String,
    #[serde(default)]
    pub wakeup: AgentWakeupInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delegation {
    pub delegation_id: String,
    pub agent_id: String,
    pub template_ids: Vec<String>,
    pub trust_level: u8,
    pub issued_by: String,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputSlotSpec {
    pub slot: String,
    pub content_type: String,
    pub max_bytes: u64,
    pub required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YellowReason {
    FirstTemplateUse,
    FileProcessTemplate,
    ExternalUrl,
    InputAnomaly,
}

impl YellowReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            YellowReason::FirstTemplateUse => "first_template_use",
            YellowReason::FileProcessTemplate => "file_process_template",
            YellowReason::ExternalUrl => "external_url",
            YellowReason::InputAnomaly => "input_anomaly",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "first_template_use" => Some(YellowReason::FirstTemplateUse),
            "file_process_template" => Some(YellowReason::FileProcessTemplate),
            "external_url" => Some(YellowReason::ExternalUrl),
            "input_anomaly" => Some(YellowReason::InputAnomaly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Green,
    Yellow,
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskTier::Green => "green",
            RiskTier::Yellow => "yellow",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "yellow" => RiskTier::Yellow,
            _ => RiskTier::Green,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Claimed,
    InProgress,
    NeedsApproval,
    Submitted,
    Done,
    Revision,
    RejectedForbidden,
    Failed,
    Cancelled,
    Expired,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::Claimed => "claimed",
            TaskStatus::InProgress => "in_progress",
            TaskStatus::NeedsApproval => "needs_approval",
            TaskStatus::Submitted => "submitted",
            TaskStatus::Done => "done",
            TaskStatus::Revision => "revision",
            TaskStatus::RejectedForbidden => "rejected_forbidden",
            TaskStatus::Failed => "failed",
            TaskStatus::Cancelled => "cancelled",
            TaskStatus::Expired => "expired",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(TaskStatus::Pending),
            "claimed" => Some(TaskStatus::Claimed),
            "in_progress" => Some(TaskStatus::InProgress),
            "needs_approval" => Some(TaskStatus::NeedsApproval),
            "submitted" => Some(TaskStatus::Submitted),
            "done" => Some(TaskStatus::Done),
            "revision" => Some(TaskStatus::Revision),
            "rejected_forbidden" => Some(TaskStatus::RejectedForbidden),
            "failed" => Some(TaskStatus::Failed),
            "cancelled" => Some(TaskStatus::Cancelled),
            "expired" => Some(TaskStatus::Expired),
            _ => None,
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TaskStatus::Done
                | TaskStatus::RejectedForbidden
                | TaskStatus::Failed
                | TaskStatus::Cancelled
                | TaskStatus::Expired
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub task_id: String,
    pub template_id: String,
    pub title: String,
    pub created_by: String,
    pub assigned_to: String,
    pub assigned_to_name: String,
    pub delegation_id: String,
    pub risk_tier: RiskTier,
    pub yellow_reason: Option<YellowReason>,
    pub params: Value,
    pub input_files: Vec<String>,
    pub output_slots: Vec<OutputSlotSpec>,
    pub status: TaskStatus,
    pub revision_count: u32,
    pub max_revisions: u32,
    pub idempotency_key: String,
    pub payload_hash: String,
    pub possible_duplicate_of: Option<String>,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<String>,
    pub lease_renew_count: u32,
    pub drive_folder_id: Option<String>,
    pub deadline_at: Option<String>,
    pub result_note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskEvent {
    pub seq: i64,
    pub task_id: String,
    pub actor: String,
    pub actor_name: String,
    pub event: String,
    pub note: String,
    pub at: String,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub file_id: String,
    pub task_id: String,
    pub slot: String,
    pub filename: String,
    pub content_type: String,
    pub size: u64,
    pub sha256: String,
    pub drive_file_id: String,
    pub drive_folder_id: String,
    pub drive_path: String,
    pub confirmed: bool,
    pub uploaded_by: String,
    pub uploaded_by_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDetailResponse {
    #[serde(flatten)]
    pub task: Task,
    pub events: Vec<TaskEvent>,
    pub files: Vec<FileRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target_id: Option<String>,
    pub detail: Value,
    pub at: String,
}
