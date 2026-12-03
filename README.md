# MuseBridge v2.3

Hệ thống **Bridge v2.3** độc lập hoàn toàn với v1, tuân thủ đặc tả v2.2 + v2.3 delta:
- **Không có endpoint ra lệnh text tự do** — mọi task bắt buộc đi qua danh sách trắng 5 template (`video_remake`, `video_edit_ffmpeg`, `media_generate`, `audio_generate`, `research`) kèm JSON Schema validation chặt chẽ.
- **3 nấc tin cậy (`trust_level` 0 / 1 / 2) & mã `yellow_reason`:** Mức 0 hỏi Owner mọi task; mức 1 tự làm XANH; mức 2 tự làm XANH + VÀNG-thường (`first_template_use`, `file_process_template`) kèm progress note `trust2_auto: yellow_reason=<mã>`; VÀNG-bất-thường (`external_url`, `input_anomaly`) vẫn hỏi Owner ở mọi mức.
- **Token riêng từng agent** (≥ 40 ký tự, lưu SHA-256 hash + bản mã hóa theo `SESSION_SECRET` để Owner xem lại khi cần), phân quyền RBAC & scope ở server, hỗ trợ đa định dạng header từ Secure Vault.
- **Đặt tên bắt buộc duy nhất (`display_name`)** cho từng agent (không tái sử dụng tên cũ), lưu snapshot `assigned_to_name` & `uploaded_by_name`.
- **Google Drive tích hợp thẳng vào BE** qua OAuth 2.0 cá nhân của Owner (scope tối thiểu `drive.file`). Cây thư mục riêng tư làm phẳng `output/`: `Bridge-v2/_Owner-Inbox/` và `Bridge-v2/{task_id} — {title} — {assigned_to_name}/input/` + `output/{slot}--{random}-{filename}`.
- **Kênh Owner Web `/admin`** tập trung theo dõi Live Monitor, TaskEvent nối chuỗi hash, Audit Log, nút Global Stop, quản lý Agent/Delegation và kết nối Google Drive OAuth.

---

## 1. Cấu hình Google Cloud OAuth 2.0 (`drive.file`)

1. Mở [Google Cloud Console](https://console.cloud.google.com/) → tạo Project (hoặc dùng project sẵn) → bật **Google Drive API**.
2. Vào **Google Auth Platform / OAuth consent screen**:
   - Chọn **External** (nếu dùng Gmail cá nhân) → thêm email của bạn vào **Test users** (hoặc Publish App nếu cần).
   - Scope chỉ cần: `https://www.googleapis.com/auth/drive.file`.
3. Tạo **Credentials → OAuth client ID → Web application**:
   - **Authorized redirect URIs**: thêm `https://<domain-cua-ban>/admin/oauth/google/callback` (và `http://127.0.0.1:8080/admin/oauth/google/callback` nếu test local).
4. Copy `Client ID` và `Client Secret` bỏ vào biến môi trường `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`.

---

## 2. Biến môi trường & Deploy (Railway / VPS)

Xem mẫu trong [.env.example](.env.example). Các biến bắt buộc khi chạy thật:
- `PUBLIC_BASE_URL=https://<domain-cua-ban>`
- `DATABASE_PATH=/data/bridge_v2.db` *(gắn Persistent Volume vào `/data`)*
- `OWNER_PASSWORD=<mật khẩu mạnh của Owner>` *(hoặc `OWNER_PASSWORD_HASH=sha256:<hex>`)*
- `SESSION_SECRET=<chuỗi ngẫu nhiên >= 32 ký tự>`
- `DRIVE_BACKEND=google`
- `GOOGLE_CLIENT_ID=...`
- `GOOGLE_CLIENT_SECRET=...`

Sau khi deploy:
1. Mở `https://<domain-cua-ban>/admin` → đăng nhập bằng `OWNER_PASSWORD`.
2. Bấm nút **Kết nối Google Drive OAuth** ở thanh trên cùng → cấp quyền scope `drive.file` → server tự tạo thư mục riêng tư `Bridge-v2/` và `Bridge-v2/_Owner-Inbox/`.
3. Vào tab **Agents & Delegations**:
   - Tạo Manager (ví dụ `QL-QuanLy`) và các Worker (ví dụ `NV-01-Video`), copy Bearer token hiển thị **1 lần duy nhất** dán vào Secure Vault của từng tài khoản Muse.
   - Cấp **Delegation** (mặc định 7 ngày) cho từng Worker.

---

## 3. Các lựa chọn đã chốt khi bàn giao (Spec §14)

- **Kho lưu trữ:** Google Drive tích hợp vào BE bằng OAuth 2.0 cá nhân của Owner (`drive.file`).
- **Bộ Template hiện tại (5 mẫu):** `video_remake`, `video_edit_ffmpeg`, `media_generate`, `audio_generate`, `research`.
- **Lỗi khi truy cập task/file của agent khác:** Trả `404 not_found` để không lộ tồn tại.
- **Hành vi khi Worker `paused`:** Manager tạo task mới bị từ chối `422 agent_paused`; Worker claim task chờ sẵn bị chặn `403`.
- **Thời hạn delegation mặc định:** `7 ngày` (Owner chỉnh được `1–30 ngày`).
- **Thời lượng lease mặc định:** `30 phút` (`1800` giây), tối đa 2 lần gia hạn quá hạn trước khi tự hồi về `pending` (`lease_expired`).

---

## 4. Chạy trọn bộ kèm Push Wakeup (Docker Compose — Khuyên dùng)

Để loại bỏ độ trễ chờ poll, `MuseBridgeV2` tích hợp sẵn sidecar **Push Wakeup** (`services/muse-wakeup/`, Chromium Headless + CDP):
- Khi Manager giao việc / yêu cầu sửa (`revision`) / Owner duyệt task → tự động bắn chuông đánh thức **Worker** gọi `GET /inbox` ngay.
- Khi Worker nộp bài (`submit`) / báo lỗi / cần duyệt → tự động bắn chuông đánh thức **Manager** gọi `GET /tasks?mine=created` để nghiệm thu (có `skip_if_busy` để không chen ngang lúc Owner đang chat trực tiếp với Manager).
- Hỗ trợ cấu hình **bật/tắt, Cookie `hatch_sess` (mã hóa bằng `SESSION_SECRET`), Proxy riêng từng nick, Test Proxy cảnh báo IP VN và Test đánh thức ngay** trên `/admin` → tab **Agents & Delegations** → nút **⚡ Wakeup**.

```bash
cp .env.example .env
# Điền OWNER_PASSWORD, SESSION_SECRET, GOOGLE_CLIENT_ID/SECRET và WAKEUP_API_KEY trong .env
docker compose up -d --build
```

---

## 5. Chạy kiểm thử nghiệm thu (Spec §13 + Push Wakeup)

```bash
cargo test -- --nocapture
```
