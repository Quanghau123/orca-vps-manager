# VPS Manager (`vps-manager`)

Plugin gọn nhẹ cho **Orca** giúp quản lý danh sách VPS theo Nhóm/Thẻ, lưu trữ thông tin xác thực an toàn, mở kết nối SSH chỉ với 1 chạm ngay trên tab Terminal gốc của Orca, gửi nhanh lệnh Snippets và Xuất/Nhập cấu hình chia sẻ cho team mà không kèm bí mật.

## Tính năng chính (V1)

- **Quản lý danh sách VPS, Nhóm & Thẻ:** Thêm, sửa, nhân bản, ghim đầu danh sách, xóa (có xác nhận), tìm kiếm tức thì theo tên/IP/username/tag và lọc theo Nhóm/Tag.
- **Xác thực linh hoạt & Bảo mật (`orca.secrets`):** Hỗ trợ **SSH Key (chọn tệp)**, **SSH Key (dán nội dung)** (kèm Passphrase tùy chọn) và **Password**. Toàn bộ mật khẩu, passphrase và khóa riêng tư dán trực tiếp được lưu tách biệt trong kho bí mật hệ thống (`orca.secrets`), tự động dọn sạch khi xóa VPS hoặc đổi phương thức xác thực.
- **Kết nối SSH 1 chạm trong Terminal Orca:** Mở phiên OpenSSH gốc (`ssh.exe` / `ssh`) trực tiếp trong tab Terminal của Orca, hỗ trợ nhiều phiên SSH song song và tự chọn Workspace đích (hoặc chọn thủ công khi có nhiều workspace).
- **Truyền Password/Passphrase an toàn qua `SSH_ASKPASS`:** Dùng endpoint loopback HTTP một lần trong RAM (random token 32-byte, TTL 30 giây, burn-after-read) kết hợp `SSH_ASKPASS_REQUIRE=force`. Tuyệt đối không ghi mật khẩu ra file, không lộ qua tham số CLI hay lịch sử Terminal. Khóa dán trực tiếp (`key_text`) được ghi tạm với quyền chỉ chủ sở hữu (`0600` / `icacls`) và tự xóa sau 20 giây hoặc khi tắt plugin.
- **Thư viện lệnh nhanh (Snippets):** Tạo, sửa, xóa, tìm kiếm, lọc theo Nhóm/Tag; hỗ trợ **Sao chép** vào clipboard, **Dán vào Terminal** (chưa tự nhấn Enter để tránh chạy nhầm) và **Chạy ngay** (có hộp thoại xác nhận khi phát hiện lệnh rủi ro cao như `rm -rf`, `mkfs`, `shutdown`, `reboot`, `dd if=`, fork bomb).
- **Xuất / Nhập cấu hình sạch cho Team:** Xuất JSON v1 toàn bộ hoặc theo Nhóm với 0% bí mật; Nhập có xem trước mục mới / mục trùng và 3 chế độ xử lý (`Bỏ qua mục trùng`, `Cập nhật giữ nguyên bí mật trên máy`, `Tạo bản sao mới`).
- **Tích hợp MCP Server tra log VPS toàn cục (`contributes.mcpServers`):** Chạy Streamable HTTP MCP server siêu nhẹ tại `http://127.0.0.1:47821/mcp` ngay bên trong plugin worker, tự động xuất hiện dưới mục **Settings → MCP servers → From plugins** để mọi agent ở mọi dự án trong Orca có thể tra log VPS đã lưu mà không cần cấu hình lại mật khẩu hay SSH key.

## MCP Server tra log VPS (Read-Only)

Plugin khai báo MCP server `vps-manager` (`http://127.0.0.1:47821/mcp`) đọc trực tiếp danh sách VPS từ `orca.storage` và nạp bí mật tạm thời qua `orca.secrets` (OS Keyring) ngay trong bộ nhớ khi chạy lệnh SSH non-interactive (`execFile`, không qua shell cục bộ).

### Danh sách MCP Tools

| Tool | Mô tả | Tham số chính |
| --- | --- | --- |
| `vps_list` | Liệt kê danh sách VPS đã lưu (chỉ metadata an toàn, không trả mật khẩu/passphrase/key) | `query?`, `group?`, `tag?` |
| `vps_tail_log` | Đọc `N` dòng cuối của tệp log trên VPS (`tail -n`) | `vps`, `path`, `lines?` (1–1000), `useSudo?`, `timeoutSeconds?` |
| `vps_grep_log` | Tìm dòng log theo chuỗi hoặc regex (`grep`, giới hạn kết quả mới nhất) | `vps`, `path`, `pattern`, `fixedStrings?`, `ignoreCase?`, `contextLines?`, `maxLines?`, `useSudo?` |
| `vps_docker_logs` | Đọc log stdout/stderr của Docker container (`docker logs --tail`) | `vps`, `container`, `tail?` (1–1000), `since?`, `timestamps?`, `useSudo?` |
| `vps_service_status` | Kiểm tra trạng thái systemd service (`systemctl status --no-pager --full`) và tùy chọn `journalctl` | `vps`, `service`, `lines?` (0–200), `includeJournal?`, `useSudo?` |

### Bảo mật MCP Server

- **Chỉ lắng nghe loopback (`127.0.0.1`)** kèm kiểm tra `Host` & `Origin` (chống DNS rebinding/CSRF) và giới hạn kích thước body (`256 KiB`).
- **Chỉ đọc (Read-only) & Chống Command Injection:** Mọi tham số đều qua allowlist chặt (`container`, `service`, `since`, `lines`, đường dẫn POSIX tuyệt đối không chứa `..`), chặn đọc các tệp nhạy cảm (`/etc/shadow`, `/etc/sudoers`, `/.ssh/`, `*.pem`, `*.key`, `/proc/*/environ`), luôn dùng `--` và trích dẫn đơn POSIX (`quotePosix`).
- **Không lộ bí mật:** Mật khẩu, passphrase, nội dung khóa riêng và đường dẫn khóa cục bộ không bao giờ xuất hiện trong `vps_list`, output hay thông báo lỗi (có lớp redact trước khi trả về); tệp khóa tạm và loopback `SSH_ASKPASS` được hủy ngay sau khi lệnh kết thúc.

## Yêu cầu OpenSSH Client

Plugin sử dụng `ssh` gốc của hệ điều hành để đảm bảo tiêu thụ RAM/CPU tối thiểu:

- **Windows:** OpenSSH Client (có sẵn trên Windows 10/11, hoặc cài qua PowerShell Admin: `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`)
- **macOS:** Có sẵn `/usr/bin/ssh` (hoặc `xcode-select --install`)
- **Linux (`Ubuntu/Debian`):** `sudo apt update && sudo apt install -y openssh-client`

## Quyền hạn (Capabilities) khai báo

- `storage:own`: Lưu danh sách VPS (phi nhạy cảm), Snippets và Workspace ưu tiên.
- `secrets:own`: Mã hóa Password, Passphrase và SSH Private Key dán trực tiếp qua OS Keyring.
- `notifications:show`: Hiển thị thông báo khi cần thiết.
- `workspace:read`: Đọc danh sách Workspace và Terminal đang mở.
- `workspace:write`: Chuyển tiêu điểm (focus) tới tab Terminal SSH.
- `terminal:send`: Tạo tab Terminal chạy `ssh` và gửi lệnh Snippet vào Terminal đang chọn.

## Cài đặt plugin trong Orca

Cài đặt từ GitHub Public repository:

```bash
orca plugin install Quanghau123/orca-vps-manager
```

Sau khi kiểm tra danh sách quyền (`storage:own`, `secrets:own`, `notifications:show`, `workspace:read`, `workspace:write`, `terminal:send`, `trusted-worker`), xác nhận cài đặt theo hướng dẫn `--approve ...` của Orca.

## Kiểm thử phát triển

```bash
orca plugin validate . --json
orca plugin test . --json
orca plugin check . --json
npx tsc -p tsconfig.json --noEmit
```
