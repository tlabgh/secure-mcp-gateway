# Mô phỏng giao thông J1 với SUMO, FIWARE và MCP

Đồ án mô phỏng một ngã tư có đèn tín hiệu. Người dùng có thể xem tình trạng giao thông và yêu cầu kéo dài pha xanh qua MCP. Hệ thống chạy cục bộ trên Windows.

## Kiến trúc

```text
MCP Client ── HTTP + JWT ── Gateway / MCP Server ── NGSI-v2 ── Orion ── MongoDB
                                                               ↕
                                                          Python bridge ── TraCI ── SUMO
```

Bridge ghi trạng thái xe và đèn vào Orion. Hai Tool đọc trạng thái từ Orion. Với `extend_green_time`, server tạo một lệnh gắn với `runId`. Bridge của phiên tương ứng kiểm tra pha đèn, thực thi qua TraCI và ghi kết quả để client đọc. Chỉ trạng thái `APPLIED` xác nhận pha đã được kéo dài.

## Các thành phần

- `run_demo.py` khởi chạy SUMO, thu thập trạng thái và xử lý lệnh bằng TraCI.
- `fiware_api.py` đọc và cập nhật entity NGSI-v2 trên Orion.
- `mcp_server.py` phục vụ ba Tool tại `http://127.0.0.1:8000/mcp` bằng Streamable HTTP (SDK 2.3.0). `mcp_client_demo.py` dùng token trong `MCP_TOKEN` cho các lệnh `list`, `status`, `light`, `extend`.
- `security.py` xác thực từng request HTTP và áp dụng RBAC trước khi SDK gọi Tool. CLI của file này dành cho quản trị viên có khóa ký.
- `network/cross.sumocfg` nạp mạng đường `cross.net.xml`, luồng và loại xe `cross.rou.xml`, cảnh quan `cross.streetscape.add.xml` và góc nhìn `cross.view.xml`. Khi thiếu mạng đường, bridge gọi netconvert để sinh từ `cross.nod.xml` và `cross.edg.xml`.
- `docker-compose.yml` cấu hình Orion 4.7 và MongoDB 8 với volume lưu dữ liệu. `requirements.txt` khai báo TraCI, requests và MCP Python SDK v2.
- `tests/test_logic.py` kiểm tra xử lý lệnh và dữ liệu NGSI-v2. `.gitignore` quy định các file cục bộ. Báo cáo và ảnh minh chứng được lưu riêng ngoài thư mục mã nguồn.

## Chạy trên Windows

Cài Python 3.13, SUMO 1.28 và Docker Desktop. Đưa thư mục `bin` của SUMO vào PATH hoặc đặt `SUMO_HOME` trỏ tới thư mục cài SUMO. Từ PowerShell ở thư mục project, tạo môi trường một lần:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Để xem riêng giao diện J1, chạy `.\.venv\Scripts\python.exe run_demo.py`. Để demo đủ ba Tool, bật Docker Desktop. Trên máy hiện tại, Orion và MongoDB thuộc Compose project **`sumo-junction-starter`**. Chạy các lệnh sau từ thư mục có `docker-compose.yml`. Luôn truyền `-p sumo-junction-starter` để dùng đúng container và volume hiện có.

```powershell
docker compose -p sumo-junction-starter config --quiet
docker compose -p sumo-junction-starter ps -a
curl.exe -f http://127.0.0.1:1026/version
```

Dùng lại Orion nếu lệnh trả phiên bản. Để chạy lại các container đã dừng, dùng `docker compose -p sumo-junction-starter start`. Khi cài lần đầu trên máy mới, dùng `docker compose -p sumo-junction-starter up -d`. Sau buổi demo, dừng bridge bằng Ctrl+C rồi chạy `docker compose -p sumo-junction-starter stop` để giữ container và volume MongoDB cho lần sau.

**Nếu Orion liên tục khởi động lại**, xem log bằng `docker compose -p sumo-junction-starter logs --tail 40 orion`. Nếu log báo còn `/tmp/contextBroker.pid`, kiểm tra MongoDB đã healthy rồi chạy các lệnh dưới đây. Cũng dùng quy trình này để áp dụng `tmpfs` cho một container Orion cũ. Thao tác sẽ ngắt broker trong chốc lát và chỉ tạo lại Orion. Khi `/tmp` nằm trên tmpfs, file PID tạm sẽ mất khi container dừng. Dữ liệu entity nằm ở volume MongoDB.

```powershell
docker compose -p sumo-junction-starter up -d --no-deps --force-recreate orion
docker compose -p sumo-junction-starter ps
curl.exe -f http://127.0.0.1:1026/version
```

Trong terminal A, khởi chạy bridge và giữ cửa sổ mở:

```powershell
.\.venv\Scripts\python.exe run_demo.py --fiware --seconds 1200 --delay 0.2
```

## Chạy Gateway và thử hai vai trò

Giữ terminal A chạy bridge. Trong **PowerShell B của quản trị viên**, chạy từ thư mục project. Ví dụ tạo khóa ngẫu nhiên riêng cho buổi demo. Hai token có hạn 15 phút và được lưu trong biến của shell. Gateway thừa hưởng khóa ký lúc khởi chạy.

```powershell
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$env:MCP_JWT_SECRET = & $py -c "import secrets; print(secrets.token_urlsafe(48))"
$viewer = & $py security.py --subject demo-reader --role viewer
$operator = & $py security.py --subject demo-controller --role operator
$gateway = Start-Process -FilePath $py -ArgumentList 'mcp_server.py' -NoNewWindow -PassThru
Remove-Item Env:MCP_JWT_SECRET
```

Đợi Gateway báo đã lắng nghe trên cổng 8000. Trong cùng shell quản trị, mô phỏng lần lượt hai người dùng:

```powershell
$env:MCP_TOKEN = $viewer
& $py mcp_client_demo.py list
& $py mcp_client_demo.py status
& $py mcp_client_demo.py light
& $py mcp_client_demo.py extend 10   # BLOCK

$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py extend 10   # APPLIED khi pha xanh còn ít nhất 2 giây
```

Viewer được gọi `get_traffic_status` và `get_traffic_light_status`. Operator được gọi thêm `extend_green_time` (5–15 giây). Cả hai có thể liệt kê ba Tool. Nếu kết quả là `REJECTED` do pha đèn, đợi pha xanh tiếp theo. Kết thúc demo:

```powershell
Remove-Item Env:MCP_TOKEN
Remove-Variable viewer,operator
Stop-Process -Id $gateway.Id
```

Khi chia tài khoản, quản trị viên giữ khóa trong môi trường riêng và chỉ giao từng người token tương ứng qua kênh riêng. Client chỉ cần `MCP_TOKEN`. Ai đọc được khóa HS256 đều có thể cấp token. Thay khóa và khởi động lại Gateway để vô hiệu toàn bộ token cũ. Tránh ghi khóa hoặc token vào mã nguồn, lịch sử lệnh, log hay Git.

## Ranh giới bảo mật giai đoạn 2.1

Gateway dùng PyJWT kiểm chữ ký HS256, thời hạn, issuer, audience và subject. Middleware SDK đối chiếu tên Tool với danh sách quyền của role trong JWT đã xác minh. Thiếu quyền bị chặn trước FIWARE. Gateway kiểm Host, chỉ nhận Origin cùng địa chỉ nếu có, xác thực cả yêu cầu khám phá Tool và từ chối header phiên trong chế độ stateless. Điểm vào chính chạy HTTP trên loopback. Middleware Tool cũng từ chối lời gọi qua SDK khi thiếu danh tính.

Cơ chế cấp token là CLI cục bộ. OAuth, thu hồi từng token, chống replay, rate limiting và audit logging chưa được triển khai. Bearer token bị lộ có thể được dùng lại tới khi hết hạn. Tiến trình trên máy chủ vẫn có thể truy cập Orion tại cổng 1026 trực tiếp, kể cả ghi lệnh cho bridge. RBAC chỉ bảo vệ đường qua Gateway. Các bước kiểm tra HTTP mới có thể đặt tại `BearerGateway`; chính sách theo Tool bổ sung tại chuỗi middleware trước handler.

## Kiểm thử và tiến độ

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Suite gồm bảy test logic cũ và các test Gateway qua socket HTTP loopback thật với Orion giả lập để kiểm tra quyền và tác dụng phụ. Demo đầy đủ dùng Orion, bridge và SUMO thật theo các lệnh phía trên. Đối chiếu `APPLIED` cùng số giây trước/sau khi trình diễn.
