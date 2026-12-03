# Mô phỏng giao thông J1 với SUMO, FIWARE và MCP

Đồ án mô phỏng một ngã tư có đèn tín hiệu. Người dùng có thể xem tình trạng giao thông và yêu cầu kéo dài pha xanh qua MCP. Hệ thống chạy cục bộ trên Windows.

## Kiến trúc

```text
MCP Client ──stdio── MCP Server ──NGSI-v2── Orion ── MongoDB
                                             ↕
                                       Python bridge ──TraCI── SUMO
```

Bridge ghi trạng thái xe và đèn vào Orion. Hai Tool đọc trạng thái từ Orion. Với `extend_green_time`, server tạo một lệnh gắn với `runId`. Bridge của phiên tương ứng kiểm tra pha đèn, thực thi qua TraCI và ghi kết quả để client đọc. Chỉ trạng thái `APPLIED` xác nhận pha đã được kéo dài.

## Các thành phần

- `run_demo.py` khởi chạy SUMO, thu thập trạng thái và xử lý lệnh bằng TraCI.
- `fiware_api.py` đọc và cập nhật entity NGSI-v2 trên Orion.
- `mcp_server.py` khai báo ba Tool. `mcp_client_demo.py` mở server con qua stdio và cung cấp các lệnh `list`, `status`, `light`, `extend`.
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

Trong terminal B ở cùng thư mục:

```powershell
.\.venv\Scripts\python.exe mcp_client_demo.py list
.\.venv\Scripts\python.exe mcp_client_demo.py status
.\.venv\Scripts\python.exe mcp_client_demo.py light
.\.venv\Scripts\python.exe mcp_client_demo.py extend 10
```

Ba Tool tương ứng là `get_traffic_status`, `get_traffic_light_status` và `extend_green_time`. Lệnh kéo dài chấp nhận 5–15 giây khi pha xanh còn ít nhất 2 giây. Nếu lệnh bị từ chối do pha đèn, đợi pha xanh tiếp theo.

## Kiểm thử và tiến độ

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe mcp_client_demo.py list
```

Hai lệnh trên chạy độc lập với Docker. Đồ án đã có giao diện J1 với bốn loại xe, đồng bộ trạng thái và ba Tool qua stdio. Demo từng xác nhận lệnh kéo dài pha qua Orion và TraCI. Khi trình diễn lại, kiểm tra Orion, chạy cả hai terminal và đối chiếu `APPLIED` cùng số giây trước/sau. Secure Gateway, xác thực và phân quyền là phần chưa triển khai. Chỉ sử dụng với mô phỏng cục bộ.
