# Mô phỏng giao thông J1 với SUMO, FIWARE và MCP

Đồ án mô phỏng một ngã tư có đèn tín hiệu. Người dùng có thể xem tình trạng giao thông và yêu cầu kéo dài pha xanh qua MCP. Hệ thống chạy cục bộ trên Windows.

## Kiến trúc

```text
Trình duyệt → FastAPI :8080 ─┐
                             ├─ MCP SDK + JWT → Gateway :8000 ── mTLS ─┐
Terminal → MCP Client ───────┘                                        ├─ NGINX :8443 → Orion → MongoDB
SUMO GUI ↔ TraCI ↔ Python bridge ─────────────────────────────── mTLS ─┘
```

Bridge ghi trạng thái xe và đèn vào Orion. Hai Tool đọc trạng thái từ Orion. Với `extend_green_time`, server tạo một lệnh gắn với `runId`. Bridge của phiên tương ứng kiểm tra pha đèn, thực thi qua TraCI và ghi kết quả để client đọc. Chỉ trạng thái `APPLIED` xác nhận pha đã được kéo dài.

## Các thành phần

- `run_demo.py` khởi chạy SUMO, thu thập trạng thái và xử lý lệnh bằng TraCI.
- `fiware_api.py` cấu hình phiên HTTPS, CA và cặp cert/key riêng cho Gateway hoặc bridge. Cả kiểm tra phiên bản và truy cập entity NGSI-v2 đều đi qua proxy.
- `mcp_server.py` phục vụ ba Tool tại `http://127.0.0.1:8000/mcp` bằng Streamable HTTP (SDK 2.3.0). `mcp_client_demo.py` dùng token trong `MCP_TOKEN` cho các lệnh `list`, `status`, `light`, `extend`.
- `web_dashboard.py` phục vụ dashboard FastAPI tại `http://127.0.0.1:8080`. `dashboard/` chứa HTML, CSS và JavaScript. Cả hai client dùng cùng ba Tool. `tests/test_web_dashboard.py` kiểm tra hợp đồng web và phạm vi phiên.
- `security.py` xác thực từng request HTTP, kiểm RBAC theo tên Tool rồi kiểm ABAC theo ngã tư và số giây yêu cầu. CLI cấp JWT dành cho quản trị viên có khóa ký.
- `validation.py` kiểm tra JSON-RPC và định nghĩa schema nghiêm ngặt của ba Tool. Gateway công bố cùng schema qua `tools/list` và áp dụng trước khi xét ABAC.
- `audit.py` cấp mã yêu cầu, ghi nhật ký bảo mật JSON Lines và xoay vòng file trong `local-runs/audit/`.
- `rate_limit.py` theo dõi lượt gọi trong cửa sổ trượt của một tiến trình Gateway.
- `replay.py` kiểm tra độ mới của timestamp và đăng ký nonce của lệnh điều khiển trong SQLite cục bộ.
- `evaluate_security.py` chạy các kịch bản bảo mật và đo độ trễ. Số liệu của từng lượt chạy nằm trong `local-runs/evaluation/`.
- `network/cross.sumocfg` nạp mạng đường `cross.net.xml`, luồng và loại xe `cross.rou.xml`, cảnh quan `cross.streetscape.add.xml` và góc nhìn `cross.view.xml`. Khi thiếu mạng đường, bridge gọi netconvert để sinh từ `cross.nod.xml` và `cross.edg.xml`.
- `docker-compose.yml` giữ volume MongoDB, tách mạng nội bộ `broker` (proxy, Orion) và `database` (Orion, MongoDB). Chỉ proxy có cổng công bố trên Windows. `nginx.conf` yêu cầu chứng thư client từ CA của demo và chỉ cho phép hai subject dịch vụ. `setup_mtls.py` sinh PKI cục bộ bằng cryptography.
- `tests/test_logic.py` kiểm tra xử lý lệnh và dữ liệu NGSI-v2. `.gitignore` quy định các file cục bộ. Báo cáo và ảnh minh chứng được lưu riêng ngoài thư mục mã nguồn.

## Chạy trên Windows

Cài Python 3.13, SUMO 1.28 và Docker Desktop. Đưa thư mục `bin` của SUMO vào PATH hoặc đặt `SUMO_HOME` trỏ tới thư mục cài SUMO. Từ PowerShell ở thư mục project, tạo môi trường một lần:

```powershell
if (!(Test-Path .\.venv\Scripts\python.exe)) { py -3.13 -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Để xem riêng giao diện J1, chạy `.\.venv\Scripts\python.exe run_demo.py`. Để chạy đủ hệ thống, bật Docker Desktop. Trong **PowerShell A**, từ thư mục chứa `docker-compose.yml`, dùng đúng project **`sumo-junction-starter`**. Máy đã chuẩn bị sẽ dùng lại chứng thư. Trên máy mới cần Python 3.13 để công cụ tạo thư mục khóa với ACL riêng. Khi chuyển từ giai đoạn 2.2, kết thúc phiên mô phỏng cũ trước khi đổi mạng.

```powershell
if (!(Test-Path .\secrets\mtls)) { .\.venv\Scripts\python.exe setup_mtls.py }
docker compose -p sumo-junction-starter config --quiet
docker compose -p sumo-junction-starter up -d --wait
docker compose -p sumo-junction-starter ps
.\.venv\Scripts\python.exe -c "from fiware_api import Orion; print(Orion().version()['orion']['version'])"
```

Kỳ vọng thấy `127.0.0.1:8443->8443/tcp` ở proxy và lệnh Python trả `4.7.0`. `1026/tcp` và `27017/tcp` trong cột PORTS là cổng container; hai dòng này không có địa chỉ Windows được ánh xạ. Nếu trước đây đã đặt `ORION_URL` trỏ về HTTP, bỏ biến cũ ở terminal A và B bằng `Remove-Item Env:ORION_URL -ErrorAction SilentlyContinue` trước khi chạy Python. Mặc định là `https://127.0.0.1:8443`.

Nếu Orion liên tục khởi động lại, xem `docker compose -p sumo-junction-starter logs --tail 40 orion`. Khi lỗi do PID cũ và MongoDB đã healthy, tạo lại riêng Orion. Compose dùng tmpfs cho `/tmp` và volume `sumo-junction-starter_mongo_data` cho dữ liệu MongoDB.

```powershell
docker compose -p sumo-junction-starter up -d --no-deps --force-recreate orion
docker compose -p sumo-junction-starter ps
.\.venv\Scripts\python.exe -c "from fiware_api import Orion; print(Orion().version())"
```

Trong terminal A, khởi chạy bridge và giữ cửa sổ mở:

```powershell
.\.venv\Scripts\python.exe run_demo.py --fiware --seconds 1200 --delay 0.2
```

### Quan sát đồng hồ đèn J1

Để trình bày chậm, chọn lệnh sau ở terminal A khi bắt đầu phiên mô phỏng. Một bước của J1 dài một giây mô phỏng. `--delay 1` thêm một giây chờ thực sau mỗi bước. Muốn chỉ xem đồng hồ, có thể bỏ `--fiware`. Mở bằng `run_demo.py` để bridge cập nhật số trên SUMO GUI.

```powershell
.\.venv\Scripts\python.exe run_demo.py --fiware --seconds 1200 --delay 1
```

Mỗi hướng có một bảng số cạnh vạch dừng, trên lề phải của làn vào. Chấm màu thể hiện tín hiệu hiện hành. Bridge dùng `getControlledLinks()` để xác định các tín hiệu của từng làn và đọc chương trình đèn đang chạy. Số xanh và vàng là số giây tới khi đổi màu. Số đỏ là thời gian tới lúc hướng đó xanh, kể cả các pha trung gian. Ví dụ, nếu Đông–Tây đang xanh còn 11 giây, tiếp theo là 3 giây vàng, thì Bắc–Nam hiển thị 14. Giá trị được tính từ thời điểm chuyển pha của TraCI và làm tròn lên. `00` có thể xuất hiện ở bước chạm mốc chuyển pha. Với chương trình thích ứng, nhánh kế tiếp không xác định hoặc các tín hiệu cùng làn khác màu, bảng hiển thị `--`.

Để thử kéo dài, khởi động Gateway và cấp token operator ở terminal B theo mục bên dưới. Khi đèn xanh còn khoảng 10 giây trở lên, chạy:

```powershell
$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py extend 10
```

Đọc `beforeRemainingSeconds`, `afterRemainingSeconds` và `executedAtSimSecond` ở B. Nếu `APPLIED`, tại cùng giây thực thi, cả hai bảng xanh và cả hai bảng đỏ tăng đúng 10 giây. Ở A, dòng `[COMMAND]` có cùng ID. Khi so bằng mắt giữa hai khung hình liên tiếp, nhớ tính cả một giây mô phỏng đã trôi qua. Nếu B báo `REJECTED` do đèn vàng hoặc pha xanh sắp hết, chờ lượt xanh kế tiếp.

## Chạy Gateway và quan sát RBAC/ABAC

Giữ terminal A chạy bridge. Trong **PowerShell B của quản trị viên**, chạy từ thư mục project. Ví dụ tạo khóa ngẫu nhiên riêng cho buổi demo và cấp bốn token có hạn 15 phút. Operator giới hạn và operator thường có cùng role. Giá trị trần trong JWT quyết định số giây được phép yêu cầu mỗi lần. Token cuối có danh sách ngã tư rỗng để thử tình huống bị từ chối. Gateway thừa hưởng khóa ký lúc khởi chạy.

```powershell
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$env:MCP_JWT_SECRET = & $py -c "import secrets; print(secrets.token_urlsafe(48))"
$viewer = & $py security.py --subject demo-reader --role viewer
$operator = & $py security.py --subject demo-controller --role operator
$limited = & $py security.py --subject demo-limited --role operator --max-extend-seconds 10
$noJunction = & $py security.py --subject demo-unassigned --role operator --no-junctions
$gateway = Start-Process -FilePath $py -ArgumentList 'mcp_server.py' -NoNewWindow -PassThru
Remove-Item Env:MCP_JWT_SECRET
```

Đợi Gateway báo đã lắng nghe trên cổng 8000. Giữ nguyên PowerShell B để dùng các biến token đã cấp:

```powershell
$env:MCP_TOKEN = $viewer
& $py mcp_client_demo.py list
& $py mcp_client_demo.py status
& $py mcp_client_demo.py light
& $py mcp_client_demo.py extend 10   # BLOCK do RBAC

$env:MCP_TOKEN = $noJunction
& $py mcp_client_demo.py status      # BLOCK do ABAC: chưa được cấp J1

$env:MCP_TOKEN = $limited
& $py mcp_client_demo.py extend 15   # BLOCK do ABAC: vượt trần 10
& $py mcp_client_demo.py extend 10   # ALLOW

$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py extend 15   # ALLOW
```

Ở **B**, `BLOCK` là Gateway từ chối trước handler và Orion. Danh sách Tool có thể hiển thị cả ba tên. Khi được phép (ALLOW), client in kết quả của Tool. Với lệnh điều khiển, đối chiếu `commandId` ở B với dòng `[COMMAND]` ở **A**. `APPLIED` kèm số giây trước/sau xác nhận TraCI đã thực thi. `REJECTED` do pha đèn vẫn là yêu cầu đã qua chính sách; đợi pha xanh còn ít nhất 2 giây rồi thử lại. Kết thúc demo, nhấn Ctrl+C ở A và chạy ở B:

```powershell
Remove-Item Env:MCP_TOKEN
Remove-Variable viewer,operator,limited,noJunction
Stop-Process -Id $gateway.Id
docker compose -p sumo-junction-starter stop
```

Khi chia tài khoản, quản trị viên giữ khóa trong môi trường riêng và chỉ giao từng người token tương ứng qua kênh riêng. Client chỉ cần `MCP_TOKEN`. Ai đọc được khóa HS256 đều có thể cấp token. Thay khóa và khởi động lại Gateway để vô hiệu toàn bộ token cũ. Tránh ghi khóa hoặc token vào mã nguồn, lịch sử lệnh, log hay Git.

## Demo bằng website và Terminal

1. **PowerShell A** chạy các bước trong *Chạy trên Windows*: cài requirements (gồm FastAPI), dùng PKI hiện có hoặc tạo lần đầu, khởi động đúng Compose project rồi chạy bridge với `--fiware`. Giữ SUMO GUI mở. Khi trình bày có thể dùng `--seconds 1200 --delay 0.5`.
2. **PowerShell B** chạy khối cấp JWT và mở Gateway ở đầu mục *Chạy Gateway và quan sát RBAC/ABAC*. Giữ nguyên B với các biến `$viewer`, `$limited`, `$operator`, `$gateway` và `$py`. Chỉ chạy các lệnh dừng sau khi kết thúc cả hai demo.
3. **PowerShell C** mới, tại thư mục project, chạy web. Giữ C mở. Trình duyệt dùng đúng địa chỉ bên dưới. Web chỉ cần kết nối Gateway và JWT người dùng đã được cấp.

```powershell
.\.venv\Scripts\python.exe web_dashboard.py
```

4. **Ở B**, mở trang và chép JWT viewer để dán vào ô mật khẩu **Kết nối phiên**. Dùng clipboard cục bộ với lịch sử và đồng bộ clipboard đã tắt. Xóa clipboard sau khi dán. Quyền hiển thị lấy từ JWT mà Gateway vừa chấp nhận.

```powershell
Start-Process 'http://127.0.0.1:8080'
Set-Clipboard -Value $viewer
# Sau khi dán JWT và bấm Kết nối Gateway
Set-Clipboard -Value ([string]::Empty)
```

| Kịch bản | Thao tác trong phiên web | Dấu hiệu để đối chiếu |
|---|---|---|
| Đọc và RBAC | Dùng viewer, bấm **Cập nhật**, chọn **+10 s**, **Gửi lệnh điều khiển** | Hai Tool đọc trả số liệu. Lệnh điều khiển hiện BLOCK, RBAC, `-32003`. |
| ABAC | Bấm **Thoát**, ở B chạy `Set-Clipboard -Value $limited`, kết nối lại rồi chọn **+15 s** | BLOCK, ABAC, `-32004`. |
| Validation | Đổi sang `$operator` bằng `Set-Clipboard -Value $operator`. Mở **Kiểm thử tham số**, lần lượt gửi `"10"` (có dấu nháy), `null`, `16` hoặc để trống | BLOCK, Validation, `-32602`. Ô này nhận giá trị JSON. Một số nguyên hợp lệ có thể tạo lệnh thật trong mô phỏng. |
| Điều khiển | Operator chọn **+5**, **+10** hoặc **+15 s**, chờ pha xanh còn đủ thời gian rồi gửi một lần | ALLOW là quyết định Gateway. APPLIED kèm số giây trước/sau mới xác nhận SUMO thực thi. So `commandId` trong lịch sử với dòng `[COMMAND]` ở A. Đèn vàng hoặc pha xanh sắp hết có thể trả REJECTED. |
| Replay | Sau APPLIED, bấm **Phát lại lệnh đã áp dụng** | BLOCK, Replay Protection, `-32007` và ID gốc. Web gửi lại chính nonce và timestamp của lệnh trong phiên. |
| Rate Limiting | Với operator có cửa sổ trống, gửi một lệnh đến APPLIED, rồi bấm phát lại ba lần trong 60 giây | Hai lần đầu bị Replay chặn; lần thứ ba nhận `-32006` cùng số giây chờ. Lượt đã dùng trước đó hoặc trần chung J1 có thể khiến Rate Limiting chặn sớm hơn. |
| Lỗi kết nối | Cuối buổi, ở B chạy `Stop-Process -Id $gateway.Id`, rồi trên web bấm **Cập nhật** | Hiện mất kết nối, các số chưa lấy được hiển thị dấu gạch. Nếu gián đoạn lúc điều khiển, tra audit cùng `commandId` trước khi quyết định hành động mới. Để chạy tiếp, cấp bộ token mới và khởi động lại Gateway theo mục trên. |

**Chuyển sang Terminal khi tắt website.** Thử bước này trước khi dừng Gateway ở kịch bản lỗi kết nối. Ở C nhấn Ctrl+C. Giữ A và B mở. Trong B chạy:

```powershell
$env:MCP_TOKEN = $viewer
& $py mcp_client_demo.py list
& $py mcp_client_demo.py status
& $py mcp_client_demo.py light
& $py mcp_client_demo.py extend 10   # BLOCK RBAC
$env:MCP_TOKEN = $limited
& $py mcp_client_demo.py extend 15   # BLOCK ABAC
$env:MCP_TOKEN = $operator
# Đợi hạn mức còn trống và SUMO GUI đang ở pha xanh
& $py mcp_client_demo.py replay-demo 10
```

**Đọc màn hình.** Sơ đồ lấy màu hướng đi thẳng từ `trafficLightState` của Tool đèn, theo `linkIndex` của mạng J1 (Bắc 1, Đông 5, Nam 9, Tây 13). `t` là giây mô phỏng ở lần đọc. Hai Tool đọc có thể lấy mẫu ở hai bước khác nhau. Số giây trên web là thời gian pha tại mẫu đó; đồng hồ cập nhật từng bước ở SUMO GUI. Mặc định web chỉ đọc lúc đăng nhập, khi bấm cập nhật và sau APPLIED. Tùy chọn 15 giây chỉ đọc khi tab đang hiển thị.

**Phiên web.** Một tiến trình web giữ tối đa 32 phiên trong RAM, mỗi phiên tối đa 15 phút và kết thúc sớm hơn khi JWT hết hạn. Cookie chứa ID ngẫu nhiên với `HttpOnly`, `SameSite=Strict` và đường dẫn `/api`. POST kiểm tra Host, Origin và mã CSRF. Lịch sử tối đa 40 lượt gọi thuộc phiên hiện tại; bấm mã đối chiếu để xem ID. Đăng xuất hoặc tắt web giải phóng phiên. Chỉ dùng HTTP loopback trên máy tin cậy, chạy web bằng tài khoản không có quyền khóa dịch vụ hoặc Docker khi cần phân tách người dùng. Khi kết thúc, xóa clipboard, nhấn Ctrl+C ở C và A rồi dừng Gateway, Compose theo mục trên.

## Chính sách và giới hạn giai đoạn 2.2

Hai claim bắt buộc là `allowed_junctions` (mảng các mã như `J1`, không trùng, không wildcard) và `max_extend_seconds` (số nguyên, viewer bằng 0, operator từ 5 đến 15). Token giai đoạn 2.1 thiếu claim phải được cấp lại. Mô hình chỉ phục vụ J1. Ngay cả khi Tool đọc được gọi với ngã tư mặc định, JWT vẫn phải cấp J1. Với lệnh điều khiển, số giây phải nằm trong [5, trần đã ký]. Mỗi yêu cầu được kiểm riêng, không giới hạn tổng thời gian của nhiều lệnh. Tham số Tool không cấp được quyền.

Gateway dùng PyJWT kiểm chữ ký HS256, thời hạn, issuer, audience và subject. Middleware SDK đối chiếu tên Tool với danh sách quyền của role trong JWT đã xác minh. Thiếu quyền bị chặn trước FIWARE. Gateway kiểm Host, chỉ nhận Origin cùng địa chỉ nếu có, xác thực cả yêu cầu khám phá Tool và từ chối header phiên trong chế độ stateless. Điểm vào chính chạy HTTP trên loopback. Middleware Tool cũng từ chối lời gọi qua SDK khi thiếu danh tính.

Cơ chế cấp token là CLI cục bộ. Bearer token bị lộ có thể được dùng lại tới khi hết hạn. OAuth và thu hồi từng token chưa được triển khai.

## Giai đoạn 2.3: mạng riêng và danh tính dịch vụ

CA riêng ký chứng thư proxy với SAN IP `127.0.0.1` và DNS `localhost`, cùng hai chứng thư client `j1-gateway` và `j1-bridge`. Mỗi dịch vụ có khóa riêng. Khóa ký CA chỉ tồn tại trong bộ nhớ khi thiết lập. Proxy chỉ mount chứng thư CA công khai và thư mục TLS máy chủ ở chế độ chỉ đọc. Python kiểm tra CA, tên máy chủ và không theo chuyển hướng sang endpoint khác. Hai dịch vụ đã xác thực được tin cậy truy cập NGSI-v2; phân quyền người dùng nằm ở MCP Gateway.

Thư mục `secrets/mtls` được Git bỏ qua. Chứng thư dịch vụ có hạn 365 ngày. Công cụ từ chối ghi đè PKI hiện có. Khi đến hạn hoặc lộ khóa, quản trị viên cần lên lịch thay đồng bộ CA và cả ba bộ chứng thư, nạp lại proxy và khởi động lại dịch vụ.

Kiểm tra ACL trong PowerShell quản trị demo (chỉ đọc):

```powershell
whoami
icacls .\secrets\mtls
icacls .\secrets\mtls\gateway\key.pem
icacls .\secrets\mtls\bridge\key.pem
icacls .\secrets\mtls\proxy\key.pem
```

Demo một tài khoản bảo vệ đường mạng nhưng tiến trình chạy dưới chính danh tính có quyền đọc khóa vẫn có thể dùng khóa. Để kiểm thử phân tách thật, quản trị viên chuẩn bị tài khoản client Windows tiêu chuẩn riêng, không có quyền Docker, quản trị, đọc khóa hoặc sửa code/cấu hình mà dịch vụ chạy. Cho client bản mã chỉ đọc, Python, thư viện cần thiết và một JWT do quản trị viên cấp; client không cần PKI hoặc khóa ký JWT. Đăng nhập tài khoản đó và kiểm tra: đọc khóa dịch vụ phải bị Access Denied, không quản lý được Docker, gọi MCP chỉ được trong phạm vi JWT. Nếu chạy Gateway và bridge bằng hai tài khoản riêng, quản trị viên cấp từng tài khoản quyền đọc CA công khai và đúng khóa riêng của nó. Quản trị Windows, Docker daemon và người có quyền sửa dịch vụ thuộc ranh giới tin cậy.

Để xem entity từ tài khoản dịch vụ/quản trị trong một PowerShell ở thư mục project:

```powershell
.\.venv\Scripts\python.exe -c "from fiware_api import Orion,TRAFFIC_ID,values; print(values(Orion().get(TRAFFIC_ID)))"
$commandId = Read-Host 'Nhap commandId tu ket qua extend'
.\.venv\Scripts\python.exe -c "import sys; from fiware_api import Orion,values; print(values(Orion().get(sys.argv[1])))" $commandId
```

## Giai đoạn 3.1 — Request Validation

Gateway xác thực JWT, sau đó đếm số byte body thực nhận qua middleware của MCP SDK 2.3.0. Giới hạn **64 KiB (65.536 byte)** đủ chỗ cho handshake và metadata của ba Tool có tham số ngắn. Giới hạn áp dụng cả khi HTTP gửi nhiều chunk và không khai báo `Content-Length`. POST yêu cầu `application/json` và một thông điệp JSON-RPC 2.0 mã hóa UTF-8. Gateway kiểm tra envelope rồi để SDK xử lý phiên bản giao thức, initialize, notifications và dispatch.

Với `tools/call`, thứ tự là tên Tool → RBAC → schema arguments → ABAC → Rate Limiting. Lệnh điều khiển tiếp tục qua Replay Protection và bản ghi audit bắt buộc trước khi gọi handler và Orion qua mTLS. Hai Tool đọc cho phép bỏ `arguments` hoặc dùng `{}` để chọn J1. Tool điều khiển bắt buộc có `junction_id`, `extra_seconds`, `nonce` và `timestamp`. Tên Tool phải khớp chính xác một trong ba tên đã đăng ký, mã ngã tư phải đúng chuỗi hai ký tự `J1`. Trường thừa trong arguments bị chặn. Metadata giao thức như `_meta` thuộc `params`.

| Yêu cầu | Kết quả quan sát |
| --- | --- |
| Viewer đọc J1 hoặc operator gọi `extend` với số nguyên 5–15 trong trần JWT | Qua validation và chính sách. Bridge quyết định `APPLIED` hoặc `REJECTED` theo pha thực tế |
| Sai tên Tool, thiếu/thừa trường, `J2`, số giây là `true`, `"10"`, `10.0`, `null`, 4 hoặc 16 | JSON-RPC `-32602` |
| Viewer điều khiển / JWT không cấp J1 / operator vượt trần đã ký | RBAC `-32003` / ABAC `-32004` |
| JSON hỏng hoặc khóa JSON trùng / envelope sai | HTTP 400 với `-32700` / `-32600` |
| Body vượt 65.536 byte / sai Content-Type | HTTP 413 / 415 |

**Demo trên Windows.** Tại PowerShell A, chạy Compose và bridge theo mục *Chạy trên Windows*. Tại PowerShell B, dùng các lệnh cấp token và khởi động Gateway ở mục *Chạy Gateway và quan sát RBAC/ABAC*. Giữ nguyên B rồi chạy:

```powershell
$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py list
& $py mcp_client_demo.py extend 16     # Invalid request
$env:MCP_TOKEN = $limited
& $py mcp_client_demo.py extend 15     # BLOCK (ABAC)
$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py extend 10     # chọn lúc pha xanh còn ít nhất 10 giây
```

Để thử sai kiểu từ PowerShell B, gửi JSON trực tiếp vì CLI phân tích tham số dòng lệnh thành số nguyên:

```powershell
$headers = @{ Authorization = "Bearer $env:MCP_TOKEN"; Accept = 'application/json, text/event-stream' }
$arguments = @{ junction_id = 'J1'; extra_seconds = '10'; nonce = [guid]::NewGuid().ToString(); timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
$body = @{ jsonrpc = '2.0'; id = 7; method = 'tools/call'; params = @{ name = 'extend_green_time'; arguments = $arguments } } | ConvertTo-Json -Depth 4
$reply = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8000/mcp' -Headers $headers -ContentType 'application/json' -Body $body
$reply.error
Remove-Variable headers
```

Kết quả mong đợi là mã `-32602`. Chỉ lệnh đi đến bridge mới có dòng `[COMMAND]` ở A. Có thể truy vấn `commandId` qua mTLS theo mục 2.3 để đối chiếu với SUMO.

## Giai đoạn 3.2 — Nhật ký bảo mật

Gateway sinh một UUID riêng cho mỗi yêu cầu HTTP, kể cả yêu cầu thiếu token. Client HTTP có thể đọc UUID ở header phản hồi `X-Request-ID`. Mỗi dòng trong `local-runs/audit/gateway.jsonl` là một đối tượng JSON với `timestamp` UTC, `requestId`, `layer` và `elapsedMs` tính từ lúc Gateway nhận yêu cầu. Các lớp kiểm tra ghi `decision` là `ALLOW` hoặc `BLOCK`. Khi từ chối, bản ghi có `reason` và mã HTTP hoặc JSON-RPC nếu có.

Sau khi xác thực thành công, `subject` chứa SHA-256 của claim `sub` với tiền tố `sha256:`, còn `role` lấy từ danh tính đã kiểm tra. Gateway chỉ ghi tên phương thức và Tool đã nhận diện. `arguments` chỉ xuất hiện sau khi qua schema, gồm `junction_id` và, với lệnh điều khiển, `extra_seconds`. JWT, header, body, metadata và thông báo tự do từ Orion không được đưa vào JSONL.

Sau khi lệnh qua ABAC và còn hạn mức, Gateway đăng ký nonce cùng `commandId`, ghi quyết định `replay_protection / ALLOW` và đồng bộ file audit xuống đĩa trước khi gọi handler. Nếu bước ghi audit bắt buộc lỗi, client nhận `-32005`, nonce đã được giữ và Orion chưa nhận lệnh. Sau khi handler trả về, bản ghi lớp `tool` dùng cùng ID và ghi `outcome`. Chỉ `APPLIED` xác nhận SUMO đã áp dụng. `REJECTED` hoặc `FAILED` là kết quả bridge báo về. `NOT_SUBMITTED` nghĩa là handler dừng trước khi gửi lệnh, chẳng hạn khi mô phỏng đã dừng. Với `PENDING` hoặc `UNKNOWN`, tra cứu Orion theo ID trước khi quyết định gửi yêu cầu mới.

**Quan sát demo từ ba PowerShell**, cùng mở ở thư mục project.

1. Ở A, khởi động Compose và bridge theo mục *Chạy trên Windows*. Dùng `--delay 1` để dễ quan sát đèn xanh.
2. Ở B, thực hiện khối lệnh cấp token và khởi động Gateway ở mục *Chạy Gateway và quan sát RBAC/ABAC*. Giữ nguyên phiên B và chạy từng lệnh dưới đây. Lệnh cuối nên chạy khi pha xanh còn ít nhất 10 giây.

```powershell
$env:MCP_TOKEN = $viewer
& $py mcp_client_demo.py status
& $py mcp_client_demo.py extend 10
$env:MCP_TOKEN = $limited
& $py mcp_client_demo.py extend 15
$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py extend 10
```

3. Ở C, sau yêu cầu đầu tiên, xem quyết định và kết quả gần nhất. Viewer bị chặn ở `rbac`, operator vượt trần số giây bị chặn ở `abac`. Một lệnh thực thi thành công có `replay_protection / ALLOW` rồi `tool / APPLIED` với cùng `commandId`.

```powershell
$dir = '.\local-runs\audit'
Get-ChildItem $dir -Filter 'gateway.jsonl*'
Get-Content "$dir\gateway.jsonl" -Tail 16 | ForEach-Object { $_ | ConvertFrom-Json } |
    Format-Table timestamp,layer,role,tool,decision,outcome,code,elapsedMs -AutoSize
```

Để đối chiếu một lệnh cụ thể, ở C nhập `commandId` từ kết quả client tại B. Lệnh sau tìm cả các file đã xoay vòng, lấy toàn bộ chuỗi sự kiện của yêu cầu rồi đọc entity Orion qua mTLS bằng danh tính gateway.

```powershell
$commandId = Read-Host 'Nhap commandId tu MCP Client'
$rows = Get-ChildItem $dir -Filter 'gateway.jsonl*' | Get-Content | ForEach-Object { $_ | ConvertFrom-Json }
$requestId = ($rows | Where-Object commandId -eq $commandId | Select-Object -First 1).requestId
if ($requestId) { $rows | Where-Object requestId -eq $requestId | Sort-Object elapsedMs | Format-List }
.\.venv\Scripts\python.exe -c "import sys; from fiware_api import Orion,values; d=values(Orion().get(sys.argv[1])); print({k:d.get(k) for k in ('id','commandStatus','beforeRemainingSeconds','afterRemainingSeconds','executedAtSimSecond')})" $commandId
```

Nhật ký dành cho một tiến trình Gateway, giữ file hiện tại và tối đa bốn file cũ (`.1` mới nhất), mỗi file 2 MiB, mỗi bản ghi tối đa 1 KiB. Git bỏ qua cả thư mục. Nếu ghi kết quả sau thực thi thất bại, Gateway báo lỗi ghi kèm `requestId` ở terminal và vẫn trả kết quả thực tế cho client. Khi thiếu bản ghi cuối, có thể lấy `commandId` ở bản ghi trước điều khiển để tra Orion. Nếu ghi bị ngắt giữa dòng, Gateway từ chối nối vào dòng dở. Quản trị viên có thể dừng Gateway, lưu nguyên file để đối chiếu, khắc phục dung lượng hoặc quyền ghi rồi khởi động với file hiện hành mới.

File cục bộ phụ thuộc quyền truy cập Windows. Người có quyền ghi có thể sửa hoặc xóa lịch sử. Các lần truy cập Orion trực tiếp bằng chứng thư dịch vụ nằm ngoài nhật ký Gateway.

## Giai đoạn 3.3 — Giới hạn tần suất gọi Tool

Trong cửa sổ trượt 60 giây thực, mỗi cặp `iss` và `sub` đã xác thực được **60 lượt đọc** dùng chung cho hai Tool trạng thái và **3 lượt điều khiển**. Mọi danh tính cùng chia sẻ **6 lượt điều khiển J1**. Đây là cấu hình thử nghiệm của đồ án. Việc đổi token hoặc mở kết nối mới vẫn dùng cùng hạn mức của danh tính. Các yêu cầu khởi tạo, thông báo giao thức và khám phá Tool không tiêu lượt.

Gateway dùng đồng hồ monotonic. Trong cùng một khóa, limiter bỏ các lượt đã đủ tuổi cửa sổ, kiểm tra tất cả trần liên quan rồi mới ghi nhận lượt mới. Yêu cầu bị chặn ở bất kỳ trần nào đều chưa vào handler. Một lượt đã qua limiter vẫn được tính nếu bước ghi audit bắt buộc lỗi, bridge từ chối lệnh hoặc kết quả thực thi chưa rõ. Dữ liệu lưu trong RAM của **một tiến trình**, được đặt lại khi khởi động và độc lập giữa các worker. Để giới hạn bộ nhớ, Gateway giữ tối đa 16.384 lượt còn hiệu lực. Khi đầy, yêu cầu mới chờ tới khi có chỗ.

Quản trị viên có thể đặt các biến sau trong PowerShell B **trước khi khởi động Gateway**. Nếu bỏ qua, Gateway dùng các giá trị mặc định dưới đây. Ba hạn mức nhận số nguyên từ 1 đến 16.384, cửa sổ từ 1 đến 86.400 giây. Cấu hình sai làm Gateway dừng khi khởi động.

```powershell
$env:MCP_RATE_READ_LIMIT = '60'
$env:MCP_RATE_CONTROL_LIMIT = '3'
$env:MCP_RATE_JUNCTION_LIMIT = '6'
$env:MCP_RATE_WINDOW_SECONDS = '60'
```

**Thử vượt trần điều khiển.** Ở A chạy bridge với `--fiware` theo mục *Chạy trên Windows*. Ở B dùng khối cấp token và khởi động Gateway ở trên. Với cửa sổ mới và cấu hình mặc định, gửi bốn yêu cầu liên tiếp trong 60 giây.

```powershell
$env:MCP_TOKEN = $operator
1..4 | ForEach-Object { & $py mcp_client_demo.py extend 10 }
```

Ba lượt đầu qua limiter; xem `status` do bridge trả về. Lượt thứ tư hiện `BLOCK (RATE_LIMIT)`, lý do `control_per_identity` và `retryAfterSeconds`. Đây là lỗi JSON-RPC `-32006` qua Streamable HTTP. Thời gian chờ được làm tròn lên, tính đến lúc mọi trần liên quan có thể còn chỗ nếu không có thêm yêu cầu. CLI kết thúc lượt gọi ngay khi nhận lỗi. Để xem bản ghi tương ứng ở C:

```powershell
Get-Content .\local-runs\audit\gateway.jsonl -Tail 80 | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.layer -eq 'rate_limit' -and $_.decision -eq 'BLOCK' } |
    Select-Object -Last 1 requestId,tool,reason,code,retryAfterSeconds
```

Bản ghi bị chặn có `requestId` và chưa có `commandId`. Với lệnh được nhận, có thể dùng `commandId` để đối chiếu trạng thái trong Orion theo mục 3.2.

## Giai đoạn 3.4 — Chống phát lại lệnh điều khiển

Mỗi lần gọi `extend 10` là một hành động mới. CLI tạo một UUID v4 ngẫu nhiên dạng chuẩn (36 ký tự, chữ thường, có dấu gạch ngang) và một Unix timestamp UTC tính theo giây. Gateway kiểm tra kiểu JSON và chấp nhận timestamp từ `now - 120` đến `now + 5`, gồm hai đầu mút theo giây. Client tùy chỉnh phải cung cấp cả hai trường. Khi gửi lại cùng hành động, dùng nguyên nonce và timestamp đã tạo. Hai Tool đọc giữ schema cũ.

Sau Rate Limiting, Gateway dùng giao dịch SQLite `BEGIN IMMEDIATE` để kiểm tra và ghi khóa duy nhất gồm issuer, mã băm subject đã xác thực và nonce. Gateway giữ nonce và ID dự kiến của lệnh trước khi ghi audit cho phép điều khiển. Yêu cầu trùng nhận `-32007` cùng `commandId` gốc để tra cứu. Việc đổi số giây, timestamp hoặc cấp lại JWT cho cùng danh tính vẫn dùng khóa cũ. Yêu cầu vượt hạn mức nhận `-32006` trước bước kiểm tra trùng. Sai schema hoặc timestamp quá hạn nhận `-32602` ngay ở validation.

File `local-runs/replay.sqlite3` được Git bỏ qua và được dùng lại sau khi khởi động Gateway. Mỗi lượt đăng ký dọn các mục đã hết 300 giây kể từ khi tiếp nhận. Kho giữ tối đa 8.192 mục và giới hạn file dữ liệu chính ở 8 MiB. SQLite cần thêm dung lượng tạm cho journal giao dịch. Khi kho đầy, hỏng hoặc không ghi an toàn được, Gateway chặn điều khiển với `-32008` trước Orion. Các Tool đọc vẫn hoạt động. Lỗi ghi audit, lỗi handler hoặc kết quả chưa rõ đều giữ nguyên nonce đã đăng ký.

**Demo trên Windows.** Ở PowerShell A chạy Compose và bridge theo mục *Chạy trên Windows*. Ở B cấp token và khởi động Gateway như mục *Chạy Gateway và quan sát RBAC/ABAC*. Dùng phiên mô phỏng mới, operator còn ít nhất hai lượt trong cửa sổ hiện tại và đợi pha xanh còn trên 10 giây. Chạy ở B:

```powershell
$env:MCP_TOKEN = $operator
& $py mcp_client_demo.py replay-demo 10
```

CLI in kết quả lần đầu. Chỉ khi nhận `APPLIED`, chế độ demo mới gửi có chủ đích cùng bộ tham số lần thứ hai. Kết quả mong đợi là `BLOCK (REPLAY)` kèm cùng `commandId`. Ở A chỉ có một dòng `[COMMAND]` cho ID đó. Với `PENDING`, `UNKNOWN` hoặc mất phản hồi, tra `commandId` trong Orion và audit trước khi quyết định hành động mới.

Để xem các lệnh của riêng phiên này, ở PowerShell C từ thư mục project chạy đoạn sau trước và sau demo. Với phiên mới, danh sách ban đầu rỗng và kết thúc có một entity `APPLIED`.

```powershell
.\.venv\Scripts\python.exe -c "from fiware_api import Orion,TRAFFIC_ID,COMMAND_TYPE,values; o=Orion(); run=values(o.get(TRAFFIC_ID))['runId']; r=o.session.get(o.base+'/v2/entities',params={'type':COMMAND_TYPE,'q':'runId=='+run,'limit':50},timeout=3); r.raise_for_status(); print(run, [(v['id'],values(v)['commandStatus']) for v in r.json()])"
Get-Content .\local-runs\audit\gateway.jsonl -Tail 40 | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.layer -eq 'replay_protection' } |
    Select-Object requestId,decision,reason,code,commandId,originalCommandId | Format-List
```

**Giới hạn.** Cơ chế này nhận diện lệnh phát lại trong thời gian lưu nonce. Người có JWT bị đánh cắp vẫn có thể tạo hành động mới trong phạm vi được cấp. Nonce và timestamp không thay thế chữ ký bảo vệ nội dung request. Kho cần đồng hồ máy chủ đáng tin cậy và quyền Windows bảo vệ file SQLite. Mất hoặc khôi phục file từ bản cũ có thể làm mất dấu nonce. Giao dịch SQLite và việc điều khiển qua Orion/TraCI là hai bước riêng. Nếu Gateway dừng giữa chúng, nonce có thể đã được giữ dù lệnh chưa đến SUMO. Hệ thống không bảo đảm exactly-once khi có sự cố.

## Kiểm thử và tiến độ

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Suite kiểm thử logic mô phỏng, đồng hồ và các chính sách Gateway. Test Gateway gửi HTTP qua socket loopback và dùng Orion giả lập để kiểm tra yêu cầu bị từ chối trước khi tạo client Orion. Các test truyền tải mTLS dùng proxy và Orion thật. Demo đầy đủ dùng thêm bridge và SUMO GUI. Đối chiếu `APPLIED` cùng số giây trước/sau khi trình diễn.

Để bật cả kiểm thử proxy thật, giữ Compose đang chạy và chạy từ tài khoản có chứng thư dịch vụ:

```powershell
$env:TEST_ORION_MTLS = '1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Remove-Item Env:TEST_ORION_MTLS
```

Các test kiểm tra 1026 đóng, proxy từ chối client thiếu chứng thư, CA lạ và JWT đơn thuần, các ID lệnh bị chặn không tồn tại, hai danh tính hợp lệ truy cập được và Python từ chối chứng thư máy chủ khi CA không khớp.

## Thực nghiệm bảo mật và hiệu năng

Mở một PowerShell tại thư mục project. Dùng môi trường đã cài theo mục *Chạy trên Windows*. Để đo với Orion giả lập, chỉ cần chạy `.\.venv\Scripts\python.exe evaluate_security.py`. Để đo cả hai môi trường, đợi phiên mô phỏng đang dùng kết thúc rồi chạy các lệnh sau. Tài khoản này cần có quyền đọc chứng thư Gateway và bridge.

```powershell
$py = '.\.venv\Scripts\python.exe'
docker compose -p sumo-junction-starter up -d --wait
$env:TEST_ORION_MTLS = '1'
& $py -m unittest discover -s tests -v
& $py evaluate_security.py --live
```

Script tự cấp JWT thử nghiệm bằng khóa ngẫu nhiên trong bộ nhớ và mở Gateway tại cổng loopback riêng. Với `--live`, nó khởi chạy một bridge và SUMO headless với seed 42, 150 bước và delay 0,25 giây. Script đếm các entity `TrafficLightCommand` của `runId` mới qua mTLS. Các lệnh của phiên này được giữ trong Orion. Mỗi nhóm kịch bản và benchmark có Gateway, hạn mức, audit và SQLite riêng. Trong kịch bản khởi động lại, hai Gateway liên tiếp dùng cùng kho nonce và khóa xác thực. Ở chế độ thật chúng chạy trong hai tiến trình Windows riêng.

Đường dẫn sau chữ `Results:` là thư mục của lượt chạy. Đọc kết quả mới nhất bằng PowerShell:

```powershell
$run = (Get-ChildItem .\local-runs\evaluation -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
Import-Csv "$run\cases.csv" | Format-Table mode,id,expected,actual,layer,code,commands,outcome,passed
$s = Get-Content "$run\summary.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$s.matrix | ConvertTo-Json -Depth 4
$s.latency | Format-Table mode,metric,field,n,mean_ms,median_ms,p95_ms,min_ms,max_ms
$s.paired_read_overhead
```

- **Thiết kế.** `plan.json` ghi nhãn hợp lệ/vi phạm, lớp, mã lỗi và số lệnh dự kiến trước khi gửi yêu cầu đầu tiên. `cases.csv` ghi phản hồi, quyết định, thời gian, số lệnh trước/sau và ID đối chiếu. Với lệnh được phép, script kiểm tra cùng một `commandId` trong phản hồi, audit và Orion, cùng mức tăng thực tế 10 giây. Kết quả từ Orion giả lập được đánh dấu `mock`.
- **Ma trận.** Mẫu dương là yêu cầu vi phạm chính sách. TP là vi phạm bị chặn, FN là vi phạm được tiếp nhận, FP là yêu cầu hợp lệ bị chặn và TN là yêu cầu hợp lệ được tiếp nhận. Tỷ lệ phát hiện dùng số vi phạm có bằng chứng từ chối chia cho tổng vi phạm định trước. Tỷ lệ ngăn chặn là TP / tổng vi phạm, chặn nhầm là FP / tổng hợp lệ. Ca thiếu bằng chứng hoặc chưa chạy được báo riêng. Hãy kiểm tra `completed`, `scenarios_passed`, `expected_cases` và `failed_samples` trước khi trích số liệu.
- **Độ trễ.** `samples.csv` giữ cả warm-up, lỗi và mã đối chiếu. Đo tuần tự 4 lượt làm nóng + 30 lượt đọc; điều khiển thật dùng 1 + 5 lượt, luân phiên hai operator trong trần J1 mặc định. Chờ pha xanh trước khi bắt đầu đồng hồ. Thời gian đến `APPLIED` tính từ lúc client gửi đến lúc nhận phản hồi, gồm thời gian chờ bridge và Gateway đọc trạng thái. `security_ms` là tổng hai khoảng đo bên trong Gateway: nhận diện danh tính và kiểm tra HTTP tới khi ghi audit chấp nhận (trừ chờ nhận body), rồi kiểm chính sách Tool tới trước handler. Đây là thời gian thực trôi qua, gồm I/O audit và SQLite khi áp dụng.
- **Baseline.** Hai nhánh ASGI cùng gọi Tool đọc, cùng MCP SDK, payload, Orion giả lập và client trong bộ nhớ. Thứ tự hai lần đo đảo sau mỗi cặp. Chênh lệch từng cặp dùng để tính overhead riêng cho phép đọc trong harness. Cả hai dùng xác thực Host của SDK. Chỉ Gateway có bảo mật mới được mở socket. p95 lấy theo thứ hạng gần trên; với 5 mẫu điều khiển, p95 bằng mẫu lớn nhất.
- **Ranh giới kết luận.** Nhật ký và SQLite phụ thuộc quyền truy cập file của Windows. Người đọc được khóa dịch vụ hoặc quản lý Docker nằm trong vùng tin cậy. Rate Limiting dùng khóa trong một tiến trình và bắt đầu lại khi Gateway khởi động lại. Replay dùng giao dịch SQLite trên đĩa. Nhiều lệnh mới có thể cộng dồn trên cùng pha xanh trong hạn mức. Nếu audit trước điều khiển hoặc SQLite lỗi, yêu cầu dừng trước Orion. Khi kết quả chưa rõ, tra `commandId` qua mTLS và audit trước khi quyết định gửi một hành động mới.
