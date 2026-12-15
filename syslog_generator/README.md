# VNPT N4.2 – Syslog Generator

Chương trình Python mô phỏng đồng thời bốn sự cố đã thống nhất:

1. **SC01 – Traffic Deny:** FortiGate.
2. **SC02 – Interface Flapping:** ASR 9000 và Catalyst 9300.
3. **SC03 – MAC Flapping:** Catalyst 9300.
4. **SC04 – Link Failure:** FortiGate ↔ ASR 9000.

Một `VirtualClock` điều phối toàn bộ timeline 20 phút; thời gian mô phỏng nhảy theo sự kiện, không chờ 20 phút thực tế. Đây là chương trình mô phỏng, không điều khiển thiết bị thật.

## Yêu cầu

- Python 3.10 trở lên.
- PyYAML (cài từ `requirements.txt`).

## Chạy trên Windows CMD

Mở CMD tại thư mục chứa README, sau đó chạy:

```cmd
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
py syslog_generator.py --dry-run
```

Các chế độ khác:

```cmd
py syslog_generator.py --output output\combined_syslog.log
py syslog_generator.py --output output\combined_syslog.log --append
py syslog_generator.py --udp --host 127.0.0.1 --port 5514
py -m unittest -v
```

`--dry-run` chỉ in ra console, kể cả khi đi kèm `--output` hoặc `--udp`. Mặc định ghi file sẽ ghi đè; `--append` dùng để nối thêm.

## Cấu hình và phạm vi

- `settings.yaml` là nguồn cấu hình cho start time, thời lượng, thiết bị, interface và Syslog facility. Thời lượng 20 phút và topology baseline được khóa để tránh vô tình thay đổi thiết kế đã thống nhất.
- Hai link được mô hình hóa: FortiGate–ASR và ASR–SW-ACC-01. Kết nối SW-ACC-02 chưa được xác nhận nên không tự tạo link cho thiết bị này.
- Output dùng envelope RFC 5424-style chung với APP-NAME `syslog-sim`; payload bên trong là mẫu theo vendor, không phải bản capture từ thiết bị. Facility mặc định `local7` là lựa chọn mô phỏng.
- SC01 đánh giá session theo policy mô phỏng; SC03 xử lý quan sát source MAC/VLAN ở ingress. Không mô phỏng đầy đủ dataplane, MAC aging, firmware threshold hoặc traffic thật.
- Thiết kế timeline, trạng thái và căn cứ xác minh vendor nằm ngay bên dưới.

## Kết quả nghiệm thu

Chạy `compileall`, toàn bộ unit/regression tests và `--dry-run`. Kết quả kiểm thử bản gộp được ghi bên dưới. Mục tiêu baseline là 24 event (SC01/SC02/SC03/SC04: 4/12/4/4), bảy interface được đăng ký và bốn incident RECOVERED tại T+20.

Việc test Python thành công không thay thế kiểm thử trên đúng model, line card, firmware và cấu hình thiết bị thật. Chưa có kiểm thử ELK end-to-end trong gói này.


## Thiết kế kịch bản tổng hợp

## Topology logic

- `FG-EDGE-01` (`port2`) ↔ `RTR-CORE-01` (`TenGigE0/0/0/0`).
- `RTR-CORE-01` (`TenGigE0/0/0/1`) ↔ `SW-ACC-01` (`TenGigabitEthernet1/1/1`).
- `SW-ACC-01`: `GigabitEthernet1/0/47` và `GigabitEthernet1/0/48` dùng cho quan sát MAC move.
- `SW-ACC-02` (`GigabitEthernet1/0/47`): chưa xác nhận kết nối vật lý, không đăng ký link.

Tên interface là baseline mô phỏng, chưa được xác minh trên chassis/line card cụ thể.

## Bốn sự cố

1. **SC01 – FortiGate Traffic Deny:** phát log theo từng session bị policy mô phỏng từ chối, không phải từng packet.
2. **SC02 – Interface Flapping:** link RT–SW1 đổi DOWN/UP theo lịch; chỉ phát log khi trạng thái thay đổi.
3. **SC03 – MAC Flapping:** một source MAC/VLAN được quan sát di chuyển giữa hai cổng trên SW1.
4. **SC04 – Link Failure:** link FW–RT chuyển DOWN rồi UP khi phục hồi; mỗi đầu link phát trạng thái của chính nó.

## Timeline (giây tính từ T0)

| Mốc | Sự kiện |
|---:|---|
| 60 | SC01 bắt đầu; hai session bị deny |
| 120 | SC02 bắt đầu; RT–SW1 DOWN |
| 150 | SC01 thêm một session bị deny |
| 180 | SC03 bắt đầu; MAC move đầu tiên |
| 240 | SC01 thêm một session; SC04 bắt đầu, FW–RT DOWN |
| 300 | SC02 UP |
| 420 | SC03 MAC move |
| 480 | SC02 DOWN |
| 540 | SC03 MAC move |
| 660 | SC02 UP |
| 780 | SC03 MAC move |
| 840 | SC02 DOWN |
| 1200 | Phục hồi và đóng cả bốn incident |

Baseline kết quả: 24 event, phân bổ SC01/SC02/SC03/SC04 là 4/12/4/4. Không dùng vòng lặp để bù log.

## Quy tắc mô phỏng

- Một `VirtualClock` dùng chung; `advance()` chỉ tăng Fake Time, không `sleep()`.
- SC01 chỉ deny tuple IP/port/protocol đã định nghĩa; session trùng không phát lại. Không suy diễn đường đi traffic vật lý hoặc thêm interface nguồn/đích chưa biết.
- SC02 và SC04 cập nhật đồng thời hai đầu link đã đăng ký. Interface không liên quan giữ UP. Không phát log line-protocol khi chưa mô hình hóa và xác minh điều kiện riêng.
- SC03 học MAC bình thường ở T0; chỉ một move sang cổng khác trong lúc incident ACTIVE mới tạo cảnh báo ứng dụng. Hai cổng phải UP. Không mô phỏng MAC aging, forwarding engine, firmware threshold hoặc broadcast storm.
- SC01 và SC03 chỉ đóng incident khi phục hồi; không tự tạo log phục hồi vendor. SC02/SC04 phát trạng thái UP trước khi incident đóng tại T+20.
- Sau trạng thái RECOVERED, `emit()` chặn log của incident đó.

## Ranh giới nhân quả

Không giả định SC03 tự gây CPUHOG, SC02 hoặc SC04. Không giả định lỗi một link làm hỏng link khác nếu chưa có căn cứ. SC01 là policy/session simulation độc lập, không khẳng định traffic vật lý vẫn đi qua topology khi một link đang DOWN.


## Hồ sơ xác minh Syslog Generator

## 1. Nguyên tắc phân loại

- **VERIFIED (thành phần):** tài liệu hãng xác nhận message ID, mnemonic, loại log hoặc severity được nêu; không có nghĩa toàn bộ dòng output là capture thật.
- **VERSION-DEPENDENT:** có ví dụ/tài liệu hãng nhưng model, release, line card hoặc cấu hình của nhóm chưa được chốt.
- **SIMULATED:** dữ liệu hoặc hành vi do Python tạo để dựng timeline.
- **UNVERIFIED:** chưa đủ tài liệu để kết luận.

Tất cả `SyslogEvent` đều mang `verification_status=SIMULATED`. Envelope `APP-NAME=syslog-sim` do ứng dụng tạo; không có dòng nào trong gói này được xem là capture nguyên bản từ thiết bị.

## 2. Ma trận xác minh

| Kịch bản | Căn cứ có thể xác nhận | Phần mô phỏng / chưa xác minh |
|---|---|---|
| SC01 – FortiGate Traffic Deny | FortiOS 7.4.8 xác nhận Message ID `3`, `LOG_ID_TRAFFIC_DENY`, Traffic/forward, Warning. Log ID 10 chữ số `0000000003` được cấu thành theo quy tắc type/subtype/message ID. | IP, session ID, policy ID/name và thời điểm do generator đặt. Chưa mô phỏng đầy đủ traffic path, srcintf/dstintf hoặc packet capture. |
| SC02 – ASR 9000 link flap | Cisco xác nhận mnemonic `%PKT_INFRA-LINK-3-UPDOWN` và có ví dụ interface vật lý chuyển UP/DOWN. | Chưa chốt chassis, line card, release IOS XR và interface thực tế; phần hostname/location/process header không phải capture. |
| SC02 – Catalyst 9300 link flap | Cisco IOS XE 17.x có ví dụ `%LINK-3-UPDOWN` trên `TenGigabitEthernet1/1/1` khi link chuyển UP/DOWN. | Interface được chọn là baseline mô phỏng; chưa xác minh trên switch vật lý của nhóm. |
| SC03 – Catalyst 9300 MAC Flapping | Cisco mô tả source MAC/VLAN được học trên một port; cùng MAC/VLAN xuất hiện từ port khác tạo `%SW_MATM-4-MACFLAP_NOTIF` và cập nhật port học. | Detector Python dùng các frame observation có lịch định trước; không mô phỏng frame rate, MAC aging, firmware threshold hoặc đầy đủ forwarding engine. |
| SC04 – FortiGate link failure | FortiOS 7.4.8 xác nhận ID `20090`, `LOG_ID_INTF_LINK_STA_CHG`, Event/system, Notice và schema có `intf`, `status`, `msg`. `0100020090` được cấu thành theo quy tắc 10 chữ số. | `status` và câu `msg` là template mô phỏng; chưa xác minh chuỗi nguyên văn, enum firmware hoặc điều kiện suppression trên model cụ thể. |
| SC04 – ASR 9000 link failure | Cùng căn cứ `%PKT_INFRA-LINK-3-UPDOWN` như SC02. | Chưa xác minh phần cứng, release và cấu hình logging thực tế. |

## 3. Quy tắc payload đang dùng

- **FortiGate SC01:** `type="traffic"`, `subtype="forward"`, `level="warning"`, `action="deny"`; các giá trị session/policy/IP là dữ liệu mô phỏng.
- **FortiGate SC04:** `type="event"`, `subtype="system"`, `level="notice"`, `intf`, `status`, `msg`; chỉ schema và ý nghĩa ID 20090 được xác nhận từ tài liệu 7.4.8.
- **IOS XR:** `%PKT_INFRA-LINK-3-UPDOWN` cho trạng thái physical link; không tự thêm line-protocol log.
- **IOS XE:** `%LINK-3-UPDOWN` cho physical link; `%SW_MATM-4-MACFLAP_NOTIF` cho MAC move.
- **PRI:** `facility × 8 + severity`. Facility `local7` (23) là cấu hình mặc định của generator, không phải khẳng định mặc định của các hãng.
- **Envelope:** RFC 5424-style do ứng dụng dựng: `<PRI>1 TIMESTAMP HOSTNAME syslog-sim - - - MSG`. Đây không phải wire-format capture của FortiGate/Cisco.

## 4. Giới hạn nghiệm thu

1. Chưa có model FortiGate cụ thể, chassis/line card ASR 9000 hoặc cấu hình port được xác nhận. Tên interface trong YAML là baseline mô phỏng, không phải xác nhận tương thích vật lý.
2. Timeline 20 phút và 24 event là lịch mô phỏng đã thống nhất, không phải cam kết firmware thật sẽ phát đúng số log ở đúng thời điểm.
3. Chưa chạy Logstash/Elasticsearch/Kibana/Grafana end-to-end. Cần kiểm tra parser và map event timestamp vào `@timestamp` trong môi trường tích hợp của nhóm.
4. Kiểm thử Python xác minh logic chương trình, không thay thế kiểm thử trên thiết bị thật.

## 5. Tài liệu tham chiếu chính

- Fortinet, *FortiOS 7.4.8 Log Reference*: https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/a4de4e5a-2f60-11f0-a9d0-d2b0d2e22f7d/FortiOS_7.4.8_Log_Reference.pdf
- Cisco, *Catalyst 9300 IOS XE 17.13 – Configuring Interface Characteristics*: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/int_hw/b_1713_int_and_hw_9300_cg/configuring_interface_characteristics.html
- Cisco, *ASR 9000 System Monitoring Command Reference*: https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/system_monitoring/command/reference/b-sysmon-cr-asr9k.pdf
- Cisco, *Understand Mac Flapping Notifications on Catalyst 9000 Switches*: https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223094-understand-mac-flapping-notifications.html
- IETF, *RFC 5424 – The Syslog Protocol*: https://www.rfc-editor.org/rfc/rfc5424

## Cấu trúc và kiểm thử bản bàn giao

- `syslog_generator.py`: toàn bộ mã chạy (clock, state, scheduler, scenarios, formatter, sender và CLI).
- `settings.yaml`: cấu hình hiện hành.
- `test_syslog_generator.py`: toàn bộ 26 bài kiểm thử trong một file.
- `requirements.txt`: PyYAML.
- `.gitignore`: loại trừ môi trường ảo và file sinh khi chạy.

Kiểm thử thực tế trong môi trường Python Linux: `python -m compileall -q syslog_generator.py test_syslog_generator.py` thành công; `python -m unittest -v` chạy 26 test, 0 lỗi (bao gồm UDP localhost và file); `python syslog_generator.py --dry-run` sinh 24 log. So sánh từng dòng Syslog với bản nguồn trước khi gộp: giống hoàn toàn. Chưa kiểm thử ELK end-to-end hoặc firmware thật. Event count là số sự kiện được ghi nhận trong mô hình, không phải xác nhận giao nhận UDP.
