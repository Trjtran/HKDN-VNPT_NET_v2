# HKDN VNPT NET – N4.2

## 1. Giới thiệu

Repository này lưu trữ mã nguồn và cấu hình phục vụ đề tài **Xây dựng hệ thống thu thập và phân tích cảnh báo từ Router, Switch và Firewall** (N4.2).

Ở trạng thái hiện tại, repository gồm hai thành phần chính:

- **Network Syslog Generator:** chương trình Python mô phỏng các sự kiện mạng, tạo Syslog theo định dạng thiết bị và gửi dữ liệu qua UDP.
- **ELK Stack:** Elasticsearch, Logstash và Kibana được triển khai bằng Docker Compose để tiếp nhận, phân tích, lưu trữ và tìm kiếm Syslog.

> Lưu ý: Alert Engine, chức năng tương quan Alarm, PostgreSQL và giao diện giám sát cảnh báo là các hạng mục phát triển tiếp theo; chưa được mô tả là thành phần đã hoàn thiện trong repository hiện tại.

## 2. Kiến trúc hiện tại

Luồng dữ liệu đang được triển khai:

```text
Python Syslog Generator
        |
        | Syslog over UDP (port 5514)
        v
     Logstash
        |
        | Parse / normalize
        v
   Elasticsearch
        |
        | Search / query
        v
      Kibana
```

- Generator gửi Syslog đến `127.0.0.1:5514`.
- Logstash lắng nghe UDP trên cổng `5514`, phân tích metadata và nội dung log, sau đó chuyển dữ liệu đến Elasticsearch.
- Elasticsearch lưu dữ liệu theo nhóm thiết bị.
- Kibana kết nối Elasticsearch để tìm kiếm và phân tích dữ liệu.

## 3. Cấu trúc repository

```text
HKDN-VNPT_NET_v2/
└── N4.2/
    ├── docker-compose.yml
    ├── logstash/
    │   └── network.conf
    └── generator/
        └── hkdn_v2/
            ├── README.md
            ├── app/
            │   ├── config_loader.py
            │   ├── main.py
            │   ├── simulation_clock.py
            │   ├── syslog_formatter.py
            │   ├── syslog_generator.py
            │   └── syslog_sender.py
            ├── config/
            │   └── topology.json
            ├── kichban/
            │   ├── scenario_001_rt_sw1_link_down.py
            │   ├── scenario_002_rt_sw2_link_down.py
            │   ├── scenario_003_fw_rt_link_down.py
            │   ├── scenario_004_interface_flapping.py
            │   ├── scenario_005_bgp_neighbor.py
            │   ├── scenario_006_cpu_high.py
            │   ├── scenario_007_firewall_traffic_denied.py
            │   ├── scenario_008_device_reboot.py
            │   ├── scenario_009_bgp_malformed_update.py
            │   ├── scenario_019_admin_login_failed.py
            │   ├── scenario_020_admin_config_changed.py
            │   ├── scenario_024_firewall_traffic_allowed.py
            │   ├── scenario_025_ssh_brute_force.py
            │   └── scenario_manager.py
            ├── simulation/
            │   └── random_simulator.py
            └── test/
                └── udp_receiver.py
```

## 4. Thiết bị mô phỏng

Topology được khai báo trong `N4.2/generator/hkdn_v2/config/topology.json`.

| ID | Thiết bị | Hệ điều hành | Địa chỉ IP mô phỏng |
|---|---|---|---|
| RT | Cisco ASR 9000 | IOS XR | 192.0.2.1 |
| SW1 | Cisco Catalyst 9300 | IOS XE | 192.0.2.11 |
| SW2 | Cisco Catalyst 9300 | IOS XE | 192.0.2.12 |
| FW | Fortinet FortiGate | FortiOS | 192.0.2.254 |

Các kết nối trong topology:

| Kết nối | Cổng hai đầu |
|---|---|
| FW – RT | FW `port1` ↔ RT `TenGigE0/0/0/0` |
| RT – SW1 | RT `TenGigE0/0/0/1` ↔ SW1 `TenGigabitEthernet1/1/1` |
| RT – SW2 | RT `TenGigE0/0/0/2` ↔ SW2 `TenGigabitEthernet1/1/1` |

Các địa chỉ thuộc dải dành cho tài liệu và mô phỏng (TEST-NET-1), không đại diện cho địa chỉ thiết bị đang hoạt động trên mạng sản xuất.

## 5. Các kịch bản mô phỏng

Chương trình hiện đăng ký 13 kịch bản:

| Mã | Nội dung |
|---|---|
| SC-001 | Router – Switch 1 mất kết nối |
| SC-002 | Router – Switch 2 mất kết nối |
| SC-003 | Firewall – Router mất kết nối |
| SC-004 | Interface Flapping trên Router |
| SC-005 | BGP Neighbor Down / Up |
| SC-006 | CPU High trên Switch 1 |
| SC-007 | Firewall Traffic Denied |
| SC-008 | Router Device Reboot |
| SC-009 | BGP Malformed UPDATE |
| SC-019 | FortiGate Admin Login Failed |
| SC-020 | FortiGate Admin Configuration Changed |
| SC-024 | FortiGate Traffic Allowed |
| SC-025 | SSH Brute Force trên Switch 1 |

Việc một kịch bản được đăng ký trong chương trình không đồng nghĩa tất cả kịch bản đã được kiểm thử tích hợp end-to-end. Kết quả kiểm thử cần được ghi nhận riêng.

## 6. Yêu cầu môi trường

### 6.1. ELK Stack

- Docker Engine và Docker Compose.
- Docker Compose sử dụng file `N4.2/docker-compose.yml`.
- Các image Elasticsearch, Logstash và Kibana đang được khai báo ở phiên bản `9.5.6`.

### 6.2. Syslog Generator

- Python 3.
- Hệ điều hành có thể chạy Python và hỗ trợ UDP socket.
- Không cần cài thư viện bên ngoài theo các import hiện có trong chương trình; sử dụng các module thuộc Python Standard Library.

## 7. Hướng dẫn triển khai ELK Stack

Mở terminal tại thư mục gốc repository, sau đó chuyển vào thư mục N4.2:

```bash
cd N4.2
```

Khởi chạy các dịch vụ:

```bash
docker compose up -d
```

Kiểm tra trạng thái container:

```bash
docker compose ps
```

Theo dõi log Logstash:

```bash
docker compose logs -f logstash
```

Kiểm tra Elasticsearch:

```bash
curl http://localhost:9200
```

Sau khi các dịch vụ khởi động, truy cập:

- Elasticsearch: http://localhost:9200
- Kibana: http://localhost:5601

Dừng các dịch vụ:

```bash
docker compose down
```

Dữ liệu Elasticsearch được lưu trong Docker named volume `es_data`. Lệnh `docker compose down` không xóa named volume này. Chỉ sử dụng lệnh sau nếu chủ động muốn xóa cả dữ liệu đã lưu:

```bash
docker compose down -v
```

## 8. Hướng dẫn chạy Syslog Generator

Mở terminal thứ hai tại thư mục gốc repository:

```bash
cd N4.2/generator/hkdn_v2
```

Chạy chương trình:

```bash
python app/main.py
```

Chương trình hiển thị menu gồm:

1. Chạy một kịch bản riêng lẻ.
2. Chạy mô phỏng ngẫu nhiên.
0. Thoát chương trình.

Ở chế độ mô phỏng ngẫu nhiên:

- Các kịch bản được xáo trộn thứ tự theo từng vòng.
- Các kịch bản chạy tuần tự, không chạy chồng lấn.
- Khoảng nghỉ giữa hai kịch bản là 1–6 giờ mô phỏng.
- Tốc độ mô phỏng được cấu hình là 1 giây thực tế tương ứng 10 phút mô phỏng.
- Nhấn `Ctrl+C` để dừng.

Generator hiện gửi Syslog đến `127.0.0.1:5514/UDP`. Vì vậy, khi chạy Generator trên máy khác với máy chạy ELK, cần điều chỉnh địa chỉ đích trong `app/main.py` và bảo đảm cổng UDP 5514 có thể truy cập được.

## 9. Kiểm tra dữ liệu trên Kibana

Sau khi chạy Generator và Logstash:

1. Mở Kibana tại http://localhost:5601.
2. Kiểm tra Elasticsearch đã có các index tương ứng.
3. Tạo Data View phù hợp với các mẫu index:
   - `network-router-*`
   - `network-switch-*`
   - `network-firewall-*`
4. Mở Discover để tìm kiếm và kiểm tra các trường dữ liệu đã được Logstash phân tích.

Logstash hiện cấu hình output vào ba nhóm index theo loại thiết bị: Router, Switch và Firewall.

## 10. Kiểm thử UDP độc lập

Repository có script kiểm thử UDP tại:

`N4.2/generator/hkdn_v2/test/udp_receiver.py`

Có thể sử dụng script này để kiểm tra việc nhận gói UDP độc lập với ELK. Khi kiểm thử, cần bảo đảm địa chỉ và cổng lắng nghe khớp với cấu hình gửi của Generator.

## 11. Hạn chế và công việc tiếp theo

Các hạng mục dự kiến phát triển tiếp:

- Xây dựng Alert Engine để phân tích các log đã thu thập.
- Xây dựng quy tắc nhận diện và tương quan các sự kiện liên quan.
- Quản lý vòng đời Alarm theo định hướng TMF642.
- Lưu trữ kết quả Alarm đã xử lý trong PostgreSQL.
- Xây dựng giao diện giám sát, tìm kiếm và thống kê cảnh báo.
- Bổ sung kiểm thử tích hợp và đánh giá khả năng xử lý dữ liệu.

## 12. Lưu ý bảo mật và phạm vi sử dụng

Cấu hình Docker Compose hiện tại đặt `xpack.security.enabled=false` cho Elasticsearch và không cấu hình xác thực cho các dịch vụ. Đây là cấu hình phục vụ môi trường lab/mô phỏng, không nên đưa trực tiếp lên môi trường production hoặc mở các cổng dịch vụ ra Internet.

Không commit mật khẩu, token, private key, dữ liệu log nhạy cảm hoặc dữ liệu thực tế của hệ thống mạng. Trước khi triển khai ở môi trường khác, cần rà soát lại cấu hình mạng, bảo mật và tài nguyên máy chủ.
