# Tái lập POPS: phát hiện và chặn tấn công đầu độc cache DNS

Đồ án môn NT140. Cài đặt lại POPS trong bài báo *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (Afek, Berger, Bremler-Barr, USENIX Security 2025). Chạy thử trên PCAP tự sinh và chạy trực tiếp giữa các máy chủ BIND trong Docker.

> **Nhánh này là bản đầy đủ** để nhóm chạy demo (có `lab/`, Docker, `tools/`). Nhánh `main` là bản gọn chỉ gồm mã POPS, dữ liệu và test.

Nhãn: `[PAPER, §x]` lấy từ bài báo, `[NHÓM ĐO]` nhóm tự đo, `[GIẢ ĐỊNH]` nhóm tự quyết khi bài báo không nói rõ.

## 1. POPS làm gì

Resolver chỉ nhận response đúng IP nguồn, cổng nguồn và TXID. Kẻ tấn công off-path giả IP của authoritative và gửi thật nhiều response giả để đoán cổng/TXID; trúng một gói là cache bị đầu độc [PAPER, §2.1].

POPS đứng trước resolver, xét từng response DNS qua UDP:

| Luật | Chống | Cách làm [PAPER, §4.1, App. B] |
|---|---|---|
| R1 tần suất | S: đoán cổng/TXID hàng loạt | Đếm response theo tên miền bằng Count-Min Sketch, cửa sổ 1 giây; từ gói thứ τ+1 = 6 thì khớp. 5 gói giả đầu luôn lọt |
| R2 phân mảnh | SFrag/BFrag: mảnh sau giả cùng IPID | Mảnh đầu (offset 0, MF=1) bị cắt; mảnh sau (offset > 0) bị hủy |
| R3 phạm vi | SOoB: chèn bản ghi tên miền khác | Answer/Additional phải kết thúc bằng tên được hỏi; Authority: tên được hỏi phải kết thúc bằng tên NS |

Có luật khớp thì POPS **cắt gói**: đặt TC=1, xóa Answer/Authority/Additional, giữ Question [PAPER, §4.2]. Resolver thấy TC=1 sẽ hỏi lại qua TCP, kẻ tấn công off-path không giả được TCP. Vì vậy chặn nhầm chỉ làm chậm, không mất đáp án.

## 2. Cấu trúc

```text
src/pops/   cms.py, rule1-3.py, mitigation.py (gói TC=1), pipeline.py (chạy trên PCAP), live.py (chạy trong lab)
tests/      pytest
data/       k1.pcap … k5.pcap và nhãn labels_k*.csv
lab/        lab Docker: compose, nftables, cấu hình BIND, demo.py
tools/      gen_pcap.py (sinh data/), check_results.py, show_pkt.py
config.yaml tau = 5, window = 1.0, cms_d = 5, cms_w = 200, seed = 42
```

## 3. Chạy trên PCAP

Cần Python 3.11 trở lên. Chạy bằng PowerShell ở thư mục gốc repo.

```powershell
pip install -r requirements.txt
pytest -q
$env:PYTHONPATH = "src"
foreach ($k in 1..5) { python -m pops.pipeline data/k$k.pcap --config config.yaml --labels data/labels_k$k.csv }
```

Mỗi kịch bản in một dòng tóm tắt (khớp bảng mục 4) và ghi vào `results/`: `k*_verdicts.csv` (quyết định từng gói), `k*_out.pcap` (gói ra khỏi POPS), `k*_metrics.csv`.

**Xem gói thật bằng tcpdump** (cần đã dựng ảnh lab ở mục 5). File vào là `data/k1.pcap`, file ra là `results/k1_out.pcap`:

```powershell
docker run --rm --network none -v "${PWD}:/r:ro" pops-lab tcpdump -n -v -r /r/data/k1.pcap -c 8
docker run --rm --network none -v "${PWD}:/r:ro" pops-lab tcpdump -n -v -r /r/results/k1_out.pcap -c 8
```

Sáu gói đầu (0–5) giống hệt nhau ở hai file. Gói 6 và 7 là response thứ 6, 7 cho `www.example.com`: ở file ra có dấu `|` (TC=1) và `0/0/0`. Cũng mở được hai file bằng Wireshark.

| Kịch bản | Nội dung | Luật |
|---|---|---|
| K1 | 300 gói giả cho `www.example.com` trong 0,5 giây, xen 50 gói hợp lệ | R1 |
| K2 | 20 gói hợp lệ cho cùng tên `popular.example.com` trong 1 giây | R1 chặn nhầm |
| K3 | 20 gói thường, 20 gói lớn bị phân mảnh, 20 mảnh sau đứng riêng (tấn công) | R2 |
| K4 | Mảnh giả cùng IPID, đến trước hoặc chen giữa mảnh thật | R2 |
| K5 | 30 gói hợp lệ, 10 gói chèn `bank.com`, 10 gói glue `ns1.example.com`, 5 gói `evilexample.com` | R3 |

## 4. Kết quả [NHÓM ĐO]

| | Gói | Chuyển tiếp | Cắt | Hủy | Chặn nhầm | Phát hiện | Gói tấn công lọt |
|---|---|---|---|---|---|---|---|
| K1 | 350 | 55 | 295 | 0 | 0 | 0,9833 | 5 |
| K2 | 50 | 35 | 15 | 0 | 0,30 | – | – |
| K3 | 100 | 20 | 20 | 60 | 0,75 | 1,0 | 0 |
| K4 | 120 | 0 | 30 | 90 | 1,0 | 1,0 | 0 |
| K5 | 55 | 35 | 20 | 0 | 0,25 | 0,6667 | 5 |

- **R1:** đúng 5 gói giả lọt (bằng τ) như bài báo. Tên phổ biến hợp lệ cũng bị cắt (K2).
- **R2:** không mảnh giả nào lọt, nhưng mọi gói lớn hợp lệ cũng phải hỏi lại qua TCP.
- **R3:** glue hợp lệ bị chặn nhầm; `evilexample.com` lọt vì chuỗi này kết thúc bằng `example.com`.

## 5. Demo trực tiếp trong Docker

```text
client 172.30.1.10 → resolver 172.30.1.53 ── mạng A ── POPS (.1.2 | .2.2) ── mạng B ── auth 172.30.2.53 (lab.test)
                                                                                  └─ auth-child 172.30.2.54 (child.lab.test)
```

Hai mạng nội bộ, không ra Internet, chỉ nối qua POPS. nftables đưa UDP chiều auth → resolver vào NFQUEUE cho POPS; TCP đi thẳng. Demo chỉ dùng truy vấn DNS bình thường, không gửi gói giả.

**Dựng lab** (cần Docker Desktop; lần đầu phải tải gói, có thể hơn 10 phút trên mạng chậm):

```powershell
docker compose -f lab/compose.yml up -d --build --wait
```

**Mở 4 cửa sổ PowerShell** ở thư mục repo:

```powershell
# Cửa sổ 1: gói trước và sau POPS
docker compose -f lab/compose.yml exec pops tcpdump -n -l -v -i any "udp and src net 172.30.2.0/24"
```
```powershell
# Cửa sổ 2: quyết định của POPS cho từng gói
docker compose -f lab/compose.yml logs -f pops
```
```powershell
# Cửa sổ 3: truy vấn auth nhận được; cờ có chữ T là qua TCP
docker compose -f lab/compose.yml exec auth sh -c "tail -f /lab/auth-queries.log | grep --line-buffered -v version.bind"
```
```powershell
# Cửa sổ 4: đóng vai client
docker compose -f lab/compose.yml run --rm demo bash
```

**Trong cửa sổ 4**, trước mỗi cảnh xóa cache resolver:

```bash
rndc -k /run/rndc/rndc.key -s 172.30.1.53 flush
```

| Cảnh | Lệnh trong cửa sổ 4 | Điều cần thấy |
|---|---|---|
| 1. Bình thường | `dig @172.30.1.53 www.lab.test` | Gói vào và ra giống hệt; POPS ghi `FORWARD` |
| 2. R2 | `dig @172.30.1.53 big.lab.test TXT +bufsize=4096` | Vào 2 mảnh (1500 và 639 byte), ra 1 gói 58 byte có dấu `\|`; auth nhận thêm truy vấn TCP; dig nhận đủ đáp án |
| 3. R1 | `for i in 1 2 3 4 5 6; do dig @172.30.1.53 r1.lab.test +short; done` | 5 lần đầu `FORWARD`, lần 6 `TRUNCATE`; auth nhận 6 UDP và 1 TCP |
| 4. R3 chặn nhầm | `dig @172.30.1.53 www.child.lab.test` | Gói ủy quyền có glue bị cắt còn 64 byte; client vẫn nhận 203.0.113.30 |

Cảnh 2 phải có `+bufsize=4096`, nếu không chính resolver đặt TC khi trả lời client. Cảnh 3 đợi khoảng 2 giây sau lệnh xóa cache để R1 đếm lại từ đầu.

**Đọc tcpdump ở cửa sổ 1:**
- `eth1 In` là gói **trước** POPS, `eth0 Out` là gói **sau** POPS.
- `flags [+]` là cờ MF (còn mảnh phía sau); `offset 1480` là mảnh sau.
- Dấu `|` sau TXID là TC=1; `1/0/1` là số bản ghi Answer/Authority/Additional, `0/0/0` là đã bị xóa.
- `bad udp cksum` ở gói vào là do card mạng ảo để checksum tính sau, không phải lỗi.

Ví dụ cảnh 2 [NHÓM ĐO]:

```text
eth1  In  IP (id 32180, offset 0,    flags [+],    length 1500) 172.30.2.53.53 > 172.30.1.53.38858: 63238*- q: TXT? big.lab.test. 1/0/1 ...
eth1  In  IP (id 32180, offset 1480, flags [none], length 639)  172.30.2.53 > 172.30.1.53: ip-proto-17
eth0  Out IP (id 32180, offset 0,    flags [none], length 58)   172.30.2.53.53 > 172.30.1.53.38858: 63238*-| q: TXT? big.lab.test. 0/0/0
```

**Dọn lab:**

```powershell
docker compose -f lab/compose.yml down -v
```

Kiểm nhanh trước buổi demo: `docker compose --progress quiet -f lab/compose.yml run --rm demo` chạy cả 4 cảnh, in `Kết quả: 4/4 cảnh đạt`. Log và PCAP của lab nằm ở `results/lab/`.

**Lỗi thường gặp:** `unhealthy` thì xem `docker compose -f lab/compose.yml logs`; `Pool overlaps` là máy có mạng Docker khác trùng 172.30.1.0/24 hoặc 172.30.2.0/24; sửa mã hoặc zone thì `up` phải thêm `--build`.

## 6. Giả định và giới hạn

- R1 đếm theo tên miền như Alg. 2 [PAPER, App. B]; hết cửa sổ W thì xóa toàn bộ CMS `[GIẢ ĐỊNH]`.
- Thứ tự luật R2 → R1 → R3; bài báo không quy định `[GIẢ ĐỊNH]`.
- R3 bỏ qua bản ghi OPT (EDNS), nếu không mọi response có EDNS đều bị cắt `[GIẢ ĐỊNH]`.
- Dữ liệu tự sinh, quy mô nhỏ; bài báo thử với khoảng 6 triệu response thật [PAPER, §5].
- Lab chỉ có một resolver BIND 9.18.49, chỉ IPv4; phân mảnh có được nhờ nâng `edns-udp-size` lên 4096 [NHÓM ĐO].
- Không đo độ trễ hay thông lượng.
