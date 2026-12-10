# Tái lập POPS: phát hiện và chặn tấn công đầu độc cache DNS

Đồ án môn NT140. Repo cài đặt lại hệ thống POPS trong bài báo *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (Afek, Berger, Bremler-Barr, USENIX Security 2025), rồi chạy thử trên các file PCAP tự sinh để kiểm tra từng luật, và chạy trực tiếp giữa hai máy chủ BIND trong Docker (demo ở mục 10).

> **Nhánh này là bản đầy đủ** dùng cho nhóm chạy demo: có lab Docker (`lab/`, `Dockerfile`, `src/pops/live.py`) và các script phụ (`tools/`). Nhánh `main` là bản gọn chỉ gồm mã POPS, dữ liệu và test.

Nhãn trích dẫn trong file này: `[PAPER, §x]` lấy từ bài báo, `[NHÓM ĐO]` là số nhóm tự đo, `[GIẢ ĐỊNH]` là quyết định của nhóm khi bài báo không nói rõ.

## 1. Bài toán: đầu độc cache DNS

Khi máy khách hỏi `www.example.com`, resolver (máy chủ DNS của nhà mạng hoặc công ty) đi hỏi máy chủ có thẩm quyền của `example.com`, nhận câu trả lời rồi lưu vào cache. Resolver chỉ nhận gói trả lời nếu đúng IP nguồn, đúng **cổng nguồn** và đúng **TXID** (mã giao dịch 16 bit) của truy vấn nó đã gửi [PAPER, §2.1].

Kẻ tấn công không nằm trên đường truyền (off-path) nên không thấy truy vấn. Nó giả IP của máy chủ có thẩm quyền và gửi thật nhiều gói trả lời giả, mỗi gói đoán một cặp cổng/TXID. Chỉ cần một gói trúng trước gói thật là resolver lưu IP giả vào cache, và mọi người dùng resolver đó bị dẫn tới máy của kẻ tấn công [PAPER, §2.1].

Bài báo chia các tấn công thành ba nhóm [PAPER, §2.1]:

| Nhóm | Cách làm | Luật POPS chặn |
|---|---|---|
| **S** | Gửi hàng loạt gói giả, đoán cổng/TXID (ví dụ tấn công Kaminsky 2008) | R1 |
| **SFrag / BFrag** | Gói trả lời lớn bị phân mảnh. Mảnh sau không có cổng và TXID, chỉ có IPID. Kẻ tấn công gửi mảnh sau giả để resolver ghép với mảnh đầu thật | R2 |
| **SOoB** | Nhét bản ghi của tên miền khác vào gói trả lời (hỏi `example.net` nhưng gói có thêm bản ghi `bank.com`), lợi dụng resolver kiểm tra lỏng | R3 |

DNSSEC chặn được tất cả các kiểu trên nhưng mới triển khai dưới 30% [PAPER, §1]. POPS nhắm vào phần còn lại.

## 2. POPS hoạt động thế nào

POPS đứng trước resolver, xét từng gói trả lời DNS đi vào:

```text
Máy chủ có thẩm quyền ──► POPS ──► Resolver
  (hoặc kẻ tấn công)        │
                            ├─ không luật nào khớp → chuyển tiếp nguyên vẹn
                            ├─ có luật khớp        → CẮT gói rồi mới chuyển tiếp
                            └─ mảnh sau            → HUỶ
```

**Ba luật phát hiện** [PAPER, §4.1, App. B]:

- **R1, đoán cổng/TXID quá nhiều.** Đếm số gói trả lời cho mỗi tên miền trong cửa sổ W = 1 giây bằng Count-Min Sketch (CMS, bộ đếm xấp xỉ có bộ nhớ cố định). Gói thứ τ+1 trở đi cho cùng tên bị gắn cờ, với τ = 5. Trả lời hợp lệ thường chỉ 1–2 gói cho mỗi truy vấn, còn tấn công gửi hàng nghìn gói. Hệ quả: **5 gói giả đầu tiên luôn lọt**, đó là lý do bài báo ghi tỉ lệ tấn công thành công 0,0076% [PAPER, Abstract, §6.1].
- **R2, phân mảnh.** Mảnh đầu (offset = 0, cờ MF = 1) bị cắt. Mảnh sau (offset > 0) bị huỷ. Không cần lưu trạng thái.
- **R3, ngoài bailiwick.** Kiểm tra tên của từng bản ghi bằng phép EndsWith (chuỗi kết thúc bằng):
  - Answer và Additional: tên bản ghi phải kết thúc bằng tên được hỏi, tức là chính nó hoặc tên con.
  - Authority: tên được hỏi phải kết thúc bằng tên bản ghi NS, tức là NS phải là vùng cha.
  - Riêng bản ghi OPT (EDNS) trong Additional được bỏ qua `[GIẢ ĐỊNH]`, xem mục 8.

**Cắt gói (mitigation)** [PAPER, §4.2]: đặt cờ TC = 1, xoá hết Answer/Authority/Additional, chỉ giữ Question. TC = 1 nghĩa là "gói bị cắt, hãy hỏi lại qua TCP". Resolver mở kết nối TCP tới máy chủ thật. Kẻ tấn công off-path không giả được bắt tay TCP, nên câu trả lời qua TCP là thật. Vì vậy **chặn nhầm gói hợp lệ chỉ làm chậm hơn chứ không mất câu trả lời**. Ngoại lệ: khoảng 2,67% resolver không hỏi lại qua TCP.

**Thứ tự áp luật** `[GIẢ ĐỊNH]`: bài báo không nói thứ tự. Nhóm chạy R2 trước; mảnh sau thì huỷ luôn. Sau đó chạy R1 rồi R3. R1 luôn được chạy để CMS đếm cả gói đã bị R2 gắn cờ.

**Ngoài phạm vi** [PAPER, §2.2]: kẻ tấn công nằm giữa đường truyền (MITM), chiếm BGP, chiếm phiên TCP, tấn công máy khách, resolver đã bật DNSSEC.

## 3. Repo này làm gì và không làm gì

- **Offline:** đọc file PCAP, quyết định cho từng gói, ghi ra PCAP đầu ra. Không gửi gói nào ra mạng. Dữ liệu là PCAP **tự sinh** bằng script (IP dành cho tài liệu, tên `example.com`), không phải lưu lượng thật.
- **Trực tiếp** (mục 10): POPS đứng giữa resolver và authoritative BIND trong mạng Docker nội bộ, chỉ với truy vấn DNS bình thường. Kiểm được resolver BIND hỏi lại qua TCP khi nhận gói cắt.
- **Không** tạo hay gửi gói giả ra mạng: các tấn công chỉ được kiểm trên PCAP, nên không đo được tỉ lệ chặn tấn công thật.

## 4. Cấu trúc repo

```text
src/pops/
  types.py         kiểu dữ liệu: DnsEvent (một gói đã đọc), Verdict (quyết định), Config
  parser.py        đọc PCAP thành DnsEvent
  cms.py           Count-Min Sketch
  rule1.py         R1: đếm theo tên miền bằng CMS
  rule2.py         R2: phân mảnh
  rule3.py         R3: bailiwick bằng EndsWith
  mitigation.py    dựng gói cắt TC = 1
  pipeline.py      ghép các luật, chạy trên một file PCAP, ghi kết quả
  metrics.py       tính chỉ số từ nhãn (chỉ dùng khi đánh giá)
  live.py          nhận gói từ NFQUEUE, quyết định bằng cùng hàm với pipeline, ghi log
lab/               demo trực tiếp (mục 10): compose, luật nftables, cấu hình BIND, script demo
tools/
  gen_pcap.py      sinh PCAP K1–K5 và nhãn vào data/
  show_pkt.py      in nội dung một gói trước và sau khi qua POPS
  check_results.py chạy K1–K5, so với bảng mục 7 và kiểm cấu trúc gói TC
tests/             test pytest cho từng module
data/              k1.pcap … k5.pcap và labels_k*.csv (pkt_id, label, scenario)
config.yaml        tau = 5, window = 1.0, cms_d = 5, cms_w = 200, seed = 42
Dockerfile         ảnh chạy offline (tầng app) và ảnh cho lab (tầng lab)
docker-compose.yml hai service: test (pytest) và offline (K1–K5)
results/           kết quả chạy, không lưu trong repo
```

## 5. Cài đặt và chạy

Cần Python 3.11 trở lên (nhóm chạy trên 3.14). Các lệnh dưới đây viết cho PowerShell, chạy ở thư mục gốc của repo.

```powershell
pip install -r requirements.txt
pytest -q
```

Scapy trên Windows có thể in cảnh báo thiếu Npcap. Đọc và ghi PCAP vẫn chạy bình thường, bỏ qua cảnh báo này.

**Chạy POPS trên một kịch bản:**

```powershell
$env:PYTHONPATH = "src"
python -m pops.pipeline data/k1.pcap --config config.yaml --labels data/labels_k1.csv
```

Lệnh in một dòng tóm tắt:

```text
k1: packets=350 FORWARD=55 TRUNCATE=295 DROP=0 fp=0.0000 detection=0.9833 leaked=5 attack_forwarded=5
```

và ghi ba file vào `results/`:
- `k1_verdicts.csv`: quyết định cho từng gói (luật nào khớp, lý do).
- `k1_out.pcap`: các gói ra khỏi POPS (gói chuyển tiếp nguyên vẹn và gói đã cắt).
- `k1_metrics.csv`: các chỉ số, chỉ có khi truyền `--labels`.

Thêm `--out <thư mục>` để ghi chỗ khác.

**Chạy cả 5 kịch bản:**

```powershell
foreach ($k in 1..5) { python -m pops.pipeline data/k$k.pcap --config config.yaml --labels data/labels_k$k.csv }
```

**Kiểm kết quả so với bảng mục 7** (chạy cả K1–K5, kiểm luôn gói cắt; thoát mã 1 nếu sai):

```powershell
python tools/check_results.py
```

**Chạy bằng Docker** (cần Docker Desktop đang chạy, không cần cài Python):

```powershell
docker compose build            # tải ảnh Python và thư viện, cần Internet
docker compose run --rm test    # chạy pytest
docker compose run --rm offline # chạy K1–K5 và so với bảng mục 7
$LASTEXITCODE                   # 0 là đạt
```

Lúc chạy, container không có mạng. `data/` được gắn chỉ đọc, kết quả ghi vào `results/` trên máy. Ảnh chứa bản sao mã nguồn và README, nên sửa xong phải `docker compose build` lại.

**Xem một gói trước và sau POPS** (phải chạy pipeline cho kịch bản đó trước):

```powershell
python tools/show_pkt.py k1 5 6        # gói 5 lọt qua, gói 6 bị cắt
python tools/show_pkt.py k3 0 20 21    # gói thường, mảnh đầu bị cắt, mảnh sau bị huỷ
```

**Sinh lại dữ liệu:** `data/` đã có sẵn. Chạy `python tools/gen_pcap.py` sẽ ghi đè `data/`, nhưng vì seed cố định nên ra file giống hệt.

## 6. Dữ liệu thử

Mọi gói đi từ `192.0.2.53` (máy chủ có thẩm quyền) tới `198.51.100.10` (resolver). Gói giả trả về địa chỉ IP giả `203.0.113.66`.

| | Nội dung | Kiểm tra |
|---|---|---|
| K1 | 300 gói giả cho `www.example.com` trong 0,5 giây (TXID ngẫu nhiên), xen 50 gói hợp lệ | R1 |
| K2 | 20 gói hợp lệ cho cùng tên `popular.example.com` trong 1 giây, xen 30 gói khác | R1 chặn nhầm tên phổ biến |
| K3 | 20 gói thường, 20 gói lớn bị phân mảnh (hợp lệ), 20 mảnh sau đứng một mình (tấn công) | R2 |
| K4 | Mảnh giả cùng IPID với gói thật: 20 trường hợp đến trước mảnh đầu, 10 trường hợp chen giữa mảnh đầu và các mảnh sau | R2 |
| K5 | 30 gói có Authority NS hợp lệ, 10 gói chèn `bank.com`, 10 gói glue `ns1.example.com`, 5 gói `evilexample.com` | R3 |

Mảnh được cắt 256 byte để response 20 bản ghi A đã thành 3 mảnh; R2 chỉ xét offset và cờ MF nên kích thước mảnh không đổi kết quả `[GIẢ ĐỊNH]`.

## 7. Kết quả [NHÓM ĐO]

| | Gói | Chuyển tiếp | Cắt | Huỷ | Chặn nhầm | Phát hiện | Lọt trước lần phát hiện đầu | Tổng gói tấn công lọt |
|---|---|---|---|---|---|---|---|---|
| K1 | 350 | 55 | 295 | 0 | 0 | 0,9833 | 5 | 5 |
| K2 | 50 | 35 | 15 | 0 | 0,30 | – | – | – |
| K3 | 100 | 20 | 20 | 60 | 0,75 | 1,0 | 0 | 0 |
| K4 | 120 | 0 | 30 | 90 | 1,0 | 1,0 | 0 | 0 |
| K5 | 55 | 35 | 20 | 0 | 0,25 | 0,6667 | 0 | 5 |

"Chặn nhầm" là tỉ lệ gói hợp lệ bị cắt hoặc huỷ. "Phát hiện" là tỉ lệ gói tấn công bị cắt hoặc huỷ. "–" là kịch bản không có gói tấn công.

**Đọc kết quả:**
- **R1 khớp bài báo:** ở K1, đúng 5 gói giả lọt (bằng τ), các gói sau bị cắt hết. Mọi gói cắt đều đúng định dạng TC = 1.
- **R1 chặn nhầm tên phổ biến** (K2): R1 chỉ đếm theo tên, nên 20 gói hợp lệ cho cùng một tên trong 1 giây cũng vượt τ. Các gói này bị ép qua TCP chứ không mất.
- **R2 cắt mọi gói phân mảnh, kể cả gói hợp lệ** (K3, K4). Không mảnh giả nào lọt, cái giá là gói lớn hợp lệ luôn phải hỏi lại qua TCP.
- **R3 có hai điểm yếu do dùng EndsWith:**
  - Glue hợp lệ (`ns1.example.com` khi hỏi `www.example.com`) bị chặn nhầm (K5).
  - `evilexample.com` lọt khi hỏi `example.com`, vì chuỗi `evilexample.com` kết thúc bằng `example.com`. Đây là 5 gói tấn công lọt ở K5.

## 8. Chỗ bài báo không rõ và quyết định của nhóm `[GIẢ ĐỊNH]`

- **R1 đếm theo gì:** phần mô tả nói đếm các gói "chỉ khác cổng hoặc TXID cho cùng một truy vấn" [PAPER, §4.1], nhưng Alg. 2 chỉ đếm theo tên miền [PAPER, App. B]. Nhóm làm theo Alg. 2.
- **Xoá CMS khi hết cửa sổ:** Alg. 2 ghi điều kiện `p.Time - t mod W > 0`, không rõ nghĩa. Nhóm xoá toàn bộ CMS khi đã qua W giây kể từ lúc bắt đầu cửa sổ. Bài báo thừa nhận đợt tấn công vắt qua hai cửa sổ sẽ lọt thêm 5 gói [PAPER, §6.1, chú thích 12].
- **`domainMap`** trong Alg. 2 được ghi nhưng không ảnh hưởng kết quả, nên nhóm bỏ.
- **Bộ đếm CMS:** bài báo ghi "int (4 bits)" [PAPER, App. A.2]. Nhóm dùng 32 bit.
- **Thứ tự luật:** R2 → R1 → R3 (xem mục 2).
- **Bản ghi OPT:** Tái lập R1–R3 của POPS; `[GIẢ ĐỊNH]` R3 bỏ qua OPT khi kiểm bailiwick. OPT là bản ghi giả mang thông tin EDNS, không phải dữ liệu tên miền (RFC 6891, §6.1.1). Tên của OPT là gốc, nên nếu kiểm thì mọi response có EDNS đều bị R3 cắt.
- **Mảnh đầu quá ngắn** đến mức không dựng được gói cắt thì huỷ.
- **Khi chạy trực tiếp:** gói UDP không phải từ cổng 53 thì cho qua; gói từ cổng 53 mà không đọc được thì huỷ.

## 9. Giới hạn

- Dữ liệu tự sinh, quy mô nhỏ. Bài báo thử với 65.535 gói giả và tập dữ liệu thật khoảng 6 triệu gói trả lời [PAPER, §5].
- Bản offline không có resolver; việc hỏi lại qua TCP chỉ được kiểm trong lab (mục 10), với một resolver là BIND, chỉ IPv4.
- Trong lab, phân mảnh được tạo bằng cách nâng `edns-udp-size` và `max-udp-size` lên 4096. Với mặc định 1232 của BIND, authoritative tự đặt TC chứ không phân mảnh.
- Gói cắt của POPS không có bản ghi OPT (Additional bị xoá hết như bài báo). BIND 9.18.49 vẫn hỏi lại qua TCP [NHÓM ĐO]; resolver khác chưa thử.
- Không đo độ trễ hay thông lượng của bản trực tiếp.
- Thời gian chạy đo trên một máy (Intel Core i5-7300HQ, Windows 11, Python 3.14), mỗi kịch bản một lần, nên không dùng để so tốc độ.

## 10. Demo trực tiếp trong Docker

POPS đứng giữa một resolver BIND và hai authoritative BIND, trong hai mạng nội bộ không ra Internet. Demo chỉ dùng truy vấn DNS bình thường tới zone nội bộ `lab.test`; không tạo hay gửi gói giả (gói giả xem bằng PCAP ở cảnh 5).

```text
client (demo)      resolver (BIND)                POPS                  auth (BIND, lab.test)
172.30.1.10 ────►  172.30.1.53 ──── mạng A ──── .1.2 | .2.2 ──── mạng B ────► 172.30.2.53
                                                  |                     └──► auth-child (child.lab.test) 172.30.2.54
                        nftables prerouting -450 → NFQUEUE → R2 → R1 → R3
```

- POPS chỉ đưa UDP chiều authoritative → resolver vào hàng đợi, ở `prerouting` ưu tiên -450, tức là trước bước ghép mảnh của conntrack (-400), nên thấy từng mảnh. Không dùng `bypass`: tiến trình POPS dừng thì gói bị huỷ. TCP đi thẳng.
- Quyết định dùng chung hàm `pipeline.decide` với bản offline.
- Hai mạng dùng driver `macvlan` (vẫn `internal: true`). Với mạng bridge nội bộ, Docker huỷ gói cần chuyển tiếp ngay trên bridge nên gói không tới được POPS [NHÓM ĐO].
- Chỉ POPS và ba container BIND có quyền `NET_ADMIN` (BIND chỉ để thêm route lúc khởi động; tiến trình `named` không giữ quyền này). Không container nào chạy `privileged` hay mở cổng ra máy.

Phiên bản nhóm chạy [NHÓM ĐO]: Docker Desktop 4.99.0 (Engine 29.9.3, kernel WSL2 6.18.33.2), Docker Compose 5.7.0, BIND 9.18.49 (Debian 12), Python 3.14.7, NetfilterQueue 1.1.0.

### Chạy

Cần Docker Desktop đang chạy. Các lệnh chạy bằng PowerShell ở thư mục gốc của repo.

```powershell
docker compose -f lab/compose.yml up -d --build --wait   # dựng lab (lần đầu cần Internet)
docker compose --progress quiet -f lab/compose.yml run --rm demo   # cảnh 1–4; $LASTEXITCODE = 0 là đạt
docker compose -f lab/compose.yml down -v                # dọn lab
```

Cảnh 5, xem gói giả bị ba luật xử lý trong PCAP (K1–K5, mục 6):

```powershell
docker compose build
docker compose run --rm offline
docker compose run --rm offline python tools/show_pkt.py k1 5 6       # R1: gói giả thứ 5 lọt, thứ 6 bị cắt
docker compose run --rm offline python tools/show_pkt.py k2 11 13     # R1: gói hợp lệ thứ 6 cho tên phổ biến bị cắt nhầm
docker compose run --rm offline python tools/show_pkt.py k3 0 20 21   # R2: gói thường qua, mảnh đầu bị cắt, mảnh sau bị huỷ
docker compose run --rm offline python tools/show_pkt.py k4 0 1 2     # R2: mảnh giả cùng IPID bị huỷ, mảnh thật bị cắt/huỷ
docker compose run --rm offline python tools/show_pkt.py k5 30 40 50  # R3: bank.com bị cắt, glue bị cắt nhầm, evilexample.com lọt
```

### Kịch bản

| Cảnh | Client hỏi | POPS làm gì | Điều cần thấy |
|---|---|---|---|
| 1 | `www.lab.test A` | cho qua | 1 truy vấn UDP, client nhận 203.0.113.10 |
| 2 | `big.lab.test TXT` (đáp án khoảng 2 KB) | R2: mảnh đầu thành gói TC = 1, mảnh sau bị huỷ | resolver hỏi lại qua TCP, client nhận đủ |
| 3 | `r1.lab.test A` sáu lần trong 1 giây (TTL 0) | R1 cắt lần thứ 6 | R1 đếm 1 đến 6; 6 truy vấn UDP và 1 TCP |
| 4 | `www.child.lab.test A` | R3 cắt gói ủy quyền có glue | chặn nhầm đã biết của Algorithm 4; client vẫn nhận đúng |

Demo cho thấy cơ chế hoạt động, không đo tỉ lệ chặn tấn công.

### Đọc log

- `docker compose -f lab/compose.yml logs pops`: mỗi gói một dòng gồm số thứ tự, nguồn → đích, IPID, MF, offset, qname, quyết định và lý do.
- `results/lab/pops.jsonl`: mỗi gói một dòng JSON. `in` và `out` là gói vào và ra (không có `out` nghĩa là bị huỷ); `matched` là mọi luật khớp; `r1.count`, `r1.window_ms` là số đếm CMS và thời điểm tính từ đầu cửa sổ; `r3` là `pass` (đã kiểm), `no_data` (không có bản ghi để xét, ví dụ mảnh đầu) hoặc bản ghi vi phạm.
- `results/lab/auth-queries.log`, `child-queries.log`: truy vấn authoritative nhận được. Cờ có chữ `T` là qua TCP (ví dụ `-E(0)TDCV`).
- `results/lab/auth-out.pcap`, `pops-in.pcap`, `resolver-in.pcap`: gói authoritative gửi đi, gói tới card mạng POPS, gói resolver nhận. Mở bằng Wireshark.

### Thí nghiệm: chính gói TC = 1 khiến resolver hỏi qua TCP

```powershell
.\lab\thi-nghiem-3a.ps1
```

Nếu PowerShell không cho chạy script, chạy `Set-ExecutionPolicy -Scope Process RemoteSigned` trong cửa sổ đó rồi chạy lại. Script chỉ bật R2, hỏi `big.lab.test`, và tạo lại toàn bộ container cho mỗi nhánh [NHÓM ĐO]:

| Nhánh | Resolver nhận | Truy vấn tới authoritative | Client |
|---|---|---|---|
| cho qua nguyên gói | cả hai mảnh | 1 UDP, 0 TCP | đúng đáp án |
| POPS | một gói TC = 1 | 1 UDP, 1 TCP (sau 16–56 ms, ba lần chạy) | đúng đáp án |
| bỏ gói im lặng | không gì | 6 UDP thử lại, 0 TCP | SERVFAIL sau 10 giây |

Script còn dừng tiến trình POPS rồi hỏi `www.lab.test`: response vẫn đi vào POPS nhưng không tới resolver.

### Khi gặp lỗi

- Lần dựng đầu phải tải ảnh Python và khoảng 70 MB gói Debian; trên mạng chậm có thể mất hơn 10 phút [NHÓM ĐO]. Dựng sẵn cả hai ảnh trước buổi demo (`docker compose build` và `docker compose -f lab/compose.yml build`); sau đó sửa mã chỉ dựng lại phần mã, không tải lại gói.
- `up --wait` báo `unhealthy`: xem `docker compose -f lab/compose.yml logs`. Mỗi container có 120 giây để khởi động.
- `Pool overlaps`: máy đang có mạng Docker khác dùng 172.30.1.0/24 hoặc 172.30.2.0/24.
- Demo báo POPS không chạy đủ ba luật: chạy `Remove-Item Env:POPS_MODE, Env:POPS_RULES -ErrorAction SilentlyContinue`, rồi `up -d --wait` lại.
- Sau khi sửa mã hoặc zone, phải thêm `--build` khi `up`.
