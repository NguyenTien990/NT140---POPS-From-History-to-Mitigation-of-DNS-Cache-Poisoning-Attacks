# Tái lập POPS: phát hiện và chặn tấn công đầu độc cache DNS

Đồ án môn NT140. Repo cài đặt lại hệ thống POPS trong bài báo *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (Afek, Berger, Bremler-Barr, USENIX Security 2025), rồi chạy thử trên các file PCAP tự sinh để kiểm tra từng luật.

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

**Cắt gói (mitigation)** [PAPER, §4.2]: đặt cờ TC = 1, xoá hết Answer/Authority/Additional, chỉ giữ Question. TC = 1 nghĩa là "gói bị cắt, hãy hỏi lại qua TCP". Resolver mở kết nối TCP tới máy chủ thật. Kẻ tấn công off-path không giả được bắt tay TCP, nên câu trả lời qua TCP là thật. Vì vậy **chặn nhầm gói hợp lệ chỉ làm chậm hơn chứ không mất câu trả lời**. Ngoại lệ: khoảng 2,67% resolver không hỏi lại qua TCP.

**Thứ tự áp luật** `[GIẢ ĐỊNH]`: bài báo không nói thứ tự. Nhóm chạy R2 trước; mảnh sau thì huỷ luôn. Sau đó chạy R1 rồi R3. R1 luôn được chạy để CMS đếm cả gói đã bị R2 gắn cờ.

**Ngoài phạm vi** [PAPER, §2.2]: kẻ tấn công nằm giữa đường truyền (MITM), chiếm BGP, chiếm phiên TCP, tấn công máy khách, resolver đã bật DNSSEC.

## 3. Repo này làm gì và không làm gì

- Chạy **offline**: đọc file PCAP, quyết định cho từng gói, ghi ra PCAP đầu ra. Không gửi gói nào ra mạng.
- Dữ liệu là PCAP **tự sinh** bằng script (IP dành cho tài liệu, tên `example.com`), không phải lưu lượng thật.
- Chỉ kiểm tra được gói cắt có đúng định dạng (TC = 1, các phần đã xoá). **Không** kiểm chứng việc resolver thật hỏi lại qua TCP.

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
tools/
  gen_pcap.py      sinh PCAP K1–K10 và nhãn vào data/
  exp_sweep.py     quét tham số R1 (d, w, τ, W), vẽ 3 biểu đồ
  show_pkt.py      in nội dung một gói trước và sau khi qua POPS
tests/             test pytest cho từng module
data/              k1.pcap … k10.pcap và labels_k*.csv (pkt_id, label, scenario)
config.yaml        tau = 5, window = 1.0, cms_d = 5, cms_w = 200, seed = 42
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
python -m pops.pipeline data/k2.pcap --config config.yaml --labels data/labels_k2.csv
```

Lệnh in một dòng tóm tắt:

```text
k2: packets=350 FORWARD=55 TRUNCATE=295 DROP=0 fp=0.0000 detection=0.9833 leaked=5 attack_forwarded=5
```

và ghi ba file vào `results/`:
- `k2_verdicts.csv`: quyết định cho từng gói (luật nào khớp, lý do).
- `k2_out.pcap`: các gói ra khỏi POPS (gói chuyển tiếp nguyên vẹn và gói đã cắt).
- `k2_metrics.csv`: các chỉ số, chỉ có khi truyền `--labels`.

Thêm `--out <thư mục>` để ghi chỗ khác.

**Chạy cả 10 kịch bản:**

```powershell
foreach ($k in 1..10) { python -m pops.pipeline data/k$k.pcap --config config.yaml --labels data/labels_k$k.csv }
```

**Xem một gói trước và sau POPS** (phải chạy pipeline cho kịch bản đó trước):

```powershell
python tools/show_pkt.py k2 5 6        # gói 5 lọt qua, gói 6 bị cắt
python tools/show_pkt.py k4 0 20 21    # gói thường, mảnh đầu bị cắt, mảnh sau bị huỷ
```

**Quét tham số R1** (72 cấu hình, ghi `results/sweep.csv` và 3 hình PNG):

```powershell
python tools/exp_sweep.py
```

**Sinh lại dữ liệu:** `data/` đã có sẵn. Chạy `python tools/gen_pcap.py` sẽ ghi đè `data/`, nhưng vì seed cố định nên ra file giống hệt.

## 6. Dữ liệu thử

Mọi gói đi từ `192.0.2.53` (máy chủ có thẩm quyền) tới `198.51.100.10` (resolver). Gói giả trả về địa chỉ IP giả `203.0.113.66`.

| | Nội dung | Kiểm tra |
|---|---|---|
| K1 | 200 gói hợp lệ cho 50 tên, trong 10 giây | Không chặn nhầm |
| K2 | 300 gói giả cho `www.example.com` trong 0,5 giây (TXID ngẫu nhiên), xen 50 gói hợp lệ | R1 |
| K3 | 20 gói hợp lệ cho cùng tên `popular.example.com` trong 1 giây, xen 30 gói khác | R1 chặn nhầm tên phổ biến |
| K4 | 20 gói thường, 20 gói lớn bị phân mảnh (hợp lệ), 20 mảnh sau đứng một mình (tấn công) | R2 |
| K5 | 30 gói có Authority NS hợp lệ, 10 gói chèn `bank.com`, 10 gói glue `ns1.example.com`, 5 gói `evilexample.com` | R3 |
| K6 | K1–K5 nối tiếp nhau | Cả ba luật |
| K7 | 1000 gói hợp lệ mỗi giây trong 5 giây | Tải lớn, dùng cho quét tham số |
| K8 | 20 gói hợp lệ cho tên phổ biến (cổng ngẫu nhiên) và tấn công như K2 | R1 khi có tên phổ biến |
| K9 | Mảnh giả cùng IPID với gói thật: 20 trường hợp đến trước mảnh đầu, 10 trường hợp đến sau | R2 |
| K10 | 30 gói glue hợp lệ có kèm NS; tấn công `bank.com`, `evilexample.com`, NS `com` trỏ tới `fb.com` | R3 |

## 7. Kết quả [NHÓM ĐO]

| | Gói | Chuyển tiếp | Cắt | Huỷ | Chặn nhầm | Phát hiện | Lọt trước lần phát hiện đầu | Tổng gói tấn công lọt |
|---|---|---|---|---|---|---|---|---|
| K1 | 200 | 200 | 0 | 0 | 0 | – | – | – |
| K2 | 350 | 55 | 295 | 0 | 0 | 0,9833 | 5 | 5 |
| K3 | 50 | 35 | 15 | 0 | 0,30 | – | – | – |
| K4 | 100 | 20 | 20 | 60 | 0,75 | 1,0 | 0 | 0 |
| K5 | 55 | 35 | 20 | 0 | 0,25 | 0,6667 | 0 | 5 |
| K6 | 755 | 345 | 350 | 60 | 0,2024 | 0,9701 | 5 | 10 |
| K7 | 5000 | 4980 | 20 | 0 | 0,0040 | – | – | – |
| K8 | 320 | 10 | 310 | 0 | 0,75 | 0,9833 | 5 | 5 |
| K9 | 120 | 0 | 30 | 90 | 1,0 | 1,0 | 0 | 0 |
| K10 | 50 | 5 | 45 | 0 | 1,0 | 0,75 | 0 | 5 |

"Chặn nhầm" là tỉ lệ gói hợp lệ bị cắt hoặc huỷ. "Phát hiện" là tỉ lệ gói tấn công bị cắt hoặc huỷ. "–" là kịch bản không có gói tấn công.

**Đọc kết quả:**
- **R1 khớp bài báo:** ở K2, đúng 5 gói giả lọt (bằng τ), các gói sau bị cắt hết. Mọi gói cắt đều đúng định dạng TC = 1.
- **R1 chặn nhầm tên phổ biến** (K3, K8): R1 chỉ đếm theo tên, nên 20 gói hợp lệ cho cùng một tên trong 1 giây cũng vượt τ. Các gói này bị ép qua TCP chứ không mất.
- **R2 cắt mọi gói phân mảnh, kể cả gói hợp lệ** (K4, K9). Không mảnh giả nào lọt, cái giá là gói lớn hợp lệ luôn phải hỏi lại qua TCP.
- **R3 có hai điểm yếu do dùng EndsWith:**
  - Glue hợp lệ (`ns1.example.com` khi hỏi `www.example.com`) bị chặn nhầm (K5, K10).
  - `evilexample.com` lọt khi hỏi `example.com`, vì chuỗi `evilexample.com` kết thúc bằng `example.com`. Đây là 5 gói tấn công lọt ở K5 và K10.
- Quét tham số với d = 5, w = 200, τ = 5, W = 1 giây: chặn nhầm trên K7 là 0,0040. Số gói lọt ở K2 luôn bằng τ, giảm τ xuống 3 thì chặn nhầm tăng lên 0,1108.

## 8. Chỗ bài báo không rõ và quyết định của nhóm `[GIẢ ĐỊNH]`

- **R1 đếm theo gì:** phần mô tả nói đếm các gói "chỉ khác cổng hoặc TXID cho cùng một truy vấn" [PAPER, §4.1], nhưng Alg. 2 chỉ đếm theo tên miền [PAPER, App. B]. Nhóm làm theo Alg. 2.
- **Xoá CMS khi hết cửa sổ:** Alg. 2 ghi điều kiện `p.Time - t mod W > 0`, không rõ nghĩa. Nhóm xoá toàn bộ CMS khi đã qua W giây kể từ lúc bắt đầu cửa sổ. Bài báo thừa nhận đợt tấn công vắt qua hai cửa sổ sẽ lọt thêm 5 gói [PAPER, §6.1, chú thích 12].
- **`domainMap`** trong Alg. 2 được ghi nhưng không ảnh hưởng kết quả, nên nhóm bỏ.
- **Bộ đếm CMS:** bài báo ghi "int (4 bits)" [PAPER, App. A.2]. Nhóm dùng 32 bit.
- **Thứ tự luật:** R2 → R1 → R3 (xem mục 2).
- **Mảnh đầu quá ngắn** đến mức không dựng được gói cắt thì huỷ.

## 9. Giới hạn

- Dữ liệu tự sinh, quy mô nhỏ. Bài báo thử với 65.535 gói giả và tập dữ liệu thật khoảng 6 triệu gói trả lời [PAPER, §5].
- Không có resolver thật nên không đo được việc hỏi lại qua TCP.
- Thời gian chạy đo trên một máy (Intel Core i5-7300HQ, Windows 11, Python 3.14), mỗi kịch bản một lần, nên không dùng để so tốc độ.
