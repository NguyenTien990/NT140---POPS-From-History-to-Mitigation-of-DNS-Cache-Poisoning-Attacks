# Tái lập POPS: phát hiện và chặn tấn công đầu độc cache DNS

Đồ án môn NT140. Repo cài đặt lại hệ thống POPS trong bài báo *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (Afek, Berger, Bremler-Barr, USENIX Security 2025), rồi chạy thử trên các file PCAP tự sinh để kiểm tra từng luật.

> **Demo Docker ở nhánh khác.** Nhánh `main` này là bản gọn: mã POPS, dữ liệu và test. Lab chạy trực tiếp (5 container: client, resolver BIND, POPS, hai authoritative BIND) cùng các script phụ nằm ở nhánh [`feature/pops-baseline`](https://github.com/NguyenTien990/NT140---POPS-From-History-to-Mitigation-of-DNS-Cache-Poisoning-Attacks/tree/feature/pops-baseline), hướng dẫn ở mục 10 README của nhánh đó:
>
> ```powershell
> git clone -b feature/pops-baseline https://github.com/NguyenTien990/NT140---POPS-From-History-to-Mitigation-of-DNS-Cache-Poisoning-Attacks.git
> ```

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

- Đọc file PCAP, quyết định cho từng gói, ghi ra PCAP đầu ra. Không gửi gói nào ra mạng. Dữ liệu là PCAP **tự sinh** bằng Scapy với seed cố định (IP dành cho tài liệu, tên `example.com`), không phải lưu lượng thật.
- **Không** tạo hay gửi gói giả ra mạng: các tấn công chỉ được kiểm trên PCAP, nên không đo được tỉ lệ chặn tấn công thật.
- Bản chạy trực tiếp với resolver BIND nằm ở nhánh `feature/pops-baseline` (xem đầu file).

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
tests/             test pytest cho từng module
data/              k1.pcap … k5.pcap và labels_k*.csv (pkt_id, label, scenario)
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

Các dòng tóm tắt in ra phải khớp bảng ở mục 7.

**Chạy trên PCAP của bạn:** bỏ `--labels` nếu không có nhãn, POPS vẫn ghi quyết định và PCAP đầu ra (không có chỉ số).

```powershell
python -m pops.pipeline duong-dan/file.pcap --config config.yaml
```

Mở `results/<tên>_out.pcap` bằng Wireshark để so gói trước và sau POPS: gói bị cắt có cờ TC = 1 và không còn bản ghi.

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

## 9. Giới hạn

- Dữ liệu tự sinh, quy mô nhỏ. Bài báo thử với 65.535 gói giả và tập dữ liệu thật khoảng 6 triệu gói trả lời [PAPER, §5].
- Bản này không có resolver nên không kiểm việc hỏi lại qua TCP. Nhóm đã kiểm việc đó trong lab ở nhánh `feature/pops-baseline`, với một resolver BIND 9.18.49, chỉ IPv4 [NHÓM ĐO].
- Thời gian chạy đo trên một máy (Intel Core i5-7300HQ, Windows 11, Python 3.14), mỗi kịch bản một lần, nên không dùng để so tốc độ.
