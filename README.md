# Tái lập POPS: phát hiện và chặn tấn công đầu độc cache DNS

Đồ án môn NT140. Cài đặt lại POPS trong bài báo *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (Afek, Berger, Bremler-Barr, USENIX Security 2025) và chạy thử trên PCAP tự sinh.

> **Demo Docker ở nhánh khác.** Nhánh `main` này là bản gọn: mã POPS, dữ liệu và test. Lab chạy trực tiếp (5 container: client, resolver BIND, POPS, hai authoritative BIND) và hướng dẫn demo bằng tcpdump nằm ở nhánh [`feature/pops-baseline`](https://github.com/NguyenTien990/NT140---POPS-From-History-to-Mitigation-of-DNS-Cache-Poisoning-Attacks/tree/feature/pops-baseline), phần "Demo trực tiếp trong Docker" của README nhánh đó:
>
> ```powershell
> git clone -b feature/pops-baseline https://github.com/NguyenTien990/NT140---POPS-From-History-to-Mitigation-of-DNS-Cache-Poisoning-Attacks.git
> ```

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
src/pops/   cms.py, rule1-3.py, mitigation.py (gói TC=1), pipeline.py (chạy trên PCAP), metrics.py
tests/      pytest
data/       k1.pcap … k5.pcap và nhãn labels_k*.csv
config.yaml tau = 5, window = 1.0, cms_d = 5, cms_w = 200, seed = 42
```

## 3. Chạy

Cần Python 3.11 trở lên. Chạy bằng PowerShell ở thư mục gốc repo.

```powershell
pip install -r requirements.txt
pytest -q
$env:PYTHONPATH = "src"
foreach ($k in 1..5) { python -m pops.pipeline data/k$k.pcap --config config.yaml --labels data/labels_k$k.csv }
```

Mỗi kịch bản in một dòng tóm tắt (khớp bảng mục 4) và ghi vào `results/`: `k*_verdicts.csv` (quyết định từng gói), `k*_out.pcap` (gói ra khỏi POPS), `k*_metrics.csv`.

Chạy trên PCAP của bạn: bỏ `--labels`, POPS vẫn ghi quyết định và PCAP đầu ra.

```powershell
python -m pops.pipeline duong-dan/file.pcap --config config.yaml
```

**Xem gói thật trước và sau POPS** bằng tcpdump (Linux, macOS hoặc WSL), hoặc mở hai file bằng Wireshark:

```bash
tcpdump -n -v -r data/k1.pcap -c 8          # gói vào POPS
tcpdump -n -v -r results/k1_out.pcap -c 8   # gói ra khỏi POPS
```

Sáu gói đầu (0–5) giống hệt nhau ở hai file. Gói 6 và 7 là response thứ 6, 7 cho `www.example.com`: ở file ra có dấu `|` sau TXID (TC=1) và `0/0/0` (không còn bản ghi).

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

## 5. Giả định và giới hạn

- R1 đếm theo tên miền như Alg. 2 [PAPER, App. B]; hết cửa sổ W thì xóa toàn bộ CMS `[GIẢ ĐỊNH]`.
- Thứ tự luật R2 → R1 → R3; bài báo không quy định `[GIẢ ĐỊNH]`.
- R3 bỏ qua bản ghi OPT (EDNS), nếu không mọi response có EDNS đều bị cắt `[GIẢ ĐỊNH]`.
- Dữ liệu tự sinh, quy mô nhỏ; bài báo thử với khoảng 6 triệu response thật [PAPER, §5].
- Bản này không có resolver nên không kiểm việc hỏi lại qua TCP; việc đó được kiểm trong lab ở nhánh `feature/pops-baseline` [NHÓM ĐO].
