# POPS: Tái lập và cải tiến hệ thống phát hiện tấn công làm giả cache DNS

Repo này tái lập hệ thống POPS trong bài báo "POPS: From History to Mitigation of DNS Cache Poisoning Attacks" (Afek, Berger, Bremler-Barr, USENIX Security 2025) [PAPER]. POPS đứng trước DNS resolver, xét từng response và dùng ba rule để gắn cờ. Gói bị gắn cờ được cắt bớt (đặt TC = 1, xóa Answer/Authority/Additional). Gói hợp lệ được chuyển tiếp nguyên vẹn. Bản này chạy hoàn toàn offline trên PCAP tổng hợp. Không gửi gói nào ra mạng và không chạm vào resolver thật.

Ngoài bản tái lập baseline, repo có ba biến thể cải tiến (chạy song song để so sánh), và một thí nghiệm quét tham số cho Rℓ1.

## Cấu trúc thư mục

```text
src/pops/          mã nguồn chính: CMS, Rℓ1, Rℓ2, Rℓ3, parser, mitigation, pipeline, metrics
src/pops/*_v2.py   ba biến thể cải tiến (Rℓ1 v2, Rℓ2 v2, Rℓ3 v2)
tools/             gen_pcap.py (sinh dữ liệu), exp_sweep.py (quét tham số), measure_variants.py (đo trade-off)
tests/             bộ test (pytest)
data/              PCAP K1–K10 và nhãn labels_k*.csv (sinh bởi tools/gen_pcap.py)
results/           verdicts, out.pcap và metrics của từng kịch bản; sweep.csv, hình PNG, ghi chú
config.yaml        tham số: tau, window, cms_d, cms_w, seed
requirements.txt   phụ thuộc, phiên bản đã ghim
```

Thư mục `src/` còn vài file rỗng (`interceptor.py`, `main.py`, `parser.py`, `mitigation.py`, `rules/`) và `tests/` còn `attack_simulator.py`, `test_parse.py`, `test_rules_unit.py`. Đây là các file có sẵn từ repo gốc và không được dùng trong phần cài đặt này. `docker/` cũng có sẵn từ repo gốc và không thuộc phần này.

## Cài đặt

```powershell
pip install -r requirements.txt
```

Scapy trên Windows có thể in cảnh báo thiếu Npcap. Đọc và ghi PCAP vẫn chạy được, có thể bỏ qua cảnh báo này.

## Chạy test

```powershell
pytest -q
```

Lần chạy gần nhất: 78 test pass [NHÓM ĐO].

## Sinh dữ liệu

```powershell
python tools/gen_pcap.py
```

Lệnh ghi `data/k1.pcap` đến `data/k10.pcap` cùng các file `labels_k*.csv`. Dữ liệu sinh bằng `random.Random(42)`, timestamp cố định, nên chạy lại cho ra file giống hệt. K6 là K1–K5 nối nhau. K7 (tải benign lớn), K8, K9 và K10 là các kịch bản riêng và không nằm trong K6.

## Chạy pipeline

Baseline (bản tái lập):

```powershell
$env:PYTHONPATH = "src"; python -m pops.pipeline data/k6.pcap --config config.yaml --labels data/labels_k6.csv
```

Biến thể cải tiến:

```powershell
$env:PYTHONPATH = "src"; python -m pops.pipeline data/k10.pcap --config config.yaml --labels data/labels_k10.csv --variant improved
```

Kết quả ghi vào `results/`: `<tên>_verdicts.csv` (quyết định từng gói), `<tên>_out.pcap` (gói FORWARD nguyên vẹn và gói TRUNCATE đã sửa), `<tên>_metrics.csv` (khi có `--labels`). Biến thể `improved` ghi với hậu tố `_improved`, ví dụ `k10_improved_verdicts.csv`. Chạy không có `--variant` thì dùng baseline.

## Quét tham số Rℓ1

```powershell
python tools/exp_sweep.py
```

Lệnh chạy 72 cấu hình (d, w, τ, W) và ghi `results/sweep.csv`, cùng ba hình PNG: `fig_fp_k7_theo_d.png`, `fig_fp_k7_theo_w.png`, `fig_leaked_k2_theo_tau.png`. Diễn giải số liệu nằm trong `results/sweep_notes.md`.

## So sánh baseline và biến thể cải tiến

```powershell
python tools/measure_variants.py
```

Lệnh ghi `results/variant_measure.csv` (kích thước tập `seen`, bảng trạng thái và thời gian). Bảng so sánh đầy đủ và phân tích từng biến thể nằm trong `results/improvements.md`.

## Kết quả chính K1–K6 (baseline) [NHÓM ĐO]

| kịch bản | số gói | FORWARD | TRUNCATE | DROP | fp_rate | detection_rate | leaked | attack_forwarded | tc_valid_rate |
|---|---|---|---|---|---|---|---|---|---|
| K1 | 200 | 200 | 0 | 0 | 0.0000 | NA | NA | NA | NA |
| K2 | 350 | 55 | 295 | 0 | 0.0000 | 0.9833 | 5 | 5 | 1.0000 |
| K3 | 50 | 35 | 15 | 0 | 0.3000 | NA | NA | NA | 1.0000 |
| K4 | 100 | 20 | 20 | 60 | 0.7500 | 1.0000 | 0 | 0 | 1.0000 |
| K5 | 55 | 35 | 20 | 0 | 0.2500 | 0.6667 | 0 | 5 | 1.0000 |
| K6 | 755 | 345 | 350 | 60 | 0.2024 | 0.9701 | 5 | 10 | 1.0000 |

Ý nghĩa các cột: `fp_rate` là tỷ lệ gói benign bị gắn cờ. `detection_rate` là tỷ lệ gói tấn công bị gắn cờ. `leaked` là số gói tấn công lọt trước lần phát hiện đầu tiên. `attack_forwarded` là tổng gói tấn công được chuyển tiếp ở mọi vị trí. `NA` là mẫu số bằng 0.

Bốn dự đoán của nhóm về K2, K3, K4 và K5 đều khớp với kết quả. So sánh baseline với biến thể cải tiến nằm trong `results/improvements.md`.

## Giới hạn

- **Dữ liệu tổng hợp.** Tất cả PCAP được sinh bằng script, dùng IP tài liệu (`192.0.2.53`, `198.51.100.10`, `203.0.113.66`) và tên `example.com`. Đây không phải lưu lượng thật.
- **Offline.** Không kiểm chứng việc resolver chuyển sang TCP sau khi nhận gói TC = 1. Chỉ kiểm tra được rằng biến đổi gói là đúng.
- **Tham số.** τ = 5, W = 1 giây, CMS d = 5, w = 200 theo bài báo [PAPER, §5, App. A.2]. Counter dùng 32 bit thay cho 4 bit của bài báo, nên bộ nhớ đo được lớn hơn.
- **Điểm mơ hồ của bài báo.** Pseudocode Rℓ1 đếm theo tên miền, còn phần mô tả đếm theo query. Cách reset cửa sổ và thứ tự gọi rule không rõ ràng. Nhóm đã ghi các quyết định này là [GIẢ ĐỊNH] trong mã nguồn và trong tài liệu kết quả. Chi tiết trong `results/improvements.md`.
- **Thời gian và RAM.** Đo trên Intel Core i5-7300HQ, Windows 11, Python 3.14.7. Mỗi kịch bản đo một lần. RAM đo bằng `tracemalloc` là bộ nhớ đối tượng Python, không phải RAM tiến trình. Không suy rộng sang máy khác.
- **Biến thể cải tiến.** Rℓ1 v2 phụ thuộc dport, nên kẻ tấn công đổi được dport thì né được. Rℓ2 v2 bỏ lọt mảnh giả đến sau mảnh đầu thật. Ngoại lệ glue của Rℓ3 v2 nới lỏng rule. Chi tiết trong `results/improvements.md`.
