# So sánh baseline với 3 biến thể cải tiến

Nguồn số liệu: `results/k*_metrics.csv` (baseline), `results/k*_improved_metrics.csv` (improved), `results/variant_measure.csv` (đo trade-off).
Nhãn: [NHÓM ĐO] = số nhóm tự đo; [PAPER] = bài báo; [GIẢ ĐỊNH] = quyết định hoặc suy luận của nhóm.
Biến thể: `improved` = Rℓ2 v2 → (DROP thì dừng) → Rℓ1 v2 → Rℓ3 v2, cùng logic gộp với baseline. Baseline giữ nguyên để báo cáo có bản tái lập trung thực.

## 1. Bảng so sánh (fp_rate, detection_rate, leaked, attack_forwarded) [NHÓM ĐO]

| kịch bản | fp (baseline → improved) | detection (baseline → improved) | leaked (baseline → improved) | attack_forwarded (baseline → improved) |
|---|---|---|---|---|
| K1 | 0.0000 → 0.0000 | NA → NA | NA → NA | NA → NA |
| K2 | 0.0000 → 0.0000 | 0.9833 → 0.9833 | 5 → 5 | 5 → 5 |
| K3 | 0.3000 → 0.3000 | NA → NA | NA → NA | NA → NA |
| K4 | 0.7500 → 0.0000 | 1.0000 → 1.0000 | 0 → 0 | 0 → 0 |
| K5 | 0.2500 → 0.2500 | 0.6667 → 1.0000 | 0 → 0 | 5 → 0 |
| K6 | 0.2024 → 0.0595 | 0.9701 → 0.9851 | 5 → 5 | 10 → 5 |
| K7 (chỉ để tham khảo) | 0.0040 → 0.0044 | NA → NA | NA → NA | NA → NA |
| K8 | 0.7500 → 0.0000 | 0.9833 → 0.9833 | 5 → 5 | 5 → 5 |
| K9 | 1.0000 → 0.0000 | 1.0000 → 0.6667 | 0 → 0 | 0 → 10 |
| K10 | 1.0000 → 0.0000 | 0.7500 → 1.0000 | 0 → 0 | 5 → 0 |

Ghi chú: fp và detection của K9, K4 phụ thuộc cách đếm gói; xem các mục bên dưới. K9 có `leaked = 0` vì lần phát hiện đầu tiên xảy ra trước khi 10 mảnh giả đến sau lọt; `attack_forwarded` mới phản ánh đúng số gói lọt.

## 2. Rℓ1 v2: đếm theo (qname, dport) và TXID khác nhau

- **Điểm yếu gốc:** baseline đếm mọi response theo tên miền, nên tên phổ biến bị báo nhầm (K3, K8).
- **Thiết kế:** đếm bộ (qname, dport, txid) mới trong mỗi cửa sổ W; khóa CMS là `qname|dport`.
- **Giả thuyết:** K8 (dport ngẫu nhiên, response hợp lệ) hết báo nhầm. K3 (dport cố định 33333) vẫn báo nhầm, vì biến thể không thể phân biệt khi mọi response dùng cùng dport. [GIẢ ĐỊNH]
- **Kết quả:**
  - K8: fp 0.7500 → 0.0000. Giả thuyết đạt.
  - K3: fp 0.3000 → 0.3000. Không đổi, đúng dự đoán.
  - K7: fp 0.0040 → 0.0044. Không cải thiện. K7 dùng dport cố định, nên biến thể không có lợi thế so với baseline.
  - K2: detection và leaked giữ nguyên (5 gói đầu lọt, 295 gói bị chặn).
- **Trade-off** [NHÓM ĐO]: tập `seen` tăng theo lưu lượng trong một cửa sổ. Kích thước lớn nhất đo được: K2 350, K3 50, K6 350, K8 320, K7 1000 (K7 có 1000 response mỗi giây).
- **Hạn chế:** kẻ tấn công đổi được dport thì né được biến thể này [PAPER, §4.1 mô tả việc đếm theo query]. Nhưng khi đó resolver cũng không nhận gói, vì sai port.

## 3. Rℓ2 v2: mảnh sau đến trước mảnh đầu

- **Điểm yếu gốc:** baseline truncate hoặc hủy mọi gói phân mảnh, kể cả hợp lệ (K4 fp 0.7500, K9 fp 1.0000).
- **Thiết kế:** mảnh sau bị DROP nếu chưa thấy mảnh đầu cùng (src, dst, ipid) trong 30 giây [GIẢ ĐỊNH]. Mảnh đầu không bị gắn cờ ở tầng này.
- **Giả thuyết:**
  - Mảnh giả đến trước mảnh đầu thật bị bắt.
  - Mảnh giả đến sau mảnh đầu thật lọt (trade-off đã nêu trong prompt).
- **Kết quả:**
  - K4: fp 0.7500 → 0.0000, detection giữ 1.0000. Giả thuyết đạt.
  - K9, mảnh giả đến trước (20 trường hợp): bị DROP 20/20. Đạt.
  - K9, mảnh giả đến sau (10 trường hợp): lọt 10/10, `attack_forwarded` = 10. Đúng như trade-off dự đoán.
  - K9 fp: 1.0000 → 0.0000.
- **Trade-off** [NHÓM ĐO]: bảng trạng thái có kích thước lớn nhất 20 (K4) và 30 (K9). Timeout 30 giây chưa kích hoạt xóa trong các kịch bản ngắn này.

## 4. Rℓ3 v2: ranh giới nhãn và ngoại lệ glue

- **Điểm yếu gốc:** `EndsWith` không xét ranh giới nhãn, nên `evilexample.com` lọt (K5, K10). Glue hợp lệ bị báo nhầm (K10 fp 1.0).
- **Thiết kế:**
  - `within(d, o) = (d == o) or d.endswith("." + o)`.
  - Ngoại lệ glue: additional A/AAAA được chấp nhận nếu tên của nó trùng tên đích NS ở authority, nằm trong zone của NS đó, và zone có ít nhất 2 nhãn [GIẢ ĐỊNH].
- **Kết quả:**
  - K10: fp 1.0000 → 0.0000 (glue hợp lệ được chấp nhận). Detection 0.7500 → 1.0000 (5 `evilexample` và 5 `fb.com` đều bị bắt; `fb.com` là zone 1 nhãn, ngoại lệ không áp dụng).
  - K5: `evilexample.com` được bắt (attack_forwarded 5 → 0). Đạt.
  - K5: fp 0.2500 → 0.2500. Giả thuyết **chưa đạt**. Lý do: trong dữ liệu K5, glue `ns1.example.com` không đi kèm NS ở authority. Ngoại lệ yêu cầu NS hợp lệ, nên không áp dụng. Không sửa dữ liệu K5 theo quy tắc của prompt.
- **Trade-off:** rule đọc lại `ev.raw` bằng scapy cho gói có glue, nên tốn thêm thời gian. Ngoại lệ glue nới lỏng rule: kẻ tấn công vẫn có thể khai NS kèm glue giả trong zone hợp lệ [PAPER, §5 về ranh giới bailiwick].

## 5. Thời gian và bộ nhớ [NHÓM ĐO]

| kịch bản | packets | max_seen (Rℓ1 v2) | max_table (Rℓ2 v2) | thời gian baseline (ms) | thời gian improved (ms) |
|---|---|---|---|---|---|
| K2 | 350 | 350 | 0 | 369.7 | 356.0 |
| K3 | 50 | 50 | 0 | 37.1 | 37.0 |
| K4 | 100 | 20 | 20 | 56.5 | 45.5 |
| K6 | 755 | 350 | 20 | 666.1 | 590.2 |
| K7 | 5000 | 1000 | 0 | 2874.0 | 3002.5 |
| K8 | 320 | 320 | 0 | 354.6 | 336.9 |
| K9 | 120 | 5 | 30 | 67.0 | 47.2 |
| K10 | 50 | 4 | 0 | 68.6 | 87.7 |

Nhận xét: thời gian đo là toàn bộ pipeline, trong đó phần lớn là đọc PCAP bằng scapy. Chênh lệch giữa hai biến thể không nhất quán (K10 tăng, K4 giảm) và chỉ đo một lần mỗi kịch bản. Vì vậy không kết luận được chi phí riêng của rule.

## 6. Biến thể nào chưa đạt giả thuyết

- **Rℓ1 v2 trên K3:** chưa khắc phục báo nhầm vì K3 dùng cùng dport. Đúng dự đoán.
- **Rℓ1 v2 trên K7:** không cải thiện (0.0040 → 0.0044).
- **Rℓ2 v2 trên K9, mảnh giả đến sau:** lọt 10/10. Đây là trade-off đã nêu, không phải lỗi cài đặt.
- **Rℓ3 v2 trên K5:** fp không đổi (0.25), vì glue trong K5 không có NS hợp lệ ở authority.

Baseline không thay đổi: `--variant baseline` tái tạo byte-for-byte verdicts đã lưu cho K1–K6 (xem `tests/test_pipeline_variant.py`).
