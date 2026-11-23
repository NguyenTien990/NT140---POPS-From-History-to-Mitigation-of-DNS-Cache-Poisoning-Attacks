# Ghi chú kết quả quét tham số Rℓ1

Nguồn: `results/sweep.csv` (72 cấu hình d ∈ {2,3,4,5}, w ∈ {100,200,500}, τ ∈ {3,5,10}, W ∈ {0.5,1.0}, seed = 42), sinh bởi `tools/exp_sweep.py`.
Nhãn: [NHÓM ĐO] = số nhóm tự đo; [GIẢ ĐỊNH] = suy luận hoặc quy ước của nhóm.

## 1. Bảng tóm tắt (τ = 5, W = 1.0)

| d | w | fp_k7 | counter_bits | peak_ram_kib_k7 | time_ms_k7 | cận ε·N (N = 1000) |
|---|---|---|---|---|---|---|
| 2 | 100 | 0.3898 | 6400 | 21.2 | 35.3 | 27.18 |
| 2 | 200 | 0.0626 | 12800 | 6.1 | 32.4 | 13.59 |
| 2 | 500 | 0.0004 | 32000 | 10.8 | 30.4 | 5.44 |
| 3 | 100 | 0.3238 | 9600 | 12.4 | 35.5 | 27.18 |
| 3 | 200 | 0.0272 | 19200 | 7.7 | 36.5 | 13.59 |
| 3 | 500 | 0.0000 | 48000 | 14.8 | 34.9 | 5.44 |
| 4 | 100 | 0.2794 | 12800 | 13.3 | 40.0 | 27.18 |
| 4 | 200 | 0.0140 | 25600 | 9.4 | 46.7 | 13.59 |
| 4 | 500 | 0.0000 | 64000 | 18.7 | 44.2 | 5.44 |
| 5 | 100 | 0.2492 | 16000 | 14.2 | 44.6 | 27.18 |
| 5 | 200 | 0.0040 | 32000 | 11.0 | 51.6 | 13.59 |
| 5 | 500 | 0.0000 | 80000 | 22.8 | 46.6 | 5.44 |

[NHÓM ĐO] Các cột fp_k7, counter_bits, peak_ram_kib_k7, time_ms_k7 lấy từ `results/sweep.csv`. Cột cận ε·N = (e/w)·N, [GIẢ ĐỊNH] với N = 1000 là số response nhiều nhất trong một cửa sổ W = 1.0 của K7.

## 2. Nhận xét (chỉ dựa trên số đo)

**2.1 fp_k7 theo w và d.**
- [NHÓM ĐO] Tăng w làm fp_k7 giảm mạnh. Với d = 5: 0.2492 (w = 100), 0.0040 (w = 200), 0.0000 (w = 500).
- [NHÓM ĐO] Tăng d cũng làm fp_k7 giảm, nhưng ở w = 100 chỉ giảm từ 0.39 (d = 2) xuống 0.25 (d = 5). Ở w = 200 giảm mạnh hơn, từ 0.063 xuống 0.004.
- [NHÓM ĐO] Với W = 0.5 (N ≈ 500), fp_k7 thấp hơn nhiều: d = 2, w = 100 là 0.059 so với 0.390 khi W = 1.0.

**2.2 So sánh với cận ε·N.**
- [NHÓM ĐO] Cận ε·N lớn hơn τ = 5 ở cả ba mức w (27.18, 13.59, 5.44). Nhưng báo nhầm chỉ đáng kể ở w = 100 và 200. Ở w = 500, cận 5.44 > 5 mà fp_k7 bằng 0 với d ≥ 3.
- [NHÓM ĐO] Kết luận: cận ε·N > τ không đảm bảo có báo nhầm. Cận là cận trên lý thuyết (worst case), nên không mâu thuẫn với số đo.
- [GIẢ ĐỊNH] Giải thích có thể: tải trung bình mỗi ô trong một hàng xấp xỉ N/w (1000/200 = 5; 1000/100 = 10; 1000/500 = 2). Một tên benign chỉ bị gắn cờ khi **mọi** d hàng đều vượt τ, nên fp phụ thuộc cả d và w. Cận ε·N = e·(N/w) ≈ 2,7 lần tải trung bình. Đây là suy luận từ số đo, chưa kiểm chứng riêng.

**2.3 leaked_k2 theo τ.**
- [NHÓM ĐO] leaked_k2 = τ trong cả 72 cấu hình. Dự đoán từ code (gói thứ τ+1 mới bị gắn cờ) đã khớp.
- [NHÓM ĐO] detect_k2 = (300 − τ)/300 trong cả 72 cấu hình. Sau lần phát hiện đầu, không gói tấn công nào lọt.
- [NHÓM ĐO] Đánh đổi rõ ràng: với d = 5, w = 200, W = 1.0:

| τ | leaked_k2 | detect_k2 | fp_k7 |
|---|---|---|---|
| 3 | 3 | 0.9900 | 0.1108 |
| 5 | 5 | 0.9833 | 0.0040 |
| 10 | 10 | 0.9667 | 0.0000 |

**2.4 fp_k3 không đổi theo d và w.**
- [NHÓM ĐO] Với τ = 5, W = 1.0, fp_k3 = 0.3 trong cả 12 cấu hình (d, w). Với d = 5, w = 200, fp_k3 = 0.34, 0.30, 0.20 khi τ = 3, 5, 10, khớp công thức (20 − τ)/50.
- [GIẢ ĐỊNH] Nguyên nhân là tần suất thật: `popular.example.com` có 20 response trong 1 giây, vượt τ, nên báo nhầm không do va chạm trong CMS. CMS không đếm thiếu (file 02 mục 4, tính chất 1), nên va chạm không làm giảm số đếm, chỉ có thể làm tăng.

**2.5 Chi phí.**
- [NHÓM ĐO] counter_bits = d·w·32 tăng tuyến tính, từ 6400 đến 80000 bit.
- [NHÓM ĐO] time_ms_k7 tăng theo d, từ khoảng 30–35 ms (d = 2) đến khoảng 45–52 ms (d = 5), và hầu như không đổi theo w. Với 5000 gói, Rℓ1 chạy khoảng 100 nghìn gói/giây trên máy đo này [suy ra từ số đo].
- [NHÓM ĐO] peak_ram_kib_k7 nằm trong khoảng 6–23 KiB và không đơn điệu theo d·w. Nguyên nhân [GIẢ ĐỊNH]: peak còn phụ thuộc `domain_map` (số tên bị gắn cờ, là trạng thái của Rℓ1). Cấu hình w = 100 có nhiều tên bị gắn cờ hơn nên `domain_map` lớn hơn.

## 3. Giới hạn

- Dữ liệu tổng hợp. K7 có 1000 tên với tần suất đều nhau, không phản ánh phân bố tên miền thật (thường lệch, có tên rất phổ biến).
- Máy đo: Intel Core i5-7300HQ @ 2,50 GHz, RAM 7,9 GB, Windows 11 Pro (10.0.26200), Python 3.14.7. Số thời gian phụ thuộc máy và tải nền.
- RAM đo bằng `tracemalloc`, tức là bộ nhớ đối tượng Python, không phải RAM tiến trình. Counter thực tế dùng list Python (khoảng 8 byte/ô), không phải 32 bit/ô như cột counter_bits.
- Mỗi cấu hình đo một lần, không lặp lấy trung bình, nên thời gian và RAM có nhiễu.
- Mỗi cấu hình chạy với một seed (42). Không đánh giá độ biến thiên theo seed.
- Harness đã sửa một lỗi đo trong quá trình làm (xem mục 4). File `results/sweep_before_fix.csv` là bản trước khi sửa, giữ lại để đối chiếu.
- Các số fp_k7, leaked_k2, detect_k2, fp_k3 là của Rℓ1 riêng, không phải của pipeline. Không kiểm chứng TCP fallback của resolver thật.

## 4. Lỗi đo đã sửa

[NHÓM ĐO] Lần chạy đầu, `time_ms_k7` và `peak_ram_kib_k7` bao gồm cả list `Verdict` do harness tạo cho từng gói. Với d = 5, w = 500, peak là 530 KiB, trong khi Rℓ1 chỉ cần 23 KiB. Đã đổi sang đếm số gói bị gắn cờ, không giữ danh sách. Các cột fp_k7, fp_k3, leaked_k2, detect_k2, counter_bits, N_k7 và bound_eps_n không đổi sau sửa (đã so sánh cả 72 dòng).
