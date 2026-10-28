# Đánh giá pipeline cuối theo phương pháp của STIXAgent

Phương pháp lấy từ Loh & Madisetti, *STIXAgent: A Multi-Agent Framework for Standardized Management of CTI
Reports*, Journal of Information Security 16 (2025), doi:10.4236/jis.2025.164028. Script: `stixagent_eval.py`
(kết quả chi tiết: `debug/stixagent_eval/summary.json`).

## Cách đo (giống bài báo)

1. **Điểm tuân thủ schema** = (tổng số trường − số lỗi validate) / tổng số trường × 100, dùng `jsonschema`
   Draft7Validator với golden schema của dự án; output không parse được tính 0 điểm.
2. **Lỗi theo loại**: sai regex, sai giá trị liệt kê, thiếu giá trị, lỗi JSON decode, khác.
3. **Kiểm nội dung**: trường `name` của mỗi object được tính là "có trong bài" khi `partial_ratio` (cài lại đúng
   thuật toán của fuzzywuzzy) giữa tên và văn bản bài, sau khi viết thường và bỏ dấu câu, đạt ≥ 60.
4. **Ước lượng Bayes** cho điểm trung bình: likelihood Normal, prior cho trung bình tâm 50 với độ lệch lớn như bài
   báo (ở đây dùng Normal-Inverse-Gamma liên hợp), khoảng HDI 95% từ phân phối t hậu nghiệm.

Dữ liệu: 11 bài GT (P01–P10, N01) dựng lại bằng pipeline hiện tại từ câu trả lời Qwen đã lưu của lượt chạy
`final` (không gọi lại LLM), cộng 3 kịch bản KB1–KB3. Tổng 14 bundle.

## Kết quả

| Bài | Số trường | Lỗi | Điểm tuân thủ | Object có tên | Tên có trong bài |
|---|---|---|---|---|---|
| P01 | 377 | 0 | 100,00 | 13 | 38,5% |
| P02 | 317 | 0 | 100,00 | 13 | 92,3% |
| P03 | 343 | 0 | 100,00 | 9 | 100,0% |
| P04 | 556 | 0 | 100,00 | 19 | 78,9% |
| P05 | 232 | 0 | 100,00 | 8 | 50,0% |
| P06 | 567 | 0 | 100,00 | 16 | 81,2% |
| P07 | 457 | 0 | 100,00 | 13 | 53,8% |
| P08 | 957 | 0 | 100,00 | 39 | 66,7% |
| P09 | 262 | 0 | 100,00 | 9 | 66,7% |
| P10 | 712 | 0 | 100,00 | 19 | 84,2% |
| N01 | 166 | 0 | 100,00 | 4 | 100,0% |
| KB1 | 903 | 0 | 100,00 | 41 | 95,1% |
| KB2 | 1134 | 0 | 100,00 | 34 | 52,9% |
| KB3 | 1875 | 0 | 100,00 | 71 | 90,1% |

| Chỉ số | Trung bình hậu nghiệm | SD | HDI 95% |
|---|---|---|---|
| Điểm tuân thủ schema | 99,96 | 0,37 | [99,23; 100,00] |
| Tên có trong bài | 75,02 | 5,23 | [64,65; 85,39] |

- Lỗi theo loại: **không có lỗi nào** (0 regex, 0 enumeration, 0 thiếu giá trị, 0 JSON decode). Trung bình hậu
  nghiệm 99,96 thay vì 100 chỉ do prior tâm 50 kéo nhẹ.
- Tên có trong bài theo loại object: indicator 81/81, malware 41/41, threat-actor 7/7, campaign 2/2 (100%), report
  13/14 (92,9%), **attack-pattern 94/163 (57,7%)**.

Để so sánh, bảng 2–3 của bài báo cho điểm tuân thủ khoảng 95–99 với các LLM (GPT-4o, Gemini, Llama 3, Qwen 32B,
Llama 70B) ở 40–400 bài.

## Nhận xét

- **Điểm tuân thủ 100% là do thiết kế, không phải do LLM.** STIX do Python dựng và validate 3 lớp trước khi lưu,
  nên thước đo này gần như không phân biệt được gì ở pipeline cuối. Nó chỉ có ý nghĩa khi so sánh hai cách làm,
  ví dụ với chế độ `ANALYZE_MODE=stix` (Qwen tự viết STIX, cách STIXAgent làm). So sánh đó chưa chạy (khoảng
  25–30 phút mỗi bài).
- **Tiêu chí "tên có trong bài" không đo độ đúng.** Tên attack-pattern là từ vựng của MITRE ("Ingress Tool
  Transfer") nên thường không xuất hiện nguyên văn trong bài, kể cả khi technique đúng. Đối chiếu với GT v2 trên
  10 bài P01–P10 (103 attack-pattern):

  | Tên technique | Số technique | Đúng theo GT |
  |---|---|---|
  | có trong bài (≥ 60) | 59 | 22 (37%) |
  | không có trong bài | 44 | 9 (20%) |

  Tiêu chí này chấm "đạt" cho 37 technique sai và "không đạt" cho 9 technique đúng. Các thực thể còn lại
  (malware, actor, IoC) đạt 100% vì pipeline vốn đã bắt buộc chúng phải có trong bài.
- Vì vậy nên báo cáo **cả hai**: thước đo kiểu STIXAgent cho độ hợp lệ định dạng và độ bám văn bản, và thước đo
  GT v2 cho độ đúng nội dung (ATT&CK precision 30,1%, recall 44,9%; xem `TONG_HOP_baseline_vs_ban_cuoi.md` mục 10).
- Khác biệt về quy mô: bài báo dùng 10–400 bài Talos/Microsoft và LLM qua API; ở đây 14 bundle vì Qwen 7B chạy
  cục bộ (40 phút đến 2 giờ mỗi bài). Kiểm định Kruskal–Wallis giữa các cỡ tập của bài báo không áp dụng được với
  số bài này.
