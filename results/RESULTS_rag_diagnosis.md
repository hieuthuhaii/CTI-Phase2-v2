# Chẩn đoán tầng RAG: kỹ thuật đúng bị mất ở đâu

Chạy 2026-10-16, `diag_selection.py`; log `debug/diag_selection.txt`, chi tiết `debug/diag_selection.json`.
Cấu hình chẩn đoán: bản cuối hiện tại (`rag_multigran` mg_all + `BAAI/bge-reranker-base` + ngưỡng logit ≥ 0),
bộ test P01–P10, 69 kỹ thuật strict. Không dùng LLM.

## Phân loại

| Loại | Số kỹ thuật | Ý nghĩa |
|---|---|---|
| ALIGNED | 34 | Có trong candidate, đúng chunk evidence |
| RANK_GT3 (+ có trong candidate qua chunk khác: 9) | 29 | Có trong pool ở chunk evidence nhưng CrossEncoder xếp hạng > 3 |
| NOT_IN_POOL (+ qua chunk khác: 1) | 6 | Pool dense ở chunk evidence không có |
| BELOW_FLOOR | 0 | Ngưỡng logit ≥ 0 không loại nhầm kỹ thuật nào |
| BUDGET_CUT | 0 | Ngân sách context không còn cắt kỹ thuật đúng nào |

## 29 kỹ thuật thua ở bước xếp hạng chia làm hai nhóm

**A. Bị chen lấn, 10 kỹ thuật.** CrossEncoder chấm là liên quan (logit > 0) nhưng có ít nhất 3 kỹ thuật
khác trong cùng chunk được chấm cao hơn. Ví dụ: P08 T1574.001 (logit 5,34, hạng 4), P03 T1204.001
(4,18, hạng 5), P10 T1113 (2,75, hạng 7), P07 T1562.001 (2,48), P05 T1059.004 (2,38), P01 T1036.008 (1,45).
6/10 kỹ thuật này đứng **hạng 1 trong một câu hoặc mệnh đề** của chunk.

**B. CrossEncoder chấm sai, 19 kỹ thuật.** Logit ≤ 0 ở chunk evidence; nhiều kỹ thuật đứng hạng > 10.
Ví dụ: P08 T1105 (−7,97, hạng 29), P04 T1656 (−6,76, hạng 59), P10 T1027 (−5,51), P01 T1211 (−4,78),
P02 T1586.001 (−4,3). T1105 (Ingress Tool Transfer) thuộc nhóm này ở nhiều bài.

## NOT_IN_POOL, 6 kỹ thuật
P03 T1218.005, P04 T1204.002, P05 T1496, P07 T1105, P08 T1036.004, P08 T1573.
Theo `bm25_probe.py`, BM25 đưa được 4 kỹ thuật trong số này vào pool (P03 T1218.005, P04 T1204.002,
P07 T1105, P08 T1036.004).

## Ước lượng các quy tắc chọn khác (trước ngân sách, cùng ngưỡng logit ≥ 0)

| Quy tắc | GT aligned | Tổng số kỹ thuật được chọn (10 bài) |
|---|---|---|
| top-3 mỗi chunk (hiện tại) | 34/69 | 223 |
| top-5 mỗi chunk | 38/69 | 305 (+37%) |
| top-1 mỗi câu/mệnh đề | 34/69 | 202 (−9%) |
| top-2 mỗi câu/mệnh đề | 40/69 | 298 (+34%) |

## Kết luận

1. Ngân sách context và ngưỡng điểm không làm mất kỹ thuật đúng nào: hướng 3 (xếp lại khi cắt ngân sách) không cần làm.
2. Đổi quy tắc chọn chỉ cứu được nhóm A (tối đa khoảng +6), và phải trả bằng khoảng 34% candidate thêm.
3. Nhóm lớn nhất là nhóm B (19/35 kỹ thuật bị sót): CrossEncoder chấm điểm sai cho miền CTI. Đây là nơi
   có nhiều dư địa nhất (hướng 5: đầu vào tốt hơn cho CrossEncoder; hướng 6: fine-tune).
4. BM25 xử lý được 4/6 kỹ thuật không vào pool.
Lưu ý: đây là chẩn đoán trên bộ test; mọi thay đổi chọn theo kết quả này cần được kiểm trên bộ dev hoặc held-out.

## Hướng 1: chấm điểm CrossEncoder theo định nghĩa ATT&CK (2026-10-16), không đạt

`MG_TECH_SCORE` trong `rag_multigran.py` (mặc định `field`, không đổi). Đánh giá ở tầng candidate trên bộ dev
(`ce_scoring_eval.py`, log `debug/ce_scoring_dev*.txt`). Quy tắc đặt trước: chỉ áp dụng nếu aligned recall
trên dev tăng và số candidate tăng không quá 20%.

| Chế độ | Aligned (dev, 24 GT) | Số candidate |
|---|---|---|
| `field` + ngưỡng 0 (hiện tại) | **18** | 69 |
| `def_max` + ngưỡng 0 | 17 | 68 |
| `def_only` + ngưỡng 0 | 5 | 21 |
| `def_only`, không ngưỡng | 8 | 93 |

Kết luận: `bge-reranker-base` khớp câu báo cáo cụ thể với **procedure example** (cũng là câu cụ thể) tốt hơn
nhiều so với **định nghĩa trừu tượng** của kỹ thuật. Đổi văn bản đầu vào không sửa được nhóm B. Muốn sửa nhóm B
cần một reranker hiểu miền CTI hơn: fine-tune trên các cặp (procedure example, kỹ thuật) của MITRE, hoặc một
reranker lớn hơn. Cả hai đều cần GPU để khả thi. Không chạy trên bộ test.
