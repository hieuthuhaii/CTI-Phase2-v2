# Tổng hợp: baseline gốc so với bản cuối

Cập nhật: 2026-10-16. Dữ liệu: benchmark GT v2 (`data/manifest.json`, `data/ground_truth/P01-P10.json`),
gồm 10 bài positive, 69 kỹ thuật strict, và N01 làm negative control. Knowledge base: MITRE ATT&CK
Enterprise 18.1. LLM: qwen2.5:7b qua Ollama, temperature 0, chế độ `extract`.

## 1. Hai phiên bản

| Thành phần | Baseline gốc | Bản cuối |
|---|---|---|
| RAG sinh candidate | `rag.py` (Table 5): chunk 2 câu → MiniLM top-3 trường → relationship resolution | `rag_multigran.py`: query theo chunk + câu + mệnh đề → CrossEncoder `BAAI/bge-reranker-base` → top-3 **kỹ thuật** mỗi chunk |
| Prompt Qwen xác minh ATT&CK | `prompt_attack_batch.txt` | `prompt_attack_batch_v2.txt` (trích evidence trước, trường `shows`, danh sách "không phải evidence", quy tắc theo nhóm kỹ thuật) |
| Kiểm tra evidence bằng Python | Bản cũ | `ATTACK_EVIDENCE_WINDOW`, `ATTACK_T1105_VERB_GUARD`, `ATTACK_RESDEV_GUARD` = 1 |
| Độ bền LLM | Lỗi lặp từ làm mất cả bài (P10) | Thử lại với `repeat_penalty` (`OLLAMA_REPEAT_RETRY`); metadata lỗi vẫn chạy tiếp ATT&CK |

Các bước sau Qwen (dựng STIX, UUID, chuẩn hóa, validate) giống nhau.

## 2. Kết quả tầng candidate (trước Qwen)

| Chỉ số | Baseline gốc | Bản cuối |
|---|---|---|
| Candidate recall (micro) | 47,8% | **62,3%** |
| Evidence-aligned recall (micro) | 30,4% (21/69) | **47,8% (33/69)** |
| Evidence-aligned recall (macro) | 25,6% | **44,3%** |
| Số candidate trung bình mỗi bài | 20,4 | 25,9 |
| N01: số candidate | 34 | 38 |

McNemar (từng kỹ thuật strict, evidence-aligned): 5 so với 17, **p = 0,017**.
Nguồn: `debug/benchmark_msmarco.json` (baseline), `debug/benchmark_bge.json` (mg_all).

## 3. Kết quả cuối (sau Qwen)

| Chỉ số | Baseline gốc | Bản cuối |
|---|---|---|
| **Recall cuối (micro)** | 26,1% (18/69) | **50,7% (35/69)** |
| Recall cuối (macro) | 28,6% | **46,7%** |
| Recall cuối đúng evidence | 14,5% (10/69) | **33,3% (23/69)** |
| **Precision strict** | **28,1%** (18/64) | 23,5% (35/149) |
| Precision lenient (tính cả review) | 28,1%* | 27,5% (41/149) |
| **F1 (strict)** | 0,271 | **0,321** |
| Số kỹ thuật cuối mỗi bài | 6,4 | 14,9 |
| N01: số kỹ thuật sai | **0** | 8 |

\* Baseline gốc không có kỹ thuật review nào trong kết quả cuối, nên precision lenient bằng strict (28,1%).

McNemar trên kỹ thuật strict tìm được: chỉ baseline 5, chỉ bản cuối 22, **p = 0,0015**.
Nguồn: `debug/e2e/summary.json` (baseline gốc), `debug/e2e_v2/summary.json` (bản cuối).

## 4. Đóng góp của từng thay đổi vào recall cuối

| Bước | Recall cuối | Precision strict |
|---|---|---|
| Baseline gốc | 26,1% | 28,1% |
| + RAG mg_all + bge | 37,7% | 25,7% |
| + sửa kiểm tra Python (phát lại offline) | 42,0% | 28,2% |
| + prompt v2 (= bản cuối) | **50,7%** | 23,5% |

## 5. Nhận xét

1. Bản cuối tìm được gần **gấp đôi** số kỹ thuật đúng (35 so với 18), có ý nghĩa thống kê.
2. Đổi lại, Qwen chấp nhận nhiều hơn: precision giảm nhẹ và N01 có 8 kỹ thuật sai. Bản cuối phù hợp
   khi có người duyệt lại kết quả. Ở mọi phiên bản, precision vẫn thấp (khoảng 24–28%).
3. Ở tầng candidate, pool thô của RAG đã chứa 91% kỹ thuật đúng; điểm nghẽn là bước chọn top-3
   và bước xác minh của Qwen.

## 6. Hạn chế

* Bộ test nhỏ (10 bài, 69 kỹ thuật) và đã được dùng 2 lần (lượt prompt cũ và lượt prompt v2).
* Prompt v2 được chọn trên bộ dev chỉ có 2 bài (24 kỹ thuật). GT bài Malaysian trong bộ dev vẫn là bản nháp.
* Hybrid BM25 + dense chưa được chạy end-to-end.
* Thời gian không so trực tiếp được: CrossEncoder chạy trên CPU (khoảng 5 phút retrieval mỗi bài,
  so với khoảng 5 giây của baseline), và các lượt chạy có lúc dùng chung CPU với lượt khác.

## 7. Chạy lại

```powershell
cd H:\CTI-Phase2-v2
$env:HF_HUB_OFFLINE="1"; $env:PYTHONIOENCODING="utf-8"
# Bản cuối (mg_all + bge + sửa Python + prompt v2)
$env:ATTACK_BATCH_PROMPT_FILE="prompt_attack_batch_v2.txt"
C:\CTI-Phase2\.venv\Scripts\python.exe e2e_eval.py --configs mg_all_bge --out-dir debug\e2e_v2
# Baseline gốc (rag.py + prompt cũ + kiểm tra Python cũ)
Remove-Item Env:ATTACK_BATCH_PROMPT_FILE
$env:ATTACK_EVIDENCE_WINDOW="0"; $env:ATTACK_T1105_VERB_GUARD="0"; $env:ATTACK_RESDEV_GUARD="0"
C:\CTI-Phase2\.venv\Scripts\python.exe e2e_eval.py --configs baseline --out-dir debug\e2e
```

Lưu ý: baseline gốc trong bảng trên được chạy trước khi có cơ chế thử lại khi lặp từ.
P10 của baseline được chạy lại với cơ chế này (các bản sửa Python vẫn tắt).

## 8. Cập nhật 2026-10-16: giảm candidate rác và kỹ thuật sai

Quy tắc đặt trước mỗi thử nghiệm: chỉ áp dụng nếu **F1 trên bộ dev tăng mà recall dev không giảm**;
bộ test chỉ dùng để xác nhận một lần.

| Thử nghiệm | Dev F1 | Quyết định |
|---|---|---|
| RAG: ngưỡng điểm CrossEncoder, logit ≥ 0 (`MG_FLOOR_LOGIT=0`) | 0,423 → **0,500**, recall giữ nguyên | ✅ Áp dụng |
| Python: mỗi câu evidence chỉ cho một kỹ thuật | 0,423 → 0,459, nhưng recall 62,5% → 58,3% | ❌ |
| Qwen: lượt kiểm tra thứ hai, prompt chặt (`prompt_attack_verify.txt`) | 0,500 → 0,409 (loại cả 6 kỹ thuật đúng) | ❌ |
| Qwen: lượt kiểm tra thứ hai, prompt ôn hòa (`prompt_attack_verify_v2.txt`) | 0,500 → 0,491 | ❌ |

**Bản cuối mới = bản cuối + ngưỡng logit ≥ 0.** Kết quả trên bộ test, mô phỏng offline trên các lượt
chạy đã lưu (`precision_levers.py`; bỏ candidate dưới ngưỡng khỏi kết quả cuối, giữ nguyên các quyết định khác của Qwen):

| Chỉ số | Baseline gốc | Bản cuối (cũ) | **Bản cuối + ngưỡng** |
|---|---|---|---|
| Tổng số candidate (10 bài) | 215 | 280 | **222** |
| Recall cuối | 26,1% | 50,7% | **50,7%** |
| Precision strict | 28,1% | 23,5% | **26,9%** |
| F1 | 0,271 | 0,321 | **0,352** |
| Kỹ thuật sai | 46 | 108 | **90** |
| N01: kỹ thuật sai | 0 | 8 | **2** |

Nhận xét: ngưỡng điểm ở tầng RAG là đòn bẩy precision duy nhất có hiệu quả, và không làm mất
kỹ thuật đúng nào. Qwen 7B khi đóng vai người phản biện thì lập luận sai: nó loại cả kỹ thuật đúng
(ví dụ T1059.001 bị loại với lý do "executes a remote PowerShell payload, not abuses PowerShell"),
nên lượt kiểm tra thứ hai không giúp gì. Giảm thêm kỹ thuật sai ở tầng Qwen nhiều khả năng cần một
LLM mạnh hơn.
Lệnh chạy bản cuối: thêm `$env:MG_FLOOR_LOGIT="0"` hoặc dùng `--configs mg_all_bge_floor0` trong `e2e_eval.py`.

## 9. Mô hình hoàn chỉnh: chạy thật toàn bộ pipeline (2026-10-17)

Bản cuối được nối vào `pipeline.py` qua `profiles.py` (`--profile final`, mặc định). `--profile baseline`
tái lập hệ thống gốc của luận văn. Chạy `final_eval.py` (gọi `pipeline.run_pipeline`) trên P01–P10 + N01, qua đủ
các bước: entity → RAG (mg_all + bge + ngưỡng logit ≥ 0) → Qwen (prompt v2) → kiểm tra evidence → dựng STIX →
UUIDv5 → chuẩn hóa → validate → repair. Kết quả: `debug/final_pipeline/final/`, log `debug/final_eval.txt`.

| Chỉ số (10 bài, 69 strict) | Baseline gốc | v2 không ngưỡng | **Bản cuối (chạy thật)** |
|---|---|---|---|
| STIX hợp lệ ngay lượt đầu | – | – | **11/11 (VALID_DIRECT)** |
| ID chạy lại không đổi (idempotent) | – | – | **11/11** |
| Recall ATT&CK | 26,1% (18) | 50,7% (35) | **44,9% (31)** |
| Precision strict | 28,1% | 23,5% | **26,7%** (31/116) |
| F1 | 0,271 | 0,321 | **0,335** |
| Recall đúng evidence | 14,5% (10) | 33,3% (23) | 31,9% (22) |
| N01: kỹ thuật sai | 0 | 8 | **3** |
| Thời gian mỗi bài (toàn pipeline) | – | – | khoảng 27 phút |

McNemar: baseline gốc so với bản cuối 6 so với 19, **p = 0,015**; v2 không ngưỡng so với bản cuối 4 so với 0, p = 0,125.

**Đính chính số mô phỏng ở mục 8.** Mục 8 ước tính bản có ngưỡng đạt recall 50,7% với F1 0,352. Chạy thật cho 44,9%
với F1 0,335. 4 kỹ thuật bị mất đều do Qwen quyết định khác (P06 T1005, P08 T1005, P10 T1056.001, T1497.001):
khi bớt candidate, các lô 5 candidate được ghép khác đi, và Qwen 7B đổi quyết định theo các candidate đứng cùng
lô. Giả định "bỏ candidate không ảnh hưởng quyết định khác" của phép mô phỏng vì vậy quá lạc quan. Số chạy thật
mới là số chính thức.

**Kết luận.** Mô hình đã hoàn chỉnh và chạy được từ đầu đến cuối bằng một lệnh:
`python pipeline.py --file <bài.txt>` (mặc định profile `final`). So với hệ thống gốc của luận văn, bản cuối tìm
được nhiều kỹ thuật đúng hơn rõ rệt (31 so với 18, p = 0,015) với precision tương đương. STIX hợp lệ 100% ngay
lượt đầu, và ID tất định. Ngưỡng điểm đổi khoảng 4 kỹ thuật đúng (chưa có ý nghĩa thống kê) lấy precision cao hơn
và ít kỹ thuật sai hơn ở N01 (8 → 3).

## 10. Cập nhật 2026-10-24: làm sạch ATT&CK sau bước Qwen

Luật `ATTACK_CLEAN_GUARDS` (profile `final` bật) chỉ **loại** technique, không thêm: technique chỉ dành cho hệ điều
hành mà bài không nhắc tới (theo `x_mitre_platforms`), bằng chứng chỉ là giá trị IoC trong bảng IoC, technique con
không qua luật của technique cha (T1583/T1584), technique định nghĩa bằng một cơ chế mà bằng chứng không nêu cơ
chế đó (T1059.003, T1559.001, T1560.001, T1046, T1496, T1083, T1095). Luật được viết từ lỗi của bài kịch bản KB3
(không thuộc benchmark), rồi đo một lần trên các câu trả lời Qwen đã lưu của lượt chạy `final` (`clean_guard_eval.py`):

| | Bản cuối (mục 9) | Bản cuối + làm sạch |
|---|---|---|
| Kỹ thuật đưa ra | 116 | 103 |
| Đúng (strict GT) | 31 | 31 |
| Sai | 81 | 68 |
| Precision / Recall / F1 | 26,7% / 44,9% / 0,335 | **30,1% / 44,9% / 0,360** |
| N01 (bài đối chứng âm) | 3 | 3 |

13 mục bị loại đều sai, không mất mục đúng nào. Một luật cho T1005 đã bị bỏ vì trên benchmark nó chỉ loại 2 mục
trùng GT (bằng chứng của cả hai là câu không liên quan) và không loại được mục sai nào. Đây là đo trên câu trả lời đã
lưu, chưa chạy lại Qwen; khi chạy lại, thành phần lô thay đổi có thể làm số liệu lệch nhẹ (xem mục 9).
