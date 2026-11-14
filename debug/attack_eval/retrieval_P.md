# Nhóm 2a: truy hồi ATT&CK (Recall@3 tại các đoạn có nhãn)

Recall@3 = kỹ thuật GT nằm trong Top-3 (sau ngưỡng điểm) của ít nhất một đoạn chứa câu bằng chứng của nó. Candidate recall = kỹ thuật GT có mặt trong tập ứng viên đưa vào LLM. Micro gộp theo kỹ thuật, macro trung bình theo báo cáo.

| Tập | Cấu hình | GT | Recall@3 micro | Recall@3 macro | Candidate recall micro | Ứng viên/báo cáo | Thời gian/báo cáo |
|---|---|---|---|---|---|---|---|
| P (10 báo cáo cũ) | Baseline (rag.py, pipeline cũ) | 69 | 30.4% (21/69) | 25.6% | 47.8% | 20.3 | 4 s |
| P (10 báo cáo cũ) | RAG cuối (đa mức + bge-reranker + ngưỡng) | 69 | 47.8% (33/69) | 44.3% | 62.3% | 21.6 | 279 s |
| Gộp 20 báo cáo | Baseline (rag.py, pipeline cũ) | 69 | 30.4% (21/69) | 25.6% | 47.8% | 20.3 | 4 s |
| Gộp 20 báo cáo | RAG cuối (đa mức + bge-reranker + ngưỡng) | 69 | 47.8% (33/69) | 44.3% | 62.3% | 21.6 | 279 s |

Đối chứng âm N01, số ứng viên: Baseline (rag.py, pipeline cũ) 34, RAG cuối (đa mức + bge-reranker + ngưỡng) 15

| Báo cáo | GT | baseline Recall@3 | mg_all_floor0 Recall@3 |
|---|---|---|---|
| P01 | 4 | 2/4 | 2/4 |
| P02 | 2 | 0/2 | 1/2 |
| P03 | 7 | 1/7 | 1/7 |
| P04 | 4 | 0/4 | 0/4 |
| P05 | 6 | 1/6 | 1/6 |
| P06 | 7 | 2/7 | 6/7 |
| P07 | 7 | 2/7 | 4/7 |
| P08 | 13 | 4/13 | 7/13 |
| P09 | 7 | 2/7 | 4/7 |
| P10 | 12 | 7/12 | 7/12 |