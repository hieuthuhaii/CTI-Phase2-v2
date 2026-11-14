# Nhóm 2a: truy hồi ATT&CK (Recall@3 tại các đoạn có nhãn)

Recall@3 = kỹ thuật GT nằm trong Top-3 (sau ngưỡng điểm) của ít nhất một đoạn chứa câu bằng chứng của nó. Candidate recall = kỹ thuật GT có mặt trong tập ứng viên đưa vào LLM. Micro gộp theo kỹ thuật, macro trung bình theo báo cáo.

| Tập | Cấu hình | GT | Recall@3 micro | Recall@3 macro | Candidate recall micro | Ứng viên/báo cáo | Thời gian/báo cáo |
|---|---|---|---|---|---|---|---|
| P (10 báo cáo cũ) | Baseline (rag.py, pipeline cũ) | 69 | 30.4% (21/69) | 25.6% | 47.8% | 20.3 | 4 s |
| P (10 báo cáo cũ) | RAG cuối (đa mức + bge-reranker + ngưỡng) | 69 | 47.8% (33/69) | 44.3% | 62.3% | 21.6 | 279 s |
| S (20 báo cáo loader) | Baseline (rag.py, pipeline cũ) | 249 | 28.5% (71/249) | 30.8% | 54.2% | 33.1 | 17 s |
| S (20 báo cáo loader) | RAG cuối (đa mức + bge-reranker + ngưỡng) | 249 | 43.0% (107/249) | 45.6% | 63.1% | 33.0 | 755 s |
| Gộp 30 báo cáo | Baseline (rag.py, pipeline cũ) | 318 | 28.9% (92/318) | 29.1% | 52.8% | 28.8 | 12 s |
| Gộp 30 báo cáo | RAG cuối (đa mức + bge-reranker + ngưỡng) | 318 | 44.0% (140/318) | 45.2% | 62.9% | 29.2 | 596 s |

Kiểm định McNemar chính xác (Baseline (rag.py, pipeline cũ) so với RAG cuối (đa mức + bge-reranker + ngưỡng)), Recall@3 theo từng kỹ thuật GT:
- P (10 báo cáo cũ): chỉ baseline đúng 5, chỉ RAG cuối đúng 17, p = 0.017
- S (20 báo cáo loader): chỉ baseline đúng 18, chỉ RAG cuối đúng 54, p = 2.6e-05
- Gộp 30 báo cáo: chỉ baseline đúng 23, chỉ RAG cuối đúng 71, p = 7.3e-07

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
| S01 | 19 | 3/19 | 8/19 |
| S02 | 15 | 3/15 | 8/15 |
| S03 | 16 | 1/16 | 7/16 |
| S04 | 19 | 6/19 | 6/19 |
| S05 | 16 | 7/16 | 7/16 |
| S06 | 11 | 4/11 | 5/11 |
| S07 | 8 | 1/8 | 3/8 |
| S08 | 8 | 4/8 | 4/8 |
| S09 | 4 | 2/4 | 3/4 |
| S10 | 17 | 8/17 | 8/17 |
| S11 | 13 | 3/13 | 5/13 |
| S12 | 4 | 2/4 | 3/4 |
| S13 | 10 | 5/10 | 3/10 |
| S14 | 19 | 4/19 | 4/19 |
| S15 | 17 | 4/17 | 9/17 |
| S16 | 7 | 0/7 | 2/7 |
| S17 | 10 | 2/10 | 6/10 |
| S18 | 5 | 2/5 | 2/5 |
| S19 | 18 | 1/18 | 5/18 |
| S20 | 13 | 9/13 | 9/13 |