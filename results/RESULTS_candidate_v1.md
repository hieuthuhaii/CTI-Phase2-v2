# ATT&CK candidate retrieval — frozen result v1

Frozen: 2026-10-13, git tag `candidate-v1`.
Benchmark: GT v2 (`data/manifest.json`, `data/ground_truth/P01-P10.json`), 10 positive
Enterprise reports, 69 strict GT techniques; N01 negative control. Knowledge base:
MITRE ATT&CK Enterprise 18.1, Chroma `ab_test/mitre_chroma_mask`, all-MiniLM-L6-v2.
Dev report used to choose the configuration: `data/thesis_report.txt` (not in the test set).
No parameter was tuned on P01-P10.

Raw output: `debug/benchmark_msmarco.txt|json`, `debug/benchmark_bge.txt|json`.
Reproduce: `python multireport_eval.py --configs baseline,rerank_k15,mg_all --tag msmarco`
and `python multireport_eval.py --configs rerank_k15,mg_all --rerank-model BAAI/bge-reranker-base --tag bge`.

## Configurations

| name | module | retrieval |
|---|---|---|
| baseline | `rag.py` (thesis Table 5) | 2-sentence chunk -> MiniLM top-3 fields -> object -> relationship target_ref |
| rerank_k15 | `rag_rerank.py` | dense pool 15/channel -> CrossEncoder -> top-3 fields per chunk |
| mg_all | `rag_multigran.py` | chunk + sentence + clause queries, dense pool 15/unit/channel -> CrossEncoder -> top-3 techniques per chunk |

Downstream (dedup, relationship resolution, compact context, 24,000-char budget) is identical.

## Results (test set P01-P10)

| metric | baseline | rerank_k15 ms-marco | mg_all ms-marco | rerank_k15 bge | **mg_all bge** |
|---|---|---|---|---|---|
| Macro Candidate Recall | 49.3% | 40.6% | 57.1% | 42.5% | **57.4%** |
| Macro Evidence-Aligned Recall | 25.6% | 23.1% | 33.7% | 28.8% | **44.3%** |
| Micro Candidate Recall | 47.8% | 39.1% | 60.9% | 44.9% | **62.3%** |
| Micro Evidence-Aligned Recall | 30.4% (21/69) | 24.6% | 39.1% | 30.4% | **47.8% (33/69)** |
| Micro matched-chunk aligned | 26.1% | 21.7% | 31.9% | 27.5% | **40.6%** |
| Mean candidates / report | 20.4 | 25.1 | 28.0 | 20.9 | 25.9 |
| Retrieval seconds, 11 reports (CPU) | 49 | 249 | 763 | 1463 | 3469 |
| N01 candidates | 34 | 28 | 35 | 25 | 38 |

Evidence-Aligned = candidate in the budgeted context AND a retained provenance chunk
contains a strict evidence span (data/README.md).

## Paired tests (exact McNemar, per strict technique, aligned_any)

| A vs B | only A | only B | p |
|---|---|---|---|
| baseline vs mg_all bge | 5 | 17 | 0.017 |
| rerank_k15 bge vs mg_all bge | 0 | 12 | 0.0005 |
| mg_all ms-marco vs mg_all bge | 8 | 14 | 0.29 |
| baseline vs rerank_k15 bge | 7 | 7 | 1.00 |
| baseline vs mg_all ms-marco | 8 | 14 | 0.29 |
| rerank_k15 ms-marco vs mg_all ms-marco | 5 | 15 | 0.041 |

## Conclusions

1. Chosen configuration: **mg_all + BAAI/bge-reranker-base**; significantly better than
   the Table-5 baseline (p = 0.017).
2. The gain comes from multi-granularity queries; CrossEncoder reranking alone
   (rerank_k15) is not better than the baseline with either model.
3. A dev-only gain did not transfer: rerank_k15 ms-marco went 6 -> 9 aligned on the dev
   report but is below the baseline on the test set.
4. Limits: >50% of strict techniques still missed; no configuration suppresses
   candidates on N01; retrieval costs ~5 min/report on CPU.

Correction (2026-10-14, `bm25_probe.py`): the "pool aligned (no budget)" metric above is
measured AFTER the per-chunk Top-3 selection, not on the raw dense pool. The raw mg_all
dense pool (Top-15 per unit and channel, before the CrossEncoder) already contains
63/69 = 91.3% of the strict techniques at their evidence chunks. The bottleneck is the
CrossEncoder ranking / Top-3 selection, not dense recall.

## Supplementary experiment: hybrid BM25 + dense (2026-10-14)

Pre-registered go/no-go (`bm25_probe.py`): raw pool strict recall at evidence chunks
dense 91.3% -> dense+BM25 97.1% (+5.8 points >= +5 threshold) -> full run.
Config `mg_all_bm25` (= mg_all + BM25 Top-15 per unit and channel, bge-reranker-base).
Raw output: `debug/benchmark_bge_bm25.txt|json`.

| metric | mg_all bge | mg_all_bm25 bge |
|---|---|---|
| Macro Evidence-Aligned Recall | 44.3% | 48.4% |
| Micro Evidence-Aligned Recall | 47.8% (33/69) | 52.2% (36/69) |
| Micro Candidate Recall | 62.3% | 63.8% |
| Mean candidates / report | 25.9 | 26.1 |
| N01 candidates | 38 | 36 |

McNemar: mg_all bge vs hybrid 2 vs 5, p = 0.45 (not significant);
baseline vs hybrid 5 vs 20, p = 0.004. Retrieval time of the hybrid run is not
comparable (4 threads, shared CPU with the end-to-end run).
Treated as an exploratory result: second experiment on the same test set.
