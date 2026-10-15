# End-to-end result v1 — candidates through the LLM (extract mode)

Run: 2026-10-14/15, `e2e_eval.py`; raw output `debug/e2e/` and `debug/e2e_eval.txt`
(first session log `debug/e2e_eval_run1.txt`). LLM: qwen2.5:7b via Ollama, temperature 0,
`extract_report.run_extraction` unchanged; procedure examples omitted from the context
(extract mode). Only the retrieval layer differs.

Configs: `baseline` = rag.py (Table 5); `mg_all_bge` = candidate-v1 (rag_multigran,
chunk+sentence+clause, BAAI/bge-reranker-base).

P10 failed for BOTH configs in the metadata call (Ollama: "prediction aborted, token
repeat limit reached"); that prompt does not depend on the RAG context and temperature
is 0, so a rerun fails the same way. Scores below cover the 9 other positive reports
(57 strict GT techniques) and N01.

| metric | baseline | mg_all_bge |
|---|---|---|
| candidate recall (micro) | 43.9% (25/57) | 61.4% (35/57) |
| FINAL recall (micro) | 22.8% (13/57) | 35.1% (20/57) |
| FINAL recall (macro) | 27.1% | 31.8% |
| FINAL evidence-aligned (micro) | 12.3% (7/57) | 22.8% (13/57) |
| FINAL precision, strict | 24.1% (13/54) | 23.0% (20/87) |
| FINAL precision, lenient (+review) | 24.1% | 26.4% (23/87) |
| final techniques / report | 6.0 | 9.7 |
| GT candidates rejected by the LLM | 12 of 25 | 15 of 35 |
| N01 final techniques (all false) | 0 | 2 |
| time per report (retrieval + LLM) | 1027 s | 1562 s |

Paired exact McNemar on FINAL strict hits: only baseline 4
(P02:T1586.001, P05:T1190, P07:T1562.001, P08:T1572), only mg_all_bge 11, p = 0.12.

## Reading

1. The candidate-level gain carries through the LLM: final recall 22.8% -> 35.1% at
   the same strict precision (~23-24%); not significant on 57 techniques (p = 0.12).
2. The LLM stage is now the larger bottleneck: it rejects ~45% of the correct
   candidates it receives (12/25, 15/35), and ~3 of 4 accepted techniques are not strict GT.
3. The LLM filters the negative control well (N01: 36-41 candidates -> 0-2 accepted).
4. More candidates cost time: +52% per report.
5. Robustness: one report (P10) aborts in the metadata call for any retrieval
   configuration; the ATT&CK stage never runs for it.

## Update 2026-10-16: P10 recovered, all 10 positive reports

P10 was rerun with the Ollama repeat-loop retry (`OLLAMA_REPEAT_RETRY`, analyze_report.py);
the metadata call looped again for both configs and succeeded on the retry
(`repeat_penalty` 1.15). The step-1 switches were OFF for this rerun, so P10 is
comparable with the other v1 runs. Log: `debug/e2e_eval_p10.txt`.

| metric (10 reports, 69 strict) | baseline | mg_all_bge |
|---|---|---|
| candidate recall (micro) | 47.8% (33/69) | 63.8% (44/69) |
| FINAL recall (micro) | 26.1% (18/69) | 37.7% (26/69) |
| FINAL recall (macro) | 28.6% | 33.6% |
| FINAL evidence-aligned (micro) | 14.5% (10/69) | 27.5% (19/69) |
| FINAL precision, strict | 28.1% (18/64) | 25.7% (26/101) |
| FINAL precision, lenient | 28.1% | 28.7% |
| final techniques / report | 6.4 | 10.1 |
| N01 final techniques | 0 | 2 |
| time per report | 1003 s | 1571 s |

Exact McNemar on FINAL strict hits: only baseline 5, only mg_all_bge 13, p = 0.096.

Offline replay of the step-1 verification fixes on the same saved decisions
(`guard_replay.py`, all three switches on; v1 reproduces 11/11):

| | baseline v1 | baseline fixed | mg_all_bge v1 | mg_all_bge fixed |
|---|---|---|---|---|
| FINAL recall | 26.1% | 30.4% | 37.7% | 42.0% |
| FINAL precision strict | 28.1% | 31.8% | 25.7% | 28.2% |
| evidence-aligned hits | 10 | 11 | 19 | 22 |
