# ATT&CK verification prompt — dev-set comparison

Run 2026-10-16, `dev_e2e.py`; raw output `debug/dev_e2e/`, log `debug/dev_e2e.txt`.
Retrieval fixed: rag_multigran mg_all + BAAI/bge-reranker-base (context computed once per
report). Step-1 verification fixes ON in all variants. qwen2.5:7b, temperature 0.

Dev reports (not in the P01-P10 test set):
* DEV_thesis — `data/thesis_report.txt`, 15 strict GT (audited earlier); REVIEW/PLAUSIBLE
  techniques counted as neutral.
* DEV_malaysia — Elastic APT40 report, 9 GT = the authors' own ATT&CK list mapped to 18.1
  (DRAFT, not reviewed); the ATT&CK id lines are removed from the text. This GT is
  incomplete (e.g. "Encrypt C2 traffic using same AES key" -> T1573.001 is counted wrong),
  so its precision is a lower bound.

| variant | final | strict | aligned | wrong | precision | recall | GT answered false by Qwen |
|---|---|---|---|---|---|---|---|
| v1 (`prompt_attack_batch.txt`) | 32 | 8 | 7 | 23 | 25.0% | 33.3% | 6 |
| **v2** (`prompt_attack_batch_v2.txt`) | 47 | **15** | **13** | 31 | **31.9%** | **62.5%** | 2 |
| v2_hints (v2 + ATTACK_PASSAGE_HINTS) | 48 | 15 | 13 | 32 | 31.2% | 62.5% | 2 |

Per report: DEV_thesis v1 6/15 -> v2 11/15 (wrong 6 -> 9); DEV_malaysia v1 2/9 -> v2 4/9
(wrong 17 -> 22). Python guard rejections of correct Qwen answers on DEV_thesis: 4 -> 1.

Reading: v2 roughly doubles recall on the dev set and raises strict precision; passage
hints add nothing (and lengthen prompts), so **v2 without hints** is selected and run once
on the test set (`e2e_eval.py --configs mg_all_bge --out-dir debug/e2e_v2`,
`ATTACK_BATCH_PROMPT_FILE=prompt_attack_batch_v2.txt`). Remaining errors: Qwen still
reuses one generic passage for several techniques (11 of 22 wrong on DEV_malaysia) and
accepts some techniques on unrelated evidence (e.g. T1525 on "/list_direction").
Dev set is small (24 GT techniques): direction only, not a conclusion.

## Test-set run of the selected variant (2026-10-16)

`e2e_eval.py --configs mg_all_bge --out-dir debug/e2e_v2` with
`ATTACK_BATCH_PROMPT_FILE=prompt_attack_batch_v2.txt`, step-1/2 fixes on; P01-P10 + N01,
run once. Log `debug/e2e_v2.txt`. P10's metadata call looped and was recovered by the retry.

| (10 reports, 69 strict) | baseline v1 | mg_all_bge v1 | **mg_all_bge v2** |
|---|---|---|---|
| FINAL recall (micro) | 26.1% (18) | 37.7% (26) | **50.7% (35)** |
| FINAL recall (macro) | 28.6% | 33.6% | **46.7%** |
| FINAL evidence-aligned | 14.5% (10) | 27.5% (19) | **33.3% (23)** |
| FINAL precision strict | 28.1% (18/64) | 25.7% (26/101) | 23.5% (35/149) |
| FINAL precision lenient | 28.1% | 28.7% | 27.5% |
| F1 (strict) | 0.271 | 0.306 | **0.321** |
| final techniques / report | 6.4 | 10.1 | 14.9 |
| N01 false techniques | 0 | 2 | 8 |

Exact McNemar on FINAL strict hits: mg_all_bge v1 vs v2 1 vs 10, p = 0.012;
baseline v1 vs mg_all_bge v2 5 vs 22, p = 0.0015.
(For reference, the offline replay of v1 decisions with the step-1 fixes gave 42.0% recall /
28.2% precision, so most of the v1 -> v2 gain is the prompt.)

Reading: on the test set the v2 prompt raises final recall significantly; strict precision
does not improve (it did on the small dev set) because Qwen now accepts more techniques
(149 vs 101), and the negative control rises from 2 to 8 false techniques. Remaining
precision levers: fewer candidates (CrossEncoder score threshold), enforcing one evidence
passage per technique, a second verification pass.
