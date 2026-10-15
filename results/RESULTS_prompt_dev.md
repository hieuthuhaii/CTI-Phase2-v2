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
