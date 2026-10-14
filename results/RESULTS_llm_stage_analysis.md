# LLM verification stage — error analysis of the e2e v1 runs

Source: saved runs in `debug/e2e/` (9 positive reports + N01; P10 aborted for both configs).
Scripts: `llm_stage_analysis.py` (classification), `guard_replay.py` (offline replay of
`extract_report.validate_attack_decisions` on the saved Qwen decisions; the unchanged code
reproduces all 10/10 saved final lists per config). No LLM was re-run.

## Where correct candidates are lost (mg_all_bge: 35 strict GT candidates)

| outcome | count |
|---|---|
| accepted | 20 |
| Qwen supported=false, locator (matched_chunk) pointed to a wrong chunk | 6 |
| Qwen supported=false, locator pointed to the right chunk | 5 |
| Qwen supported=true, rejected by a Python check | 4 |

Baseline: 13 accepted / 25; 8 Qwen false (5 wrong locator), 4 Python-rejected.
T1105 Ingress Tool Transfer is lost in 6 of 9 reports (both configs).

Python rejections of correct answers come from (a) the T1105 guard requiring both a
transfer verb AND a remote-source word ("proceeds to retrieve another malware" fails),
(b) model evidence that is not verbatim as a whole although it contains a long verbatim
window (the trimming step only runs when the whole passage is verbatim).

## What is wrongly accepted (mg_all_bge: 64 wrong + 3 review of 87 accepted)

* 25 of the non-GT accepts are resource-development / reconnaissance techniques, mostly
  T1587.001 Develop Capabilities: Malware, T1588.001 Obtain Capabilities: Malware,
  T1588.002 Tool, accepted because a report mentions malware at all.
* 28 non-GT accepts reuse an evidence passage that also supports another accepted
  technique (the prompt forbids this unless the passage shows both).
* Many evidences do not show the behaviour at all (e.g. T1562.001 on "HydraPoS and
  AbaddonPoS account for roughly 71% of all ATM/PoS malware detections").
* N01: 2 accepts (T1656, T1566) on a rhetorical question.

## Offline what-if of Python-side changes (test set, optimistic)

| variant | config | final | strict | aligned | wrong | precision | recall |
|---|---|---|---|---|---|---|---|
| current | baseline | 54 | 13 | 7 | 41 | 24.1% | 22.8% |
| current | mg_all_bge | 87 | 20 | 13 | 64 | 23.0% | 35.1% |
| window (longest verbatim >=8-word window of model evidence) | mg_all_bge | 91 | 21 | 14 | 66 | 23.1% | 36.8% |
| t1105_verb (T1105 guard: verb only) | mg_all_bge | 88 | 21 | 14 | 64 | 23.9% | 36.8% |
| no_resdev (T1587.001/T1588.001/T1588.002 need develop/acquire cue) | mg_all_bge | 81 | 20 | 13 | 58 | 24.7% | 35.1% |
| all three | mg_all_bge | 86 | 22 | 15 | 60 | 25.6% | 38.6% |
| all three | baseline | 56 | 16 | 8 | 40 | 28.6% | 28.1% |

## Conclusion

The deterministic checks explain only a few points. The dominant errors are Qwen's own
decisions: ~74% of accepted techniques are not strict GT, and 11 of 35 correct candidates
are answered supported=false (6 of them with a locator pointing at the wrong chunk).
Improving the LLM stage needs prompt / context changes (and LLM re-runs), developed on
dev reports and confirmed once on the test set.
