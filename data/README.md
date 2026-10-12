# CTI ATT&CK Ground-Truth Benchmark v2

Knowledge base: **MITRE ATT&CK Enterprise 18.1**

## Final composition

- 10 core positive Enterprise CTI reports: P01-P10
- 1 negative control: N01
- Strict GT techniques across P01-P10: **69**
- REVIEW mappings across P01-P10: **27**

## Changes from v1

- Removed Android/Mobile-only reports from the core Enterprise benchmark.
- Removed the multi-family Q1-2025 roundup and replaced it with focused Enterprise campaign reports.
- Retained the CrowdStrike maturity article only as a negative control.
- Tightened three borderline mappings:
  - P02 T1105 -> REVIEW (initial-delivery download)
  - P05 T1021.004 -> REVIEW (SSH brute-force does not prove a successful SSH session)
  - P06 T1105 -> REVIEW (initial-delivery ZIP download)
- Added:
  - P07 Charming Kitten / BellaCiao
  - P08 APT31 Russia
  - P09 UAT-6382 / Trimble Cityworks
  - P10 China APT India/Hong Kong
- P10's duplicate second half was removed only for benchmark hygiene; no semantic rewriting was done.
- P10's Android paragraph remains in source text but is intentionally not labeled as Enterprise GT.

## Label policy

`strict_gt`: the report itself describes the defining ATT&CK behavior.

`review`: plausible mapping, but a defining condition is missing, uncertain, or only implied.

Only `strict_gt` enters the recall denominator.

## Chunk alignment

Do not freeze chunk numbers in GT. `baseline_eval.py` should use the exact current
`rag.split_cti_chunks()` and derive evidence chunks from the verbatim evidence spans
stored in each GT JSON.

A strict GT technique is Evidence-Aligned if **any** retained provenance/field hit
comes from a chunk containing one of that technique's evidence spans.

## Recommended reporting

Primary:
- Macro Candidate Recall
- Macro Evidence-Aligned Recall

Also:
- Micro Candidate Recall
- Micro Evidence-Aligned Recall
- Candidate count per report
- Runtime per report
- N01 candidate/noise behavior separately
