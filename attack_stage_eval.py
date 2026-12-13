#!/usr/bin/env python3
"""
attack_stage_eval.py - evaluation group 2, LLM verification + final ATT&CK mapping (no LLM call).

For each GT report (data/manifest.json, strict GT v2) it reuses the SAVED Qwen answers of the final-pipeline run
(debug/final_pipeline/final/<ID>/extraction.json + meta_output.txt) and re-applies the CURRENT Python checks
(extract_report.validate_metadata / validate_attack_decisions), exactly as replay_extraction.py does, then scores:

  retrieval (LLM-visible)  candidate recall = |GT ∩ candidates| / |GT|
  LLM verification         accepted-given-candidate = |GT ∩ accepted| / |GT ∩ candidates|
                           correct rejection        = rejected non-GT candidates / non-GT candidates
                           (review-labelled techniques are left out of both)
  Python guards            GT techniques the model supported but the checks removed, and wrong ones removed
  final mapping            strict P = |accepted ∩ GT| / |accepted|, lenient P counts review labels as correct,
                           R = |accepted ∩ GT| / |GT|, F1
  evidence                 accepted GT techniques whose evidence span lies in a GT evidence chunk
  negative control N01     candidates and accepted techniques (all false)

    python attack_stage_eval.py [--out debug/attack_eval/summary]
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
from pathlib import Path
from typing import Any, Dict, List

import profiles

profiles.apply_profile("final")

import extract_report as er  # noqa: E402
import rag  # noqa: E402
from analyze_report import extract_json_strict, normalize_entities  # noqa: E402
from entity_extractor import extract_entities  # noqa: E402
from multireport_eval import evidence_chunks, load_benchmark  # noqa: E402
from validate_gt import norm  # noqa: E402

SAVED = Path("debug/final_pipeline/final")
BUNDLES = Path("debug/stix_validity/benchmark")


SAMPLE = Path("output_sample")
LEAK = Path("output_leak")  # separate label-leak set L01-L10, never pooled with P/S


def out_dir(rid: str) -> Path:
    return LEAK if rid.startswith("L") else SAMPLE


def sources(report: Dict[str, Any]):
    """(saved extraction.json, meta_output.txt, final bundle) for a benchmark (P/N) or loader (S) report."""
    rid, stem = report["id"], report["path"].stem
    if rid[0] in "SL":
        dbg = out_dir(rid) / f"{stem}_llm_debug"
        return dbg / "last_extraction.json", dbg / "meta_output.txt", out_dir(rid) / f"{stem}_stix.json"
    files = list((BUNDLES / rid).glob("*_stix.json"))
    return SAVED / rid / "extraction.json", SAVED / rid / "meta_output.txt", (files[0] if files else None)


def replay_raw_answers(text: str, stem: str, base: Path = SAMPLE) -> Dict[str, Any]:
    """
    last_extraction.json of a loader report can be missing (antivirus quarantined it: it holds live
    IoCs).  Rebuild it in memory: run_extraction on the saved RAG context with the SAVED raw Qwen
    answers (meta_output.txt, then attack_batch_NN_attempt_M.txt in call order) instead of Ollama.
    Nothing is written to debug/ or output_sample/.
    """
    import tempfile
    dbg = base / f"{stem}_llm_debug"
    answers = [(dbg / "meta_output.txt").read_text(encoding="utf-8")]
    answers += [f.read_text(encoding="utf-8") for f in sorted(dbg.glob("attack_batch_*_attempt_*.txt"))]
    queue = list(answers)

    def saved_answer(prompt: str) -> str:
        if not queue:
            raise RuntimeError(f"{stem}: replay asked for more answers than were saved")
        return queue.pop(0)

    old_dir, old_dump = er.DEBUG_DIR, er.EXTRACT_DUMP_FILE
    er.DEBUG_DIR, er.EXTRACT_DUMP_FILE = Path(tempfile.mkdtemp()), ""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            er.run_extraction(report_text=text, entities=normalize_entities(extract_entities(text)),
                              context=(base / f"{stem}_rag.txt").read_text(encoding="utf-8"),
                              call_llm=saved_answer, parse_json=extract_json_strict)
    finally:
        er.DEBUG_DIR, er.EXTRACT_DUMP_FILE = old_dir, old_dump
    if queue:
        raise RuntimeError(f"{stem}: {len(queue)} saved answer(s) left unused; replay is not the original run")
    print(f"[replay] {stem}: last_extraction.json missing, rebuilt from {len(answers)} saved Qwen answers")
    return er.get_last_extraction()


def bundle_attack_ids(path) -> set:
    if not path or not Path(path).exists():
        return set()
    out = set()
    for o in json.loads(Path(path).read_text(encoding="utf-8")).get("objects", []):
        if o.get("type") == "attack-pattern":
            for ref in o.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    out.add(ref["external_id"].upper())
    return out


def evaluate(report: Dict[str, Any]) -> Dict[str, Any]:
    rid = report["id"]
    text = report["path"].read_text(encoding="utf-8", errors="replace")
    chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
    nchunks = [norm(c) for c in chunks]
    gt = {t: set(evidence_chunks(s, chunks)) for t, s in report["strict"].items()}
    review = set(report["review"])
    extraction_file, meta_out, bundle_file = sources(report)
    if extraction_file.exists():
        saved = json.loads(extraction_file.read_text(encoding="utf-8"))
    else:
        saved = replay_raw_answers(text, report["path"].stem, out_dir(report["id"]))
    meta_form = saved["meta_form"]
    if meta_out.exists():
        try:
            meta_form = er.parse_meta_output(meta_out.read_text(encoding="utf-8"), extract_json_strict)
            meta_form.pop("_salvaged", None)
        except ValueError:
            pass  # pipeline left metadata empty for this report (saved meta_form), mirror that
    with contextlib.redirect_stdout(io.StringIO()):
        meta, _, _ = er.validate_metadata(meta_form, text, extract_entities(text))
        techniques, rejections, _ = er.validate_attack_decisions(
            saved["decisions"], text, saved["candidate_details"], meta)
    cand = {t.upper() for t in saved["candidate_details"]}
    raw = {d["technique_id"].upper() for d in saved["decisions"] if d.get("supported")}
    acc = {t["technique_id"].upper() for t in techniques}
    evid = {t["technique_id"].upper(): t.get("evidence", "") for t in techniques}
    in_bundle = bundle_attack_ids(bundle_file)
    G = set(gt)
    aligned = sorted(t for t in acc & G if any(
        norm(evid.get(t, "")).strip(" .\"'") and norm(evid.get(t, "")).strip(" .\"'") in nchunks[i - 1] for i in gt[t]))
    neg_cand = cand - G - review
    return {
        "id": rid, "role": report["role"],
        "gt": len(G), "candidates": len(cand), "raw_supported": len(raw), "accepted": len(acc),
        "gt_in_candidates": sorted(G & cand), "gt_accepted": sorted(G & acc),
        "gt_lost_by_llm": sorted((G & cand) - raw), "gt_lost_by_guards": sorted((G & raw) - acc),
        "gt_not_retrieved": sorted(G - cand),
        "neg_candidates": len(neg_cand), "neg_rejected": len(neg_cand - acc),
        "neg_removed_by_guards": len((neg_cand & raw) - acc),
        "review_accepted": sorted(acc & review), "wrong_accepted": sorted(acc - G - review),
        "evidence_aligned": aligned,
        "bundle_matches_replay": in_bundle == acc if in_bundle else None,
    }


def pct(a: int, b: int) -> str:
    return "–" if not b else f"{100 * a / b:.1f}%"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("debug/attack_eval/summary"))
    args = ap.parse_args()
    ap_sets = {"benchmark": lambda r: r["id"][0] in "PN", "loader": lambda r: r["id"].startswith("S"),
               "all": lambda r: r["id"][0] in "PNS", "leak": lambda r: r["id"].startswith("L")}
    rows = [evaluate(r) for r in load_benchmark(include_dev=False, dev_only=False)]
    md_all = []
    for set_name, keep in ap_sets.items():
        md_all += table([r for r in rows if keep(r)], set_name)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    args.out.with_suffix(".md").write_text("\n".join(md_all), encoding="utf-8")
    print("\n".join(md_all))
    return 0


def table(rows: List[Dict[str, Any]], set_name: str) -> List[str]:
    pos = [r for r in rows if r["role"] != "negative_control"]
    S = lambda k: sum(len(r[k]) if isinstance(r[k], list) else r[k] for r in pos)  # noqa: E731
    gt, cand_hit, acc_gt = S("gt"), S("gt_in_candidates"), S("gt_accepted")
    acc, rev = S("accepted"), S("review_accepted")
    p = acc_gt / acc if acc else 0.0
    rc = acc_gt / gt if gt else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    neg = [r for r in rows if r["role"] == "negative_control"]
    md = [f"# Nhóm 2b [{set_name}]: kiểm chứng bằng LLM và ánh xạ ATT&CK cuối", "",
          f"{len(pos)} báo cáo có nhãn, {gt} kỹ thuật strict GT (nhãn review không tính vào mẫu số). "
          "Câu trả lời Qwen lấy từ lần chạy pipeline cuối, bộ kiểm tra Python là code hiện tại (không gọi lại LLM).", "",
          "| Bước | Chỉ số | Giá trị |", "|---|---|---|",
          f"| Truy hồi (đưa vào LLM) | GT có trong tập ứng viên | {pct(cand_hit, gt)} ({cand_hit}/{gt}) |",
          f"| LLM kiểm chứng | GT ứng viên được chấp nhận | {pct(acc_gt, cand_hit)} ({acc_gt}/{cand_hit}) |",
          f"| LLM kiểm chứng | ứng viên sai bị từ chối | {pct(S('neg_rejected'), S('neg_candidates'))} ({S('neg_rejected')}/{S('neg_candidates')}) |",
          f"| Python kiểm tra | GT bị loại sau khi LLM chấp nhận | {S('gt_lost_by_guards')} |",
          f"| Python kiểm tra | kỹ thuật sai bị loại sau khi LLM chấp nhận | {S('neg_removed_by_guards')} |",
          f"| Kết quả cuối | Recall | {pct(acc_gt, gt)} ({acc_gt}/{gt}) |",
          f"| Kết quả cuối | Precision (strict) | {pct(acc_gt, acc)} ({acc_gt}/{acc}) |",
          f"| Kết quả cuối | Precision (tính cả nhãn review) | {pct(acc_gt + rev, acc)} ({acc_gt + rev}/{acc}) |",
          f"| Kết quả cuối | F1 (strict) | {f1:.3f} |",
          f"| Bằng chứng | GT chấp nhận có bằng chứng nằm trong đoạn GT | {pct(S('evidence_aligned'), acc_gt)} ({S('evidence_aligned')}/{acc_gt}) |",
          f"| Đối chứng âm N01 | ứng viên / kỹ thuật được chấp nhận (đều sai) | "
          f"{sum(r['candidates'] for r in neg)} / {sum(r['accepted'] for r in neg)} |", "",
          "| Báo cáo | GT | Ứng viên | GT trong ứng viên | GT chấp nhận | Sai | Review | Bằng chứng khớp |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['id']} | {r['gt']} | {r['candidates']} | {len(r['gt_in_candidates'])} | {len(r['gt_accepted'])} | "
                  f"{len(r['wrong_accepted'])} | {len(r['review_accepted'])} | {len(r['evidence_aligned'])} |")
    md += ["", "GT không vào được tập ứng viên: " + "; ".join(f"{r['id']} {','.join(r['gt_not_retrieved'])}"
                                                           for r in pos if r["gt_not_retrieved"]),
           "", "GT là ứng viên nhưng LLM từ chối: " + "; ".join(f"{r['id']} {','.join(r['gt_lost_by_llm'])}"
                                                            for r in pos if r["gt_lost_by_llm"]),
           "", "GT bị bộ kiểm tra Python loại: " + ("; ".join(f"{r['id']} {','.join(r['gt_lost_by_guards'])}"
                                                           for r in pos if r["gt_lost_by_guards"]) or "không có"),
           "", "Bundle khớp kết quả dựng lại: " + str({r["id"]: r["bundle_matches_replay"] for r in rows}), "", ""]
    return md


if __name__ == "__main__":
    raise SystemExit(main())
