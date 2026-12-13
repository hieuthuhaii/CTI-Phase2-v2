"""Which reports' IoC sets change under the current extract_report rules (saved Qwen answers, no LLM call)."""
import contextlib, csv, io, json
import attack_stage_eval as ase
import extract_report as er
from analyze_report import extract_json_strict
from entity_extractor import extract_entities
from multireport_eval import load_benchmark
from ioc_label_sheet import from_stix, norm
labels = {(r["report_id"], r["value"]): r["label"] for r in csv.DictReader(open("data/ioc_gt/labels.csv", encoding="utf-8-sig"))}
for rep in load_benchmark(include_dev=False, dev_only=False):
    rid = rep["id"]; text = rep["path"].read_text(encoding="utf-8", errors="replace")
    ext, meta_out, bundle = ase.sources(rep)
    saved = json.loads(ext.read_text(encoding="utf-8")) if ext.exists() else ase.replay_raw_answers(text, rep["path"].stem)
    mf = saved["meta_form"]
    if meta_out.exists():
        try:
            mf = er.parse_meta_output(meta_out.read_text(encoding="utf-8"), extract_json_strict); mf.pop("_salvaged", None)
        except ValueError:
            pass
    with contextlib.redirect_stdout(io.StringIO()):
        meta, _, _ = er.validate_metadata(mf, text, extract_entities(text))
    kinds = {"file:hashes.'SHA-256'": "sha256", "file:hashes.'SHA-1'": "sha1", "file:hashes.MD5": "md5",
             "ipv4-addr:value": "ipv4", "domain-name:value": "domain", "url:value": "url"}
    new = {n for n in (norm(kinds.get(i["path"], "?"), i["value"]) for i in meta["iocs"]) if n}
    old = set(from_stix(bundle)) if bundle else set()
    if new != old:
        add = sorted(new - old); rem = sorted(old - new)
        print(rid, "added", [(t, v[:12], labels.get((rid, v), "?")) for t, v in add],
              "removed", [(t, v[:12], labels.get((rid, v), "?")) for t, v in rem])
