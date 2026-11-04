#!/bin/bash
# Run the final pipeline on each report of data/sample_loader into output_sample (resumable).
cd /h/CTI-Phase2-v2 || exit 1
export PYTHONIOENCODING=utf-8 HF_HUB_OFFLINE=1
PY=/c/CTI-Phase2/.venv/Scripts/python.exe
OUT=output_sample
for f in data/sample_loader/*.txt; do
  stem=$(basename "$f" .txt)
  if [ -e "$OUT/${stem}_stix.json" ]; then echo "[skip] $stem"; continue; fi
  echo "[run ] $(date +%H:%M) $stem"
  marker=$(mktemp); start=$(date +%s)
  "$PY" pipeline.py --file "$f" --output-dir "$OUT" > "$OUT/${stem}_run.log" 2>&1
  rc=$?
  mkdir -p "$OUT/${stem}_llm_debug"
  find debug -maxdepth 1 -type f -newer "$marker" -exec cp {} "$OUT/${stem}_llm_debug/" \;
  rm -f "$marker"
  echo "[done] $stem rc=$rc $(( ($(date +%s) - start) / 60 )) min stix=$([ -e "$OUT/${stem}_stix.json" ] && echo yes || echo no)"
done
echo "[all ] $(date +%H:%M)"
