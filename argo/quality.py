"""Quality report (A2) — pair real-world triager accept-rate with benchmark proximity recall.

The accept-rate is sourced from the **Fleece** registry via ``argo feedback`` and lives only in the
local ledger — it is never bundled with the public repo. Recall comes from the latest
``benchmark_report.json``. The benchmark score basis travels with the reported value.
"""

from __future__ import annotations

import json
from pathlib import Path


def quality_report(ledger, *, program_name: str | None = None,
                   benchmark_report_path=None) -> dict:
    """Pair accept-rate (from the ledger) with benchmark recall (from a report file, if given)."""
    ar = ledger.accept_rate(program_name)
    bench = None
    if benchmark_report_path:
        p = Path(benchmark_report_path)
        if p.exists():
            try:
                rep = json.loads(p.read_text(encoding="utf-8-sig"))
                t = rep.get("totals", {})
                bench = {"suite": rep.get("suite"),
                         "score_basis": rep.get("score_basis", "cwe_file_line_proximity"),
                         "recall": t.get("recall"),
                         "precision": t.get("precision"), "f1": t.get("f1"),
                         "cases": t.get("cases")}
            except (json.JSONDecodeError, OSError):
                bench = None
    basis = (bench or {}).get("score_basis")
    if basis == "cwe_file_line_proximity":
        benchmark_note = ("CWE/file/line proximity recall. Proximity is not reviewed issue "
                          "coverage; unmatched candidates are not confirmed false positives. ")
    elif basis == "human_issue_adjudication":
        benchmark_note = "reviewed issue coverage. "
    else:
        benchmark_note = "recall unavailable. "
    return {
        "accept_rate": ar,                  # real-world human precision proxy
        "benchmark": bench,                 # automatic proximity scores unless basis says otherwise
        "headline": {
            "real_world_accept_rate": ar.get("accept_rate"),
            "real_world_n": ar.get("judged"),
            "benchmark_recall": (bench or {}).get("recall"),
            "benchmark_recall_basis": (bench or {}).get("score_basis"),
        },
        "note": ("Real-world triager accept-rate (precision proxy) paired with benchmark "
                 + benchmark_note + "n = judged findings; small samples are noisy. Feedback "
                 "originates in the Fleece registry and is never published from the public repo."),
    }


def write_quality(ledger, runs_dir, *, program_name: str | None = None) -> dict:
    """Compute the quality report (using the latest benchmark in ``runs_dir`` if present) and write
    it to ``<runs_dir>/quality.json``. Returns the report."""
    runs_dir = Path(runs_dir)
    bench = runs_dir / "benchmark_report.json"
    rep = quality_report(ledger, program_name=program_name,
                         benchmark_report_path=bench if bench.exists() else None)
    runs_dir.mkdir(parents=True, exist_ok=True)
    (runs_dir / "quality.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
    return rep
