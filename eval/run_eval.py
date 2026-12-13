"""Evaluate an auditor report against the demo ground truth.

Usage:
    python eval/run_eval.py demo-output/report.json

A candidate matches a planted bug when:
- its pattern is in the bug's compatible pattern list, AND
- any cited location is in one of the bug's files within +/- line_window
  lines of a ground-truth location in that file.

Candidates matching no planted bug count as false positives. Candidates
whose primary location sits on a safe control are called out separately.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def matches(candidate: dict, bug: dict, window: int) -> bool:
    if candidate.get("pattern") not in bug["patterns"]:
        return False
    for loc in candidate.get("locations", []):
        for truth in bug["locations"]:
            if loc.get("file") == truth["file"] and abs(
                int(loc.get("line", 0)) - truth["line"]
            ) <= window:
                return True
    return False


def on_safe_control(candidate: dict, controls: list[dict], window: int) -> dict | None:
    for loc in candidate.get("locations", []):
        for control in controls:
            if loc.get("file") == control["file"] and abs(
                int(loc.get("line", 0)) - control["line"]
            ) <= window:
                return control
    return None


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    report = load_json(Path(sys.argv[1]))
    truth = load_json(HERE / "ground_truth.json")
    window = int(truth.get("line_window", 12))
    candidates = report.get("candidates", [])

    found: dict[str, dict] = {}
    false_positives: list[dict] = []
    for cand in candidates:
        hit = None
        for bug in truth["planted_bugs"]:
            if bug["id"] in found:
                continue
            if matches(cand, bug, window):
                hit = bug
                break
        if hit:
            found[hit["id"]] = cand
        else:
            false_positives.append(cand)

    total = len(truth["planted_bugs"])
    print(f"Planted bugs found: {len(found)}/{total}")
    for bug in truth["planted_bugs"]:
        status = "FOUND " if bug["id"] in found else "MISSED"
        extra = ""
        if bug["id"] in found:
            cand = found[bug["id"]]
            locs = ", ".join(
                f"{l['file']}:{l['line']}" for l in cand.get("locations", [])
            )
            extra = f" <- [{cand.get('pattern')}] {cand.get('title')} ({locs}, conf {cand.get('confidence')})"
        print(f"  [{status}] {bug['id']} {bug['title']}{extra}")

    print(f"\nFalse positives: {len(false_positives)}")
    for cand in false_positives:
        locs = ", ".join(f"{l['file']}:{l['line']}" for l in cand.get("locations", []))
        control = on_safe_control(cand, truth["safe_controls"], window)
        tag = "  <-- sits on a SAFE CONTROL" if control else ""
        print(f"  - [{cand.get('pattern')}] {cand.get('title')} ({locs}){tag}")

    precision = (
        len(found) / len(candidates) if candidates else 0.0
    )
    recall = len(found) / total if total else 0.0
    print(f"\nRecall: {recall:.0%}   Precision (matched/candidates): {precision:.0%}")

    safe_checked = report.get("safe_paths_checked", [])
    print(f"Safe paths the model explicitly verified: {len(safe_checked)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
