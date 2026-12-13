"""Parse Savant's JSON answer into a structured report (JSON + Markdown)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .matrix import PATTERNS


@dataclass
class Location:
    file: str
    line: int
    role: str = ""

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Candidate:
    title: str
    pattern: str
    severity_guess: str
    confidence: float
    locations: list[Location]
    evidence_chain: str
    why_vulnerable: str
    verify_steps: list[str] = field(default_factory=list)
    false_positive_notes: str = ""

    @property
    def primary_location(self) -> Location | None:
        return self.locations[0] if self.locations else None

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "pattern": self.pattern,
            "severity_guess": self.severity_guess,
            "confidence": self.confidence,
            "locations": [
                {"file": loc.file, "line": loc.line, "role": loc.role}
                for loc in self.locations
            ],
            "evidence_chain": self.evidence_chain,
            "why_vulnerable": self.why_vulnerable,
            "verify_steps": self.verify_steps,
            "false_positive_notes": self.false_positive_notes,
        }


@dataclass
class Report:
    candidates: list[Candidate] = field(default_factory=list)
    safe_paths_checked: list[dict] = field(default_factory=list)
    coverage_notes: str = ""
    parse_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "candidates": [c.to_dict() for c in self.candidates],
            "safe_paths_checked": self.safe_paths_checked,
            "coverage_notes": self.coverage_notes,
            "parse_warnings": self.parse_warnings,
        }


def _extract_json(text: str) -> dict | None:
    """Find the JSON object in model output (tolerates fences/prose)."""
    text = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidates = []
    if fenced:
        candidates.append(fenced.group(1))
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    candidates.append(text)
    for blob in candidates:
        try:
            parsed = json.loads(blob)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _coerce_confidence(value: object) -> float:
    try:
        conf = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.5
    if conf > 1:  # model answered in percent
        conf = conf / 100.0
    return max(0.0, min(1.0, conf))


def _parse_candidate(raw: object, warnings: list[str]) -> Candidate | None:
    if not isinstance(raw, dict):
        warnings.append("dropped non-object candidate")
        return None
    locations: list[Location] = []
    for loc in raw.get("locations", []) or []:
        if not isinstance(loc, dict):
            continue
        try:
            line = int(loc.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        locations.append(
            Location(
                file=str(loc.get("file", "")).strip(),
                line=line,
                role=str(loc.get("role", "")).strip(),
            )
        )
    title = str(raw.get("title", "")).strip() or "Untitled candidate"
    if not locations:
        warnings.append(f"candidate without locations kept but flagged: {title}")
    pattern = str(raw.get("pattern", "other")).strip().lower()
    if pattern not in PATTERNS:
        pattern = "other"
    steps = raw.get("verify_steps", []) or []
    if isinstance(steps, str):
        steps = [steps]
    return Candidate(
        title=title,
        pattern=pattern,
        severity_guess=str(raw.get("severity_guess", "medium")).strip().lower() or "medium",
        confidence=_coerce_confidence(raw.get("confidence", 0.5)),
        locations=locations,
        evidence_chain=str(raw.get("evidence_chain", "")).strip(),
        why_vulnerable=str(raw.get("why_vulnerable", "")).strip(),
        verify_steps=[str(s) for s in steps],
        false_positive_notes=str(raw.get("false_positive_notes", "")).strip(),
    )


def parse_report(model_text: str) -> Report:
    report = Report()
    data = _extract_json(model_text)
    if data is None:
        report.parse_warnings.append("could not extract JSON from model output")
        report.coverage_notes = model_text[:2000]
        return report

    seen: set[tuple[str, str, int]] = set()
    for raw in data.get("candidates", []) or []:
        cand = _parse_candidate(raw, report.parse_warnings)
        if cand is None:
            continue
        primary = cand.primary_location
        key = (cand.pattern, primary.file if primary else "", primary.line if primary else 0)
        if key in seen:
            report.parse_warnings.append(f"duplicate candidate dropped: {cand.title}")
            continue
        seen.add(key)
        report.candidates.append(cand)

    safe = data.get("safe_paths_checked", []) or []
    report.safe_paths_checked = [s for s in safe if isinstance(s, dict)]
    report.coverage_notes = str(data.get("coverage_notes", "")).strip()
    report.candidates.sort(key=lambda c: -c.confidence)
    return report


def merge_reports(reports: list[Report]) -> Report:
    """Merge per-chunk reports, deduping candidates by pattern+location."""
    merged = Report()
    seen: set[tuple[str, str, int]] = set()
    for rep in reports:
        for cand in rep.candidates:
            primary = cand.primary_location
            key = (cand.pattern, primary.file if primary else "", primary.line if primary else 0)
            if key in seen:
                continue
            seen.add(key)
            merged.candidates.append(cand)
        merged.safe_paths_checked.extend(rep.safe_paths_checked)
        merged.parse_warnings.extend(rep.parse_warnings)
        if rep.coverage_notes:
            merged.coverage_notes += rep.coverage_notes + "\n"
    merged.candidates.sort(key=lambda c: -c.confidence)
    return merged


def render_markdown(report: Report, meta: dict | None = None) -> str:
    meta = meta or {}
    lines: list[str] = []
    lines.append("# Safari Long-Context Auditor — candidate report")
    lines.append("")
    lines.append(
        "> These are **candidates for human verification**, not confirmed "
        "findings. Each one needs a manual check with your own test accounts "
        "before it is treated as a real vulnerability."
    )
    lines.append("")
    if meta:
        lines.append("## Run")
        lines.append("")
        for key in ("target", "model", "files_audited", "lines_audited",
                    "est_context_tokens", "api_calls", "prompt_tokens",
                    "completion_tokens"):
            if key in meta:
                lines.append(f"- **{key}**: {meta[key]}")
        lines.append("")

    lines.append(f"## Candidates ({len(report.candidates)})")
    lines.append("")
    if not report.candidates:
        lines.append("No candidates returned for this run.")
        lines.append("")
    for i, cand in enumerate(report.candidates, start=1):
        lines.append(f"### {i}. {cand.title}")
        lines.append("")
        lines.append(
            f"- **Pattern**: `{cand.pattern}`  |  **Severity guess**: "
            f"{cand.severity_guess}  |  **Confidence**: {cand.confidence:.2f}"
        )
        if cand.locations:
            locs = ", ".join(
                f"`{loc}`" + (f" ({loc.role})" if loc.role else "")
                for loc in cand.locations
            )
            lines.append(f"- **Locations**: {locs}")
        lines.append("")
        if cand.evidence_chain:
            lines.append(f"**Evidence chain.** {cand.evidence_chain}")
            lines.append("")
        if cand.why_vulnerable:
            lines.append(f"**Why it matters.** {cand.why_vulnerable}")
            lines.append("")
        if cand.verify_steps:
            lines.append("**Verify manually:**")
            for step in cand.verify_steps:
                lines.append(f"1. {step}")
            lines.append("")
        if cand.false_positive_notes:
            lines.append(f"**Could be a false positive if:** {cand.false_positive_notes}")
            lines.append("")

    if report.safe_paths_checked:
        lines.append(f"## Paths checked and found protected ({len(report.safe_paths_checked)})")
        lines.append("")
        for safe in report.safe_paths_checked:
            loc = f"{safe.get('file', '')}:{safe.get('line', '')}"
            lines.append(f"- `{loc}` — {safe.get('note', '')}")
        lines.append("")

    if report.coverage_notes:
        lines.append("## Coverage notes")
        lines.append("")
        lines.append(report.coverage_notes)
        lines.append("")

    if report.parse_warnings:
        lines.append("## Parse warnings")
        lines.append("")
        for warning in report.parse_warnings:
            lines.append(f"- {warning}")
        lines.append("")

    return "\n".join(lines)
