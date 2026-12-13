"""Command-line interface.

Usage:
    safari-auditor <repo-path> [--out DIR] [--model MODEL]
                   [--env-file PATH] [--token-budget N] [--dry-run]

--dry-run builds the context and prints statistics without calling the API
(useful for checking what would be sent, and for CI smoke tests).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import DEFAULT_MODEL, SubQClient, SubQError
from .context import DEFAULT_TOKEN_BUDGET, chunk_files, collect_repo, render_context
from .matrix import build_prompt
from .report import merge_reports, parse_report, render_markdown


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safari-auditor",
        description=(
            "Audit a whole repository for cross-file authorization bugs "
            "with one long-context SubQ Savant request."
        ),
    )
    parser.add_argument("path", help="path to the repository to audit")
    parser.add_argument("--out", default="audit-output", help="output directory")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="SubQ model id")
    parser.add_argument("--env-file", default=None, help="env file with SUBQ_API_KEY")
    parser.add_argument(
        "--token-budget",
        type=int,
        default=DEFAULT_TOKEN_BUDGET,
        help="max estimated context tokens per API call",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="build context and print stats; do not call the API",
    )
    parser.add_argument(
        "--save-prompt",
        action="store_true",
        help="also write the exact prompt(s) sent, for inspection",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    ctx = collect_repo(args.path)
    if not ctx.files:
        print(f"No auditable source files found under {args.path}", file=sys.stderr)
        return 2

    chunks = chunk_files(ctx.files, token_budget=args.token_budget)
    print(
        f"Collected {len(ctx.files)} files "
        f"({ctx.total_lines} lines, ~{ctx.est_tokens:,} est. tokens); "
        f"{len(ctx.skipped)} skipped; {len(chunks)} API call(s) planned."
    )

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.dry_run:
        manifest = {
            "target": str(ctx.root),
            "files": [
                {"path": f.rel_path, "lines": f.line_count, "est_tokens": f.est_tokens}
                for f in ctx.files
            ],
            "skipped": [{"path": p, "reason": r} for p, r in ctx.skipped],
            "chunks": [[f.rel_path for f in chunk] for chunk in chunks],
        }
        (out_dir / "dry-run-manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        print(f"Dry run only. Manifest written to {out_dir / 'dry-run-manifest.json'}")
        return 0

    try:
        client = (
            SubQClient.from_env_file(args.env_file, model=args.model)
            if args.env_file
            else SubQClient(model=args.model)
        )
    except SubQError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    file_index = ctx.file_index()
    reports = []
    total_prompt_tokens = 0
    total_completion_tokens = 0
    model_used = args.model

    for idx, chunk in enumerate(chunks, start=1):
        chunk_note = ""
        if len(chunks) > 1:
            chunk_note = (
                f"NOTE: this is chunk {idx} of {len(chunks)}. The file index "
                "lists the whole repository, but source is included only for "
                "this chunk. If a chain leads into a file outside this chunk, "
                "report the candidate with lowered confidence and name the "
                "missing hop in false_positive_notes."
            )
        prompt = build_prompt(file_index, render_context(chunk), chunk_note)
        if args.save_prompt:
            (out_dir / f"prompt-chunk-{idx}.txt").write_text(prompt, encoding="utf-8")
        print(f"Calling Savant (chunk {idx}/{len(chunks)}, {len(chunk)} files)...")
        try:
            result = client.chat(prompt)
        except SubQError as exc:
            print(f"API error on chunk {idx}: {exc}", file=sys.stderr)
            return 1
        model_used = result.model
        total_prompt_tokens += int(result.usage.get("prompt_tokens", 0) or 0)
        total_completion_tokens += int(result.usage.get("completion_tokens", 0) or 0)
        reports.append(parse_report(result.content))

    report = merge_reports(reports)
    meta = {
        "target": str(ctx.root),
        "model": model_used,
        "files_audited": len(ctx.files),
        "lines_audited": ctx.total_lines,
        "est_context_tokens": ctx.est_tokens,
        "api_calls": len(chunks),
        "prompt_tokens": total_prompt_tokens,
        "completion_tokens": total_completion_tokens,
    }

    (out_dir / "report.json").write_text(
        json.dumps({"meta": meta, **report.to_dict()}, indent=2), encoding="utf-8"
    )
    (out_dir / "report.md").write_text(render_markdown(report, meta), encoding="utf-8")
    print(
        f"Done: {len(report.candidates)} candidate(s). "
        f"Report: {out_dir / 'report.md'}"
    )
    for cand in report.candidates:
        loc = cand.primary_location
        print(f"  - [{cand.pattern}] {cand.title} ({loc}, conf {cand.confidence:.2f})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
