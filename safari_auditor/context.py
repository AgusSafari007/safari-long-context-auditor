"""Repository context builder.

Walks a local repository, selects source files worth auditing, and renders
them into ONE line-numbered context string that SubQ Savant can reason over
in a single request. Cross-file bugs (route in one file, query in another)
only become visible when the model sees the whole repo at once, which is
exactly what Savant's multi-million-token context makes practical.

Selection rules:
- extension allowlist for source/config files;
- directory denylist (vendor, node_modules, build output, VCS, venvs);
- a small .gitignore implementation (fnmatch patterns, negation supported);
- binary detection (NUL byte or undecodable content);
- per-file and total size caps, with a manifest of everything skipped.

Chunking: if the rendered context exceeds the token budget, files are packed
by top-level directory into as few chunks as possible. Every chunk carries
the full repo file index (names only) so the model can flag references that
need cross-chunk verification instead of silently dropping them.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".go", ".rb", ".php", ".cs",
    ".rs", ".swift", ".scala", ".pl", ".pm", ".lua",
    ".c", ".h", ".cpp", ".cc", ".hpp",
    ".sql", ".graphql", ".gql",
    ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".html", ".htm", ".vue", ".svelte",
    ".sh", ".bash",
}

# Files without a useful extension that still matter for an audit.
SPECIAL_FILENAMES = {
    "Dockerfile", "Makefile", "Gemfile", "Rakefile",
    "requirements.txt", "composer.json", "package.json",
    "go.mod", "Cargo.toml",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components",
    "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache",
    ".pytest_cache", "dist", "build", "out", "target", ".next", ".nuxt",
    "coverage", ".idea", ".vscode", "tmp", "temp",
}

DEFAULT_MAX_FILE_BYTES = 512_000
DEFAULT_TOKEN_BUDGET = 3_000_000  # leaves room for prompt + output in 4M ctx


@dataclass
class SourceFile:
    rel_path: str
    text: str
    line_count: int

    @property
    def est_tokens(self) -> int:
        return estimate_tokens(self.text)


@dataclass
class RepoContext:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)

    @property
    def total_lines(self) -> int:
        return sum(f.line_count for f in self.files)

    @property
    def est_tokens(self) -> int:
        return sum(f.est_tokens for f in self.files)

    def file_index(self) -> str:
        """Names-only index of the whole repo (cheap, fits in every chunk)."""
        lines = [f"- {f.rel_path} ({f.line_count} lines)" for f in self.files]
        return "\n".join(lines)


def estimate_tokens(text: str) -> int:
    """Rough heuristic: ~4 chars per token for source code."""
    return max(1, len(text) // 4)


class Gitignore:
    """Minimal .gitignore matcher: comments, dir patterns, globs, negation."""

    def __init__(self, patterns: list[str]):
        self.rules: list[tuple[str, bool, bool]] = []  # (pattern, negated, dir_only)
        for raw in patterns:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            dir_only = line.endswith("/")
            line = line.strip("/")
            if line:
                self.rules.append((line, negated, dir_only))

    @classmethod
    def load(cls, root: Path) -> "Gitignore":
        patterns: list[str] = []
        gi = root / ".gitignore"
        if gi.is_file():
            try:
                patterns = gi.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                patterns = []
        return cls(patterns)

    def is_ignored(self, rel_path: str, is_dir: bool = False) -> bool:
        ignored = False
        parts = rel_path.split("/")
        for pattern, negated, dir_only in self.rules:
            if dir_only and not is_dir and not self._matches_dir(pattern, parts):
                continue
            if self._matches(pattern, rel_path, parts):
                ignored = not negated
        return ignored

    @staticmethod
    def _matches_dir(pattern: str, parts: list[str]) -> bool:
        # A dir-only pattern ignores everything under a matching directory.
        for i in range(len(parts) - 1):
            if fnmatch.fnmatch(parts[i], pattern):
                return True
        return False

    @staticmethod
    def _matches(pattern: str, rel_path: str, parts: list[str]) -> bool:
        if "/" in pattern:
            return fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(
                rel_path, pattern + "/*"
            )
        return any(fnmatch.fnmatch(part, pattern) for part in parts)


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def collect_repo(
    root: str | Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> RepoContext:
    """Walk `root` and collect auditable source files."""
    root = Path(root).resolve()
    ctx = RepoContext(root=root)
    ignore = Gitignore.load(root)

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""

        kept_dirs = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in SKIP_DIRS:
                ctx.skipped.append((rel + "/", "denylisted directory"))
                continue
            if ignore.is_ignored(rel, is_dir=True):
                ctx.skipped.append((rel + "/", "gitignored"))
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            path = current / name
            if ignore.is_ignored(rel):
                ctx.skipped.append((rel, "gitignored"))
                continue
            if name not in SPECIAL_FILENAMES and path.suffix.lower() not in SOURCE_EXTENSIONS:
                ctx.skipped.append((rel, "extension not audited"))
                continue
            try:
                data = path.read_bytes()
            except OSError as exc:
                ctx.skipped.append((rel, f"unreadable: {exc.strerror or exc}"))
                continue
            if len(data) > max_file_bytes:
                ctx.skipped.append((rel, f"too large ({len(data)} bytes)"))
                continue
            if _is_binary(data):
                ctx.skipped.append((rel, "binary"))
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                ctx.skipped.append((rel, "not utf-8"))
                continue
            ctx.files.append(
                SourceFile(
                    rel_path=rel,
                    text=text,
                    line_count=text.count("\n") + (0 if text.endswith("\n") or not text else 1),
                )
            )

    ctx.files.sort(key=lambda f: f.rel_path)
    return ctx


def render_file(f: SourceFile) -> str:
    """Render one file with 1-based line numbers the model can cite."""
    lines = f.text.splitlines()
    numbered = "\n".join(f"{i:>5}| {line}" for i, line in enumerate(lines, start=1))
    return f"===== FILE: {f.rel_path} ({f.line_count} lines) =====\n{numbered}\n"


def render_context(files: list[SourceFile]) -> str:
    return "\n".join(render_file(f) for f in files)


def chunk_files(
    files: list[SourceFile], token_budget: int = DEFAULT_TOKEN_BUDGET
) -> list[list[SourceFile]]:
    """Pack files into as few chunks as possible under the token budget.

    Files are grouped by top-level directory first so that a route and the
    service it calls usually land in the same chunk; oversized groups are
    split greedily. A single file larger than the budget gets its own chunk
    (the API will reject it and the caller can raise the cap or split).
    """
    if not files:
        return []

    groups: dict[str, list[SourceFile]] = {}
    for f in files:
        top = f.rel_path.split("/")[0] if "/" in f.rel_path else "(root)"
        groups.setdefault(top, []).append(f)

    chunks: list[list[SourceFile]] = []
    current: list[SourceFile] = []
    current_tokens = 0

    def flush() -> None:
        nonlocal current, current_tokens
        if current:
            chunks.append(current)
            current = []
            current_tokens = 0

    for top in sorted(groups):
        for f in groups[top]:
            if current and current_tokens + f.est_tokens > token_budget:
                flush()
            current.append(f)
            current_tokens += f.est_tokens
    flush()
    return chunks
