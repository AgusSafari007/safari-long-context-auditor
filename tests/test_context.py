import tempfile
import unittest
from pathlib import Path

from safari_auditor.context import (
    Gitignore,
    SourceFile,
    chunk_files,
    collect_repo,
    estimate_tokens,
    render_file,
)


def _write(root: Path, rel: str, content) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


class CollectRepoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_collects_source_and_skips_noise(self):
        _write(self.root, "app.py", "print('hi')\n")
        _write(self.root, "pkg/mod.js", "const x = 1;\n")
        _write(self.root, "node_modules/dep/index.js", "module.exports = 1;\n")
        _write(self.root, "image.png", b"\x89PNG\x00\x01")
        _write(self.root, "notes.md", "# not audited\n")
        ctx = collect_repo(self.root)
        paths = [f.rel_path for f in ctx.files]
        self.assertEqual(paths, ["app.py", "pkg/mod.js"])
        skipped = dict(ctx.skipped)
        self.assertIn("node_modules/", skipped)
        self.assertEqual(skipped["image.png"], "extension not audited")

    def test_binary_with_source_extension_is_skipped(self):
        _write(self.root, "weird.py", b"\x00\x01\x02binary")
        ctx = collect_repo(self.root)
        self.assertEqual(ctx.files, [])
        self.assertEqual(dict(ctx.skipped)["weird.py"], "binary")

    def test_gitignore_respected_with_negation(self):
        _write(self.root, ".gitignore", "ignored/\n*.gen.py\n!keep.gen.py\n")
        _write(self.root, "ignored/a.py", "x = 1\n")
        _write(self.root, "skip.gen.py", "x = 1\n")
        _write(self.root, "keep.gen.py", "x = 1\n")
        _write(self.root, "main.py", "x = 1\n")
        ctx = collect_repo(self.root)
        paths = [f.rel_path for f in ctx.files]
        self.assertIn("main.py", paths)
        self.assertIn("keep.gen.py", paths)
        self.assertNotIn("skip.gen.py", paths)
        self.assertNotIn("ignored/a.py", paths)

    def test_line_count_and_rendering(self):
        _write(self.root, "a.py", "one\ntwo\nthree")
        ctx = collect_repo(self.root)
        f = ctx.files[0]
        self.assertEqual(f.line_count, 3)
        rendered = render_file(f)
        self.assertIn("FILE: a.py", rendered)
        self.assertIn("1| one", rendered)
        self.assertIn("3| three", rendered)

    def test_oversized_file_skipped(self):
        _write(self.root, "big.py", "x = 1\n" * 100)
        ctx = collect_repo(self.root, max_file_bytes=50)
        self.assertEqual(ctx.files, [])
        self.assertIn("too large", dict(ctx.skipped)["big.py"])


class GitignoreTests(unittest.TestCase):
    def test_dir_pattern(self):
        gi = Gitignore(["build/"])
        self.assertTrue(gi.is_ignored("build", is_dir=True))
        self.assertTrue(gi.is_ignored("build/out.py"))
        self.assertFalse(gi.is_ignored("src/build.py"))

    def test_glob_pattern(self):
        gi = Gitignore(["*.pyc"])
        self.assertTrue(gi.is_ignored("pkg/mod.pyc"))
        self.assertFalse(gi.is_ignored("pkg/mod.py"))


class ChunkTests(unittest.TestCase):
    def _file(self, path: str, chars: int) -> SourceFile:
        text = "x" * chars
        return SourceFile(rel_path=path, text=text, line_count=1)

    def test_single_chunk_when_under_budget(self):
        files = [self._file("a.py", 400), self._file("b.py", 400)]
        chunks = chunk_files(files, token_budget=1000)
        self.assertEqual(len(chunks), 1)

    def test_splits_over_budget(self):
        files = [self._file(f"f{i}.py", 4000) for i in range(5)]  # ~1000 tok each
        chunks = chunk_files(files, token_budget=2500)
        self.assertGreaterEqual(len(chunks), 2)
        for chunk in chunks:
            total = sum(f.est_tokens for f in chunk)
            self.assertLessEqual(total, 2500 + 1000)  # one file may straddle

    def test_empty_input(self):
        self.assertEqual(chunk_files([], token_budget=100), [])

    def test_estimate_tokens(self):
        self.assertEqual(estimate_tokens("x" * 400), 100)
        self.assertEqual(estimate_tokens(""), 1)


if __name__ == "__main__":
    unittest.main()
