import json
import unittest

from safari_auditor.report import merge_reports, parse_report, render_markdown

SAMPLE = {
    "candidates": [
        {
            "title": "Order detail IDOR",
            "pattern": "idor",
            "severity_guess": "high",
            "confidence": 0.9,
            "locations": [
                {"file": "app.py", "line": 31, "role": "route"},
                {"file": "services/orders.py", "line": 10, "role": "query"},
            ],
            "evidence_chain": "app.py:31 calls services/orders.py:10 with no owner filter",
            "why_vulnerable": "any logged-in user can read another user's order",
            "verify_steps": ["log in as user A", "request user B's order id"],
            "false_positive_notes": "a middleware check could exist",
        }
    ],
    "safe_paths_checked": [
        {"file": "app.py", "line": 18, "note": "list filters by owner"}
    ],
    "coverage_notes": "auth middleware not included",
}


class ParseReportTests(unittest.TestCase):
    def test_parses_plain_json(self):
        report = parse_report(json.dumps(SAMPLE))
        self.assertEqual(len(report.candidates), 1)
        cand = report.candidates[0]
        self.assertEqual(cand.pattern, "idor")
        self.assertEqual(cand.primary_location.file, "app.py")
        self.assertEqual(cand.primary_location.line, 31)
        self.assertEqual(len(report.safe_paths_checked), 1)

    def test_parses_fenced_json_with_prose(self):
        text = "Here is the result:\n```json\n" + json.dumps(SAMPLE) + "\n```\nDone."
        report = parse_report(text)
        self.assertEqual(len(report.candidates), 1)

    def test_percent_confidence_normalized(self):
        data = json.loads(json.dumps(SAMPLE))
        data["candidates"][0]["confidence"] = 85
        report = parse_report(json.dumps(data))
        self.assertAlmostEqual(report.candidates[0].confidence, 0.85)

    def test_unknown_pattern_becomes_other(self):
        data = json.loads(json.dumps(SAMPLE))
        data["candidates"][0]["pattern"] = "sql_injection"
        report = parse_report(json.dumps(data))
        self.assertEqual(report.candidates[0].pattern, "other")

    def test_duplicate_candidates_dropped(self):
        data = json.loads(json.dumps(SAMPLE))
        data["candidates"].append(dict(data["candidates"][0]))
        report = parse_report(json.dumps(data))
        self.assertEqual(len(report.candidates), 1)
        self.assertTrue(any("duplicate" in w for w in report.parse_warnings))

    def test_garbage_output_is_tolerated(self):
        report = parse_report("no json here at all")
        self.assertEqual(report.candidates, [])
        self.assertTrue(report.parse_warnings)

    def test_sorted_by_confidence(self):
        data = json.loads(json.dumps(SAMPLE))
        second = dict(data["candidates"][0])
        second["title"] = "weaker"
        second["confidence"] = 0.3
        second["locations"] = [{"file": "x.py", "line": 1, "role": "route"}]
        data["candidates"].append(second)
        report = parse_report(json.dumps(data))
        self.assertEqual(report.candidates[0].title, "Order detail IDOR")


class MergeAndRenderTests(unittest.TestCase):
    def test_merge_dedupes_across_chunks(self):
        r1 = parse_report(json.dumps(SAMPLE))
        r2 = parse_report(json.dumps(SAMPLE))
        merged = merge_reports([r1, r2])
        self.assertEqual(len(merged.candidates), 1)

    def test_markdown_contains_candidate_and_disclaimer(self):
        report = parse_report(json.dumps(SAMPLE))
        md = render_markdown(report, {"target": "demo", "model": "m"})
        self.assertIn("candidates for human verification", md)
        self.assertIn("Order detail IDOR", md)
        self.assertIn("app.py:31", md)
        self.assertIn("Verify manually", md)


if __name__ == "__main__":
    unittest.main()
