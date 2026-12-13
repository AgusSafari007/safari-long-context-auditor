"""The security test matrix sent to Savant alongside the repository.

This is a compact, authorization-focused checklist distilled from hands-on
bug-bounty practice: the bugs that pay are rarely visible in one file. A
route looks fine until you follow the call into the service layer and see
the query has no owner filter; a list endpoint looks fine until you compare
it with the detail endpoint that trusts the id in the URL. Tracing those
chains is exactly the long-context work Savant is asked to do.
"""

MATRIX = """\
SECURITY TEST MATRIX — AUTHORIZATION & OBJECT ACCESS

For every route/endpoint and every function reachable from it, trace the full
chain across files: route -> auth middleware/decorator -> handler -> service
-> query/store access -> response. Then test:

1. IDOR / broken object-level authorization
   - An object id from the URL/body is used to fetch, update or delete a
     record without verifying the record belongs to the caller.
   - Compare list endpoints (usually filtered by caller) with detail,
     update, delete and download endpoints (often not).
   - Check every verb separately: a safe GET does not make DELETE safe.

2. Missing authentication
   - A route reachable without a session/token, especially admin, export,
     debug or internal endpoints.
   - Auth enforced by convention (a decorator some routes forget) rather
     than by default.

3. Mass assignment
   - Request JSON/form data passed wholesale into a model update/create,
     letting the caller set fields like is_admin, role, owner_id,
     tenant_id, balance or verified.
   - Look for explicit allowlists; their absence is the signal.

4. Cross-tenant leakage
   - tenant_id / account_id / workspace_id taken from the request instead
     of the caller's session, or queries missing the tenant filter.
   - Aggregates, reports, exports and search are common leak points.

5. Ownership checks that exist but are wrong
   - Check performed on a different object than the one mutated.
   - Check compares against a client-supplied user id.
   - Check present in one code path (e.g. web) but absent in a parallel
     path (e.g. API v2, mobile, background job).

Reasoning rules:
- Follow function calls into other files before judging a route safe or
  vulnerable; the check (or its absence) is usually one hop away.
- Treat framework defaults skeptically: state what the code actually does.
- A candidate needs an evidence chain with file:line citations for each
  hop. If a hop cannot be confirmed from the provided code, say so and
  lower the confidence instead of guessing.
- Also list paths you checked and found correctly protected, so a human
  reviewer can see coverage, not just hits.
- These are CANDIDATES for human verification, not confirmed findings.
  Never claim a vulnerability is proven; explain how to verify it safely
  with the reviewer's own test accounts.
"""

PATTERNS = [
    "idor",
    "broken_object_level_authorization",
    "missing_authentication",
    "mass_assignment",
    "cross_tenant_leakage",
    "other",
]

OUTPUT_SCHEMA = """\
Respond with ONE JSON object and nothing else (no markdown fences):

{
  "candidates": [
    {
      "title": "short human-readable title",
      "pattern": "idor | broken_object_level_authorization | missing_authentication | mass_assignment | cross_tenant_leakage | other",
      "severity_guess": "critical | high | medium | low",
      "confidence": 0.0,
      "locations": [
        {"file": "path/from/repo/root.py", "line": 42, "role": "route | handler | service | query | auth | model"}
      ],
      "evidence_chain": "route X (file:line) calls Y (file:line) which queries Z (file:line) with no owner/tenant filter",
      "why_vulnerable": "what an attacker with their own account could do, and whose data is affected",
      "verify_steps": ["safe manual verification step using two test accounts"],
      "false_positive_notes": "what would make this candidate wrong (e.g. a check in middleware not shown)"
    }
  ],
  "safe_paths_checked": [
    {"file": "path.py", "line": 10, "note": "why this path is correctly protected"}
  ],
  "coverage_notes": "what you could not determine from the provided code"
}

Rules:
- confidence is a number between 0 and 1.
- Every candidate must cite at least one file:line location, and the
  evidence_chain must name the hops with their file:line references.
- Do not invent files, functions or line numbers. Only cite code you saw.
- If you find no candidates, return an empty candidates list.
"""


def build_prompt(file_index: str, rendered_context: str, chunk_note: str = "") -> str:
    return (
        "You are an expert application-security auditor performing an "
        "authorization review of the repository below. The ENTIRE repository "
        "is provided in this single request so you can trace data flow across "
        "files. Use the test matrix, then return candidates in the required "
        "JSON format.\n\n"
        + MATRIX
        + "\n"
        + OUTPUT_SCHEMA
        + ("\n" + chunk_note + "\n" if chunk_note else "")
        + "\nREPOSITORY FILE INDEX:\n"
        + file_index
        + "\n\nREPOSITORY SOURCE (line numbers are the real file lines):\n\n"
        + rendered_context
    )
