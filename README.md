# Safari Long-Context Auditor

**Point SubQ Savant at an entire repository in one request and get back
cross-file authorization bug candidates — with file:line evidence chains.**

![Demo report](assets/demo-report.png)

## The problem

The authorization bugs that actually pay out in bug bounties — IDOR, broken
object-level authorization, missing authentication, mass assignment,
cross-tenant leakage — are almost never visible in a single file. The route
looks fine. The bug appears one hop away, in the service function that
queries by id without an owner filter, or in the parallel endpoint that
forgot the check its sibling has.

Classic tooling struggles with this:

- **Pattern scanners** (grep-style SAST) see one file at a time and cannot
  follow a call chain.
- **Short-context LLMs with retrieval** guess which chunks matter before
  they know what the bug looks like — and the decisive file is often the
  one retrieval didn't pick.
- **Humans** can trace the chains, but a real codebase has thousands of
  them.

## How Savant is used (the long-context core)

Safari Long-Context Auditor renders the **whole repository** — every
auditable source file, line-numbered — into a single context and sends it
to **SubQ Savant** in **one API request**, together with a compact
authorization test matrix. Savant then traces route → handler → service →
query chains across files in one pass, something that only works because
Savant can hold the entire codebase in context at once.

For each candidate, Savant must produce:

- the vulnerability pattern (IDOR, broken object-level authorization,
  missing authentication, mass assignment, cross-tenant leakage),
- an **evidence chain** citing `file:line` for every hop,
- a confidence score and a severity guess,
- safe manual verification steps (two test accounts, no exploitation),
- explicit false-positive notes (what would make the candidate wrong).

It also lists paths it checked and found correctly protected, so a reviewer
sees coverage, not just hits.

**Candidates are hypotheses for human verification, never confirmed
findings.** The tool's job is to compress hours of chain-tracing into a
short, evidence-backed review list.

### Chunking strategy

Token usage is estimated at ~4 chars/token. If a repo exceeds the budget
(default 3M estimated tokens, leaving room for prompt + output inside
Savant's context), files are packed by top-level directory into as few
chunks as possible, so a route and the service it calls usually stay
together. Every chunk carries the full repo file index (names only); when a
chain leads outside the chunk, the model is instructed to lower confidence
and name the missing hop. Per-chunk reports are merged and deduplicated.

## Quick start

Zero dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/AgusSafari007/safari-long-context-auditor
cd safari-long-context-auditor

export SUBQ_API_KEY=...          # from https://console.subq.ai
python -m safari_auditor /path/to/repo --out audit-output
```

Options:

| Flag | Meaning |
| --- | --- |
| `--out DIR` | output directory (default `audit-output`) |
| `--model ID` | SubQ model (default `subq-savant-latest`) |
| `--env-file PATH` | read `SUBQ_API_KEY` from an env file instead |
| `--token-budget N` | max estimated context tokens per API call |
| `--dry-run` | build the context and print stats; no API call |
| `--save-prompt` | also write the exact prompt(s) for inspection |

Output: `report.md` (human-readable) and `report.json` (machine-readable,
including run metadata and token usage).

What gets sent: source files with auditable extensions, minus vendor /
`node_modules` / build output / VCS dirs, minus `.gitignore` matches, minus
binaries and oversized files. `--dry-run` prints the exact manifest first —
always check it before auditing anything sensitive. **Never send code you
are not allowed to share with a third-party API.**

## Architecture

```
safari_auditor/
  context.py   repo walker: selection, .gitignore, line-numbered rendering,
               token estimation, directory-aware chunking
  matrix.py    the authorization test matrix + output schema + prompt builder
  client.py    SubQ chat-completions client (stdlib urllib, retries)
  report.py    tolerant JSON parsing, validation, dedupe, Markdown rendering
  cli.py       argument parsing and the audit pipeline
tests/         28 unit tests (context, report parsing, mocked API client)
demo-target/   synthetic multi-tenant Flask app used for evaluation
eval/          ground truth + scorer (kept outside demo-target on purpose)
demo-output/   real reports from the evaluation runs below
```

Run the tests:

```bash
python -m unittest discover -s tests
```

## Evaluation

### 1. Synthetic demo (`demo-target/`)

`demo-target/` is a small multi-tenant Flask shop (11 files, 295 lines)
with **6 authorization bugs planted across files** and **5 safe control
paths** (owner-filtered list, owner-checked GET, session-derived ownership
on create, session-only profile read, admin-gated route). The ground truth
lives in `eval/ground_truth.json`, outside the scanned directory, so the
auditor cannot see it.

One Savant request (`subq-savant-latest`, 4,257 prompt tokens) produced 7
candidates:

| Planted bug | Pattern | Found | Cited chain |
| --- | --- | --- | --- |
| Order detail IDOR | idor | ✅ | `app.py:29` → `services/orders.py:11` |
| Invoice download cross-tenant | idor | ✅ | `app.py:44` → `services/invoices.py:7` |
| Profile mass assignment (`is_admin`, `tenant_id`) | mass_assignment | ✅ | `app.py:84` → `services/profile.py:8` |
| Admin user list, no auth | missing_authentication | ✅ | `app.py:96` → `services/admin.py:7` |
| Document DELETE without owner check | idor | ✅ | `app.py:65` → `services/documents.py:11` |
| Report trusts URL `tenant_id` | cross_tenant_leakage | ✅ | `app.py:90` → `services/reports.py:7` |

**Recall 6/6 (100%). Precision 6/7 (86%).** The one false positive flagged
the invoice *list* for being tenant-scoped rather than owner-scoped
(confidence 0.60) — a debatable design observation, reported here honestly
rather than hidden. The model also explicitly verified 5 safe paths.

All 6 planted bugs were additionally verified exploitable at runtime with
two demo accounts (e.g. Bob mass-assigns `is_admin=true` and then passes
the admin endpoint; Alice reads tenant 20's revenue report). Reproduce the
evaluation:

```bash
python -m safari_auditor demo-target --out demo-output
python eval/run_eval.py demo-output/report.json
```

### 2. Scale test: OWASP Juice Shop

To check the long-context claim at real scale, the auditor was run against
[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) — the public,
deliberately-vulnerable training application. The collector selected **864
files / 80,896 lines (~784K estimated tokens)**, which fit in **one Savant
request** (1,078,431 prompt tokens, 29,153 completion tokens). Full output:
`demo-output/juice-shop/report.md`.

The single request returned **20 candidates** (12 IDOR/object-access, 5
missing-authentication, 2 mass assignment, 1 cross-tenant leakage, plus
others) and 12 explicitly verified safe paths. Spot-checks against the
source confirm the citations land on real code: `server.ts:438`
(registration handler behind the "admin role accepted during registration"
candidate), `server.ts:386` (basket routes), and `server.ts:399` (the
product-update route whose authorization line is commented out in the
source). Several candidates correspond to Juice Shop's known intentional
authorization challenges; per this tool's contract they are reported as
candidates with verification steps, and we did not runtime-verify each one.

![Juice Shop report](assets/juice-shop-report.png)

Two engineering notes from this run, both now handled in the client:
non-streaming requests of this size were dropped mid-generation
(`RemoteDisconnected`), so the client streams by default; and Savant
currently accepts only `temperature=1`, so the client omits the parameter
unless asked.

## Limitations

- **Candidates, not proof.** Every result needs manual verification with
  your own test accounts. Confidence scores are the model's, not calibrated
  probabilities.
- **Static reasoning only.** Runtime behavior (middleware registered
  dynamically, framework magic, database-level row security) can make a
  candidate wrong — which is why each candidate carries false-positive
  notes.
- **Token estimate is a heuristic** (~4 chars/token); very large repos may
  need a lower `--token-budget`.
- **Authorization scope.** The matrix targets object-access bugs; it is not
  a general SAST replacement (no injection/XSS focus).
- **Data sharing.** Auditing sends source code to the SubQ API. Only audit
  code you own or are permitted to share.

## Ethics

This is a defensive auditing tool. It produces candidate lists and safe
verification steps for code owners and authorized testers. The demo target
is synthetic teaching code with in-memory data and no real users. Only run
the auditor on repositories you own or have permission to test.

## License

MIT — see [LICENSE](LICENSE).
