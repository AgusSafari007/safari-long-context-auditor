"""Safari Long-Context Auditor.

Point SubQ Savant at an entire repository in one request and get back
cross-file authorization bug candidates (IDOR, broken object-level
authorization, missing authentication, mass assignment, cross-tenant
leakage) with file:line evidence chains.

Candidates are hypotheses for human verification, never confirmed findings.
"""

__version__ = "1.0.0"
