# Demo target

A tiny multi-tenant shop API (Flask) used to evaluate Safari Long-Context
Auditor. It is synthetic teaching code: in-memory data, header-based demo
sessions, no real users or credentials.

Run it with:

```bash
pip install -r requirements.txt
flask --app app run
```

Send `X-Session-User: 1` (Alice), `2` (Bob), `3` (Carol) or `4` (Dana,
admin) to act as a demo user. Alice and Bob belong to tenant 10; Carol and
Dana belong to tenant 20.
