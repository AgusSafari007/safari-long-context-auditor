# Safari Long-Context Auditor — candidate report

> These are **candidates for human verification**, not confirmed findings. Each one needs a manual check with your own test accounts before it is treated as a real vulnerability.

## Run

- **target**: /home/hatch/workspace/contextmaxxing/safari-auditor/demo-target
- **model**: subq-savant-latest
- **files_audited**: 11
- **lines_audited**: 295
- **est_context_tokens**: 1855
- **api_calls**: 1
- **prompt_tokens**: 4257
- **completion_tokens**: 9867

## Candidates (7)

### 1. Admin user listing has no authentication

- **Pattern**: `missing_authentication`  |  **Severity guess**: critical  |  **Confidence**: 0.99
- **Locations**: `app.py:96` (route), `app.py:98` (handler), `services/admin.py:7` (query)

**Evidence chain.** GET /api/admin/users is declared at app.py:96-98 with no @login_required and no @admin_required, unlike the admin route at app.py:101-102. The handler directly calls admin.list_all_users() at app.py:98, and services/admin.py:6-11 returns every user's id, name, email, tenant_id and is_admin flag.

**Why it matters.** An unauthenticated attacker can retrieve all user records, including emails, tenant assignments and admin flags. This exposes PII and identifies high-value admin accounts without any session.

**Verify manually:**
1. Send GET /api/admin/users with no X-Session-User header to a local test instance.
1. Confirm the response is 200 and contains the full user list.
1. Compare with /api/admin/tenants/20/user-count without a header, which should return 401.

**Could be a false positive if:** This would be wrong if a reverse proxy or app-level before_request hook enforced authentication, but no such hook is present in the provided app.py.

### 2. Profile update allows mass assignment of is_admin and tenant_id

- **Pattern**: `mass_assignment`  |  **Severity guess**: critical  |  **Confidence**: 0.98
- **Locations**: `app.py:84` (handler), `services/profile.py:8` (service), `db.py:10` (model), `auth.py:41` (auth)

**Evidence chain.** POST /api/profile (app.py:81-87) is authenticated, but the handler calls profile.update_profile(current_user(), request.get_json(force=True)) at app.py:84-86. services/profile.py:6-9 iterates every client-supplied key into the db.USERS record without an allowlist. db.USERS records include sensitive fields such as is_admin and tenant_id (db.py:8-17), and admin_required later trusts user.get("is_admin") at auth.py:41.

**Why it matters.** Any authenticated user can POST fields such as {"is_admin": true, "tenant_id": 20} and change their own stored user record. That grants admin-only route access and can move the caller into another tenant, affecting admin data and cross-tenant access for all downstream routes that trust current_user().

**Verify manually:**
1. Use a disposable test instance and a non-admin test account.
1. Authenticate as the non-admin user and POST /api/profile with {"is_admin": true}.
1. Call an admin-only endpoint such as /api/admin/tenants/20/user-count and confirm it returns 200 instead of 403.
1. Also POST {"tenant_id": 20} and confirm /api/profile/me reports the changed tenant.

**Could be a false positive if:** This would be wrong if an external schema validator or middleware strips fields before services/profile.py, but no such allowlist or middleware is present in the provided code.

### 3. Document DELETE omits the ownership check used by GET

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.97
- **Locations**: `app.py:65` (route), `app.py:68` (handler), `app.py:71` (handler), `services/documents.py:11` (query)

**Evidence chain.** DELETE /api/documents/<document_id> (app.py:65-72) is authenticated by login_required, fetches the document via documents.get_document(document_id) at app.py:68, but never compares document["owner_id"] to current_user()["id"] before calling documents.delete_document(document_id) at app.py:71. services/documents.py:10-11 then pops the record. The parallel GET route does perform the owner check at app.py:60.

**Why it matters.** Any authenticated user can delete another user's document if they know or guess the numeric id, including documents belonging to other tenants. The GET route demonstrates that ownership is intended to matter, but the destructive verb omits the check.

**Verify manually:**
1. In a disposable test environment, authenticate as user A and note a document id owned by A.
1. Authenticate as user B and send DELETE /api/documents/<A's document id>.
1. Re-authenticate as A and confirm GET /api/documents/<id> now returns 404.

**Could be a false positive if:** This would be wrong if document deletion is intentionally allowed for any authenticated user, but the owner check on GET at app.py:60 strongly suggests the opposite.

### 4. Any authenticated user can read any order by id

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.96
- **Locations**: `app.py:29` (route), `app.py:32` (handler), `services/orders.py:11` (query)

**Evidence chain.** GET /api/orders/<order_id> (app.py:29-35) is gated only by login_required (app.py:30). The handler calls orders.get_order(order_id) at app.py:32, and services/orders.py:10-11 returns db.ORDERS.get(order_id) with no owner_id or tenant_id check. By contrast, the list route app.py:16-19 calls orders.list_orders_for(current_user()), which filters by owner_id at services/orders.py:6-7.

**Why it matters.** Any authenticated user can fetch another user's order by numeric id, including orders from another tenant, and read item, total, owner_id and tenant_id. The list endpoint is owner-filtered, but the detail endpoint is not.

**Verify manually:**
1. Use two test accounts, ideally in different tenants.
1. Authenticate as user A and create or identify an order owned by A.
1. Authenticate as user B and GET /api/orders/<A's order id>.
1. Confirm the response is 200 and contains A's order data.

**Could be a false positive if:** This would be wrong if a global middleware or model-level filter enforced order ownership, but none is present in the provided code.

### 5. Invoice download lacks owner and tenant checks

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.96
- **Locations**: `app.py:44` (route), `app.py:47` (handler), `services/invoices.py:7` (query)

**Evidence chain.** GET /api/invoices/<invoice_id>/download (app.py:44-51) is authenticated by login_required, but the handler calls invoices.get_invoice(invoice_id) at app.py:47. services/invoices.py:6-7 returns db.INVOICES.get(invoice_id) without checking the caller's owner_id or tenant_id. The invoice list route at app.py:38-41 at least applies a tenant filter via services/invoices.py:10-15.

**Why it matters.** Any authenticated user can download invoice metadata and amounts for any invoice id, including invoices from other tenants. For example, a tenant-10 user can request invoice 202 owned by tenant 20.

**Verify manually:**
1. Authenticate as user A and request /api/invoices/<A's invoice id>/download.
1. Authenticate as user B, preferably from another tenant, and request the same URL.
1. Confirm B receives A's invoice id, PDF filename and amount with HTTP 200.

**Could be a false positive if:** This would be wrong if invoice downloads are intentionally available to every authenticated user, but the per-tenant list filtering suggests cross-tenant access is not intended.

### 6. Tenant report uses URL tenant_id without caller tenant check

- **Pattern**: `cross_tenant_leakage`  |  **Severity guess**: high  |  **Confidence**: 0.96
- **Locations**: `app.py:90` (route), `app.py:93` (handler), `services/reports.py:7` (query)

**Evidence chain.** GET /api/reports/<tenant_id>/summary (app.py:90-93) is authenticated by login_required, but report_summary passes the URL tenant_id directly to reports.tenant_summary(tenant_id) at app.py:93. services/reports.py:6-15 aggregates orders and invoices filtered only by that supplied tenant_id, with no comparison to current_user()["tenant_id"].

**Why it matters.** Any authenticated user can query another tenant's aggregate order count, revenue, invoice count and invoice total by changing the URL tenant id. This leaks cross-tenant business metrics.

**Verify manually:**
1. Authenticate as a tenant-10 user.
1. Request /api/reports/20/summary.
1. Compare the response with the same request made by a tenant-20 user; if the non-member receives tenant-20 totals, the leak is confirmed.

**Could be a false positive if:** This would be wrong if tenant summaries are intentionally public to all authenticated users or if middleware restricts tenant_id, but no such restriction is present in the provided code.

### 7. Invoice list is tenant-scoped rather than owner-scoped

- **Pattern**: `broken_object_level_authorization`  |  **Severity guess**: medium  |  **Confidence**: 0.60
- **Locations**: `app.py:41` (handler), `services/invoices.py:14` (query), `db.py:26` (model)

**Evidence chain.** GET /api/invoices (app.py:38-41) calls invoices.list_invoices_for(current_user()) at app.py:41. services/invoices.py:10-15 filters only inv["tenant_id"] == user["tenant_id"] at line 14, not inv["owner_id"]. db.py:26 shows invoice 201 is owned by user 1 in tenant 10, so user 2 (Bob, also tenant 10) receives it.

**Why it matters.** A user can see other same-tenant users' invoice metadata and amounts. This is not cross-tenant leakage, but it is object-level leakage within a tenant if invoices are meant to be per-owner.

**Verify manually:**
1. Authenticate as Alice (user 1, tenant 10) and GET /api/invoices.
1. Authenticate as Bob (user 2, tenant 10) and GET /api/invoices.
1. Check whether Bob receives invoice 201, which is owned by Alice.

**Could be a false positive if:** This would be wrong if invoices are intentionally shared across a tenant. The presence of owner_id on invoice records makes owner-scoping plausible, but the intended business rule is not stated in the repo.

## Paths checked and found protected (5)

- `app.py:19` — GET /api/orders uses orders.list_orders_for(current_user()); services/orders.py:7 filters by owner_id.
- `app.py:60` — GET /api/documents/<id> compares document["owner_id"] to current_user()["id"] before returning data.
- `app.py:78` — GET /api/profile/me returns public_profile(current_user()) rather than an arbitrary user id.
- `app.py:102` — GET /api/admin/tenants/<tenant_id>/user-count is wrapped by admin_required, which checks is_admin in auth.py:35-43.
- `app.py:25` — POST /api/orders passes JSON to create_order, but services/orders.py:17-18 sets owner_id and tenant_id from the session user, not from the payload.

## Coverage notes

The entire repository was provided. I treated the documented X-Session-User header as the demo authentication mechanism; it is client-controlled and unsigned, so in a real deployment it would be impersonation, but the repo explicitly documents it as demo-only session handling. No global before_request or middleware is present, so authentication depends on per-route decorators. I could not determine whether invoice visibility is intentionally tenant-wide or per-owner.

