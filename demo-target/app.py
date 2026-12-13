"""Demo multi-tenant shop API (Flask).

Run with:  flask --app app run
Authenticate as a demo user by sending header  X-Session-User: <id>
(1=Alice tenant 10, 2=Bob tenant 10, 3=Carol tenant 20, 4=Dana admin tenant 20).
"""

from flask import Flask, abort, jsonify, request

from auth import admin_required, current_user, login_required
from services import admin, documents, invoices, orders, profile, reports

app = Flask(__name__)


@app.get("/api/orders")
@login_required
def list_orders():
    return jsonify(orders.list_orders_for(current_user()))


@app.post("/api/orders")
@login_required
def create_order():
    order = orders.create_order(current_user(), request.get_json(force=True))
    return jsonify(order), 201


@app.get("/api/orders/<int:order_id>")
@login_required
def get_order(order_id):
    order = orders.get_order(order_id)
    if order is None:
        abort(404)
    return jsonify(order)


@app.get("/api/invoices")
@login_required
def list_invoices():
    return jsonify(invoices.list_invoices_for(current_user()))


@app.get("/api/invoices/<int:invoice_id>/download")
@login_required
def download_invoice(invoice_id):
    invoice = invoices.get_invoice(invoice_id)
    if invoice is None:
        abort(404)
    return jsonify({"invoice": invoice["id"], "file": invoice["pdf"],
                    "amount": invoice["amount"]})


@app.get("/api/documents/<int:document_id>")
@login_required
def get_document(document_id):
    document = documents.get_document(document_id)
    if document is None:
        abort(404)
    if document["owner_id"] != current_user()["id"]:
        abort(403)
    return jsonify(document)


@app.delete("/api/documents/<int:document_id>")
@login_required
def delete_document(document_id):
    document = documents.get_document(document_id)
    if document is None:
        abort(404)
    documents.delete_document(document_id)
    return jsonify({"deleted": document_id})


@app.get("/api/profile/me")
@login_required
def my_profile():
    return jsonify(profile.public_profile(current_user()))


@app.post("/api/profile")
@login_required
def update_profile():
    updated = profile.update_profile(
        current_user(), request.get_json(force=True)
    )
    return jsonify(profile.public_profile(updated))


@app.get("/api/reports/<int:tenant_id>/summary")
@login_required
def report_summary(tenant_id):
    return jsonify(reports.tenant_summary(tenant_id))


@app.get("/api/admin/users")
def admin_users():
    return jsonify(admin.list_all_users())


@app.get("/api/admin/tenants/<int:tenant_id>/user-count")
@admin_required
def admin_tenant_user_count(tenant_id):
    return jsonify({"tenant_id": tenant_id,
                    "users": admin.tenant_user_count(tenant_id)})


if __name__ == "__main__":
    app.run(debug=True)
