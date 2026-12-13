"""Invoice queries."""

import db


def get_invoice(invoice_id):
    return db.INVOICES.get(invoice_id)


def list_invoices_for(user):
    return [
        inv
        for inv in db.INVOICES.values()
        if inv["tenant_id"] == user["tenant_id"]
    ]
