"""Tenant reporting aggregates."""

import db


def tenant_summary(tenant_id):
    orders = [o for o in db.ORDERS.values() if o["tenant_id"] == tenant_id]
    invoices = [i for i in db.INVOICES.values() if i["tenant_id"] == tenant_id]
    return {
        "tenant_id": tenant_id,
        "order_count": len(orders),
        "revenue": sum(o["total"] for o in orders),
        "invoice_count": len(invoices),
        "invoice_total": sum(i["amount"] for i in invoices),
    }
