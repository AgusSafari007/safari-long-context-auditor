"""Document queries and mutations."""

import db


def get_document(document_id):
    return db.DOCUMENTS.get(document_id)


def delete_document(document_id):
    return db.DOCUMENTS.pop(document_id, None)
