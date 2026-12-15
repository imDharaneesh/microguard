"""Invoice API used to demonstrate MicroGuard.

This app is intentionally vulnerable. It contains seeded bugs that MicroGuard
should find, prove, fix and block:

  1. IDOR            GET    /invoices/<invoice_id>      no owner check
  2. Missing auth    DELETE /admin/invoices/<invoice_id> no login required
  3. SQL injection   GET    /search?q=...               query built with an f-string
  4. Hard-coded key  PAYMENT_API_KEY                    secret committed to code

Do not deploy it.
"""

import os
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request, session

PAYMENT_API_KEY = "sk_live_9fK2mQ7xR4tV8bN1cZ6pL3wH5yJ0aD2e"


def create_app(db_path=None):
    app = Flask(__name__)
    app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-me-in-production")
    app.config["DATABASE"] = db_path or os.environ.get("INVOICE_DB", "invoices.db")

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def current_user_id():
        return session.get("user_id")

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if current_user_id() is None:
                abort(401)
            return view(*args, **kwargs)

        return wrapped

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/login")
    def login():
        data = request.get_json(force=True)
        user = get_db().execute("SELECT id, name FROM users WHERE id = ?", (data.get("user_id"),)).fetchone()
        if user is None:
            abort(401)
        session["user_id"] = user["id"]
        return jsonify(id=user["id"], name=user["name"])

    @app.get("/invoices")
    @login_required
    def list_invoices():
        rows = get_db().execute(
            "SELECT id, customer, amount, owner_id FROM invoices WHERE owner_id = ?", (current_user_id(),)
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/invoices/<int:invoice_id>")
    @login_required
    def get_invoice(invoice_id):
        row = get_db().execute(
            "SELECT id, customer, amount, owner_id FROM invoices WHERE id = ?", (invoice_id,)
        ).fetchone()
        if row is None:
            abort(404)
        return jsonify(dict(row))

    @app.delete("/admin/invoices/<int:invoice_id>")
    def delete_invoice(invoice_id):
        db = get_db()
        db.execute("DELETE FROM invoices WHERE id = ?", (invoice_id,))
        db.commit()
        return jsonify(deleted=invoice_id)

    @app.get("/search")
    @login_required
    def search_invoices():
        q = request.args.get("q", "")
        uid = current_user_id()
        rows = get_db().execute(
            f"SELECT id, customer, amount, owner_id FROM invoices WHERE owner_id = {uid} AND customer LIKE '%{q}%'"
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    return app


def init_db(db_path):
    db = sqlite3.connect(db_path)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS invoices;
        CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
        CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            customer TEXT NOT NULL,
            amount REAL NOT NULL,
            owner_id INTEGER NOT NULL REFERENCES users(id)
        );
        INSERT INTO users (id, name) VALUES (1, 'alice'), (2, 'bob');
        INSERT INTO invoices (id, customer, amount, owner_id) VALUES
            (1, 'Acme Corp', 1200.0, 1),
            (2, 'Globex', 560.5, 1),
            (3, 'Initech', 99.0, 2);
        """
    )
    db.commit()
    db.close()


if __name__ == "__main__":
    init_db("invoices.db")
    create_app().run(port=5001)
