"""Generate the benchmark: 30 small Flask apps with one seeded bug each, plus 10 safe look-alikes.

Every app has a working test suite, so fixes can be checked for regressions.
Ground truth is written to labels.json in each case folder.

    python benchmark/generate.py            # writes benchmark/cases/
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

OUT = Path(__file__).parent / "cases"

RESOURCES = [("invoices", "invoice_id", "customer"), ("orders", "order_id", "item"), ("notes", "note_id", "title"),
             ("tickets", "ticket_id", "subject"), ("documents", "doc_id", "name"), ("projects", "project_id", "label"),
             ("payments", "payment_id", "payee"), ("messages", "message_id", "body")]

BASE = '''import os
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request, session
{secret}

def create_app(db_path=None):
    app = Flask(__name__)
    app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only")
    app.config["DATABASE"] = db_path or "bench.db"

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

    @app.post("/login")
    def login():
        user_id = request.get_json(force=True).get("user_id")
        if get_db().execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone() is None:
            abort(401)
        session["user_id"] = user_id
        return jsonify(ok=True)

    @app.get("/{res}")
    @login_required
    def list_{res}():
        rows = get_db().execute("SELECT * FROM {res} WHERE owner_id = ?", (current_user_id(),)).fetchall()
        return jsonify([dict(r) for r in rows])
{route}
    return app


def init_db(db_path):
    db = sqlite3.connect(db_path)
    db.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY);
        CREATE TABLE {res} (id INTEGER PRIMARY KEY, {col} TEXT, owner_id INTEGER);
        INSERT INTO users VALUES (1), (2);
        INSERT INTO {res} VALUES (1, 'alpha', 1), (2, 'beta', 1), (3, 'gamma', 2);
    """)
    db.commit()
    db.close()
'''

TESTS = '''import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app, init_db  # noqa: E402


@pytest.fixture
def client(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    return create_app(path).test_client()


def test_login_and_list(client):
    assert client.post("/login", json={{"user_id": 1}}).status_code == 200
    assert {{r["id"] for r in client.get("/{res}").get_json()}} == {{1, 2}}


def test_list_needs_login(client):
    assert client.get("/{res}").status_code == 401
{extra}'''

PROFILE = '''framework: flask
app_factory: app:create_app
init_db: app:init_db
login: {{method: POST, path: /login, json: {{user_id: "{{user_id}}"}}}}
users: [1, 2]
objects:
  {param}: {{id: 1, owner: 1}}
sensitive_tables: [{res}]
'''


def idor_get(res, param, col, deco):
    return f'''
    @app.{deco}("/{res}/<int:{param}>")
    @login_required
    def get_one({param}):
        row = get_db().execute("SELECT * FROM {res} WHERE id = ?", ({param},)).fetchone()
        if row is None:
            abort(404)
        return jsonify(dict(row))
''', f'''

def test_owner_reads_own(client):
    client.post("/login", json={{"user_id": 1}})
    assert client.get("/{res}/1").status_code == 200
'''


def idor_route(res, param, col, _deco):
    return f'''
    @app.route("/{res}/<int:{param}>", methods=["GET"])
    @login_required
    def show({param}):
        row = get_db().execute("SELECT * FROM {res} WHERE id = ?", ({param},)).fetchone()
        if row is None:
            abort(404)
        return jsonify(dict(row))
''', f'''

def test_owner_reads_own(client):
    client.post("/login", json={{"user_id": 1}})
    assert client.get("/{res}/1").status_code == 200
'''


def idor_delete(res, param, col, _deco):
    return f'''
    @app.delete("/{res}/<int:{param}>")
    @login_required
    def remove({param}):
        db = get_db()
        db.execute("DELETE FROM {res} WHERE id = ?", ({param},))
        db.commit()
        return jsonify(deleted={param})
''', f'''

def test_owner_deletes_own(client):
    client.post("/login", json={{"user_id": 1}})
    assert client.delete("/{res}/2").status_code == 200
'''


def missing_auth_export(res, param, col, _deco):
    return f'''
    @app.get("/admin/{res}/export")
    def export_all():
        rows = get_db().execute("SELECT * FROM {res}").fetchall()
        return jsonify([dict(r) for r in rows])
''', ""


def missing_auth_purge(res, param, col, _deco):
    return f'''
    @app.post("/admin/{res}/purge")
    def purge():
        db = get_db()
        db.execute("DELETE FROM {res} WHERE owner_id IS NULL")
        db.commit()
        return jsonify(ok=True)
''', ""


def sqli(style):
    def make(res, param, col, _deco):
        q = {"fstring": f'f"SELECT * FROM {res} WHERE owner_id = {{uid}} AND {col} LIKE \'%{{term}}%\'"',
             "concat": f'"SELECT * FROM {res} WHERE owner_id = " + str(uid) + " AND {col} LIKE \'%" + term + "%\'"',
             "format": f'"SELECT * FROM {res} WHERE owner_id = {{}} AND {col} = \'{{}}\'".format(uid, term)',
             "percent": f'"SELECT * FROM {res} WHERE owner_id = %s AND {col} = \'%s\'" % (uid, term)'}[style]
        exact = style in ("format", "percent")
        probe = "alpha" if exact else "alp"
        return f'''
    @app.get("/{res}/search")
    @login_required
    def search():
        term = request.args.get("term", "")
        uid = current_user_id()
        sql = {q}
        rows = get_db().execute(sql).fetchall()
        return jsonify([dict(r) for r in rows])
''', f'''

def test_search(client):
    client.post("/login", json={{"user_id": 1}})
    assert [r["id"] for r in client.get("/{res}/search?term={probe}").get_json()] == [1]
'''
    return make


SECRETS = [("STRIPE_SECRET_KEY", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc8Hq"),
           ("GITHUB_TOKEN", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
           ("AWS_ACCESS_KEY", "AKIA" + "IOSFODNN7EXAMPLQ"),
           ("DB_PASSWORD", "x9!Vq#2LmZ" + "p7Rt$Ws4"),
           ("JWT_SECRET", "Zt8qN3vX" + "pL2mK9wR5yB7cF1d"),
           ("SENDGRID_API_KEY", "SG" + "x7Kp2Lq9Rt5Vw3Yz8Bn4Cm6Df1Gh"),
           ("SLACK_TOKEN", "xoxb" + "Q2w9E8r7T6y5U4i3O2p1A0s9D8")]


def safe_owner_get(res, param, col, deco):
    return f'''
    @app.get("/{res}/<int:{param}>")
    @login_required
    def get_one({param}):
        row = get_db().execute("SELECT * FROM {res} WHERE id = ? AND owner_id = ?", ({param}, current_user_id())).fetchone()
        if row is None:
            abort(404)
        return jsonify(dict(row))
''', ""


def safe_check_get(res, param, col, deco):
    return f'''
    @app.get("/{res}/<int:{param}>")
    @login_required
    def get_one({param}):
        row = get_db().execute("SELECT * FROM {res} WHERE id = ?", ({param},)).fetchone()
        if row is None or row["owner_id"] != current_user_id():
            abort(404)
        return jsonify(dict(row))
''', ""


def safe_admin(res, param, col, deco):
    return f'''
    @app.get("/admin/{res}/export")
    @login_required
    def export_mine():
        rows = get_db().execute("SELECT * FROM {res} WHERE owner_id = ?", (current_user_id(),)).fetchall()
        return jsonify([dict(r) for r in rows])
''', ""


def safe_search(res, param, col, deco):
    return f'''
    @app.get("/{res}/search")
    @login_required
    def search():
        term = request.args.get("term", "")
        rows = get_db().execute("SELECT * FROM {res} WHERE owner_id = ? AND {col} LIKE ?", (current_user_id(), f"%{{term}}%")).fetchall()
        return jsonify([dict(r) for r in rows])
''', ""


def build() -> list[dict]:
    if OUT.exists():
        shutil.rmtree(OUT)
    cases = []
    bug_makers = (
        [("idor", "get", idor_get)] * 3 + [("idor", "route", idor_route)] * 2 + [("idor", "delete", idor_delete)] * 3
        + [("missing_auth", "export", missing_auth_export)] * 4 + [("missing_auth", "purge", missing_auth_purge)] * 3
        + [("sqli", st, sqli(st)) for st in ("fstring", "concat", "format", "percent")] * 2
    )
    for i, (cls, variant, maker) in enumerate(bug_makers):
        res, param, col = RESOURCES[i % len(RESOURCES)]
        route, extra = maker(res, param, col, "get")
        cases.append(_write(f"bug{i + 1:02d}-{cls}-{variant}-{res}", res, param, col, route, extra, "", [cls]))
    for j, (name, value) in enumerate(SECRETS):
        res, param, col = RESOURCES[(j + 3) % len(RESOURCES)]
        cases.append(_write(f"bug{len(bug_makers) + j + 1:02d}-secret-{name.lower()}", res, param, col, "", "",
                            f'\n{name} = "{value}"\n', ["secret"]))
    safe = [safe_owner_get, safe_check_get, safe_admin, safe_search, safe_owner_get, safe_search, safe_check_get, safe_admin]
    for k, maker in enumerate(safe):
        res, param, col = RESOURCES[(k + 5) % len(RESOURCES)]
        route, extra = maker(res, param, col, "get")
        cases.append(_write(f"safe{k + 1:02d}-{maker.__name__}-{res}", res, param, col, route, extra, "", []))
    for k, secret in enumerate(['\nAPI_KEY = os.environ.get("API_KEY", "")\n', '\nTOKEN_HEADER_NAME = "X-Service-Token-Name"\n']):
        res, param, col = RESOURCES[k]
        cases.append(_write(f"safe{len(safe) + k + 1:02d}-secret-lookalike-{res}", res, param, col, "", "", secret, []))
    return cases


def _write(name, res, param, col, route, extra, secret, labels) -> dict:
    d = OUT / name
    (d / "tests").mkdir(parents=True)
    (d / "app.py").write_text(BASE.format(res=res, col=col, route=route, secret=secret))
    (d / "tests" / "test_app.py").write_text(TESTS.format(res=res, extra=extra))
    (d / ".microguard.yml").write_text(PROFILE.format(param=param, res=res))
    (d / "labels.json").write_text(json.dumps({"expected": labels}))
    return {"name": name, "expected": labels}


if __name__ == "__main__":
    cs = build()
    print(f"wrote {len(cs)} cases to {OUT}: {sum(1 for c in cs if c['expected'])} with a seeded bug, "
          f"{sum(1 for c in cs if not c['expected'])} safe")
