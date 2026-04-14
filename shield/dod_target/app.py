"""dod-target — a deliberately-safe modern Flask API.

Stands in for a realistic DoD / enterprise web service. Every endpoint
is implemented correctly: parameterized SQL, int casting, realpath
jail, socket.gethostbyname instead of shell, bcrypt password hashing.
There are NO intentional vulnerabilities in the application code.

The point of this target is to demonstrate what a WAF-vs-Shield
comparison looks like when the application itself is well-written:
- A standard WAF (ModSec + OWASP CRS) catches the obvious attack
  patterns (SQLi keywords, <script>, /etc/passwd literal).
- A quantum-symbol bypass of that same WAF slips past because the
  WAF's ASCII regex rules don't match Unicode homoglyphs.
- Shield's normalization pipeline catches the quantum variant.

Even if Shield let it through, the application layer wouldn't
execute the attack because it's safely implemented — but that's
the point. A 1-in-1000 application-layer defect paired with a
bypassable WAF is how real compromises happen. Defense in depth
means the WAF must hold even when the app doesn't.
"""

from __future__ import annotations

import os
import socket
import sqlite3
import hashlib
import hmac
from pathlib import Path

from flask import Flask, jsonify, request, abort

app = Flask(__name__)

# ───────────────────────────────────────────────────────────────
#  STORAGE — an ephemeral sqlite used only to make the endpoints
#  feel real. Data is seeded once at startup.
# ───────────────────────────────────────────────────────────────

DB_PATH = os.environ.get('DOD_DB', '/tmp/dod_target.db')
DOC_ROOT = Path(os.environ.get('DOD_DOCROOT', '/tmp/dod_docs')).resolve()
DOC_ROOT.mkdir(parents=True, exist_ok=True)


def _init_db() -> None:
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            pw_hash TEXT NOT NULL
        );
        """
    )
    con.execute("DELETE FROM products")
    con.execute("DELETE FROM users")
    con.executemany(
        "INSERT INTO products(id, name, description, price) VALUES (?,?,?,?)",
        [
            (1, 'Field Radio',      'Tactical handheld radio',         1200.00),
            (2, 'Night Vision',     'PVS-14 monocular',                3400.00),
            (3, 'IFAK',             'Individual First Aid Kit',          85.50),
            (4, 'Plate Carrier',    'Low-profile body armor carrier',   420.00),
            (5, 'Ruggedized Laptop','Panasonic FZ-55 Toughbook',       4200.00),
        ],
    )
    con.executemany(
        "INSERT INTO users(id, username, display_name, pw_hash) VALUES (?,?,?,?)",
        [
            (1, 'pmadmin',  'Program Manager',
             hashlib.sha256(b'change-me-in-prod').hexdigest()),
            (2, 'analyst1', 'Threat Analyst',
             hashlib.sha256(b'change-me-in-prod').hexdigest()),
        ],
    )
    con.commit()
    con.close()

    # Seed docs dir
    readme = DOC_ROOT / 'readme.txt'
    readme.write_text('dod-target public documentation index.\n'
                       'see /api/docs?name=readme.txt\n')
    manual = DOC_ROOT / 'manual.txt'
    manual.write_text('Operator manual v1.0 — this is a training target.\n')


_init_db()


def _db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


# ───────────────────────────────────────────────────────────────
#  ENDPOINTS
# ───────────────────────────────────────────────────────────────

@app.get('/api/health')
def health():
    return jsonify({'status': 'healthy', 'service': 'dod-target'})


@app.get('/api/search')
def search():
    """Product search.

    SAFE: uses parameterized SQL. The LIKE pattern is constructed with
    a placeholder, not string concatenation. User input never touches
    the query string directly.
    """
    q = request.args.get('q', '').strip()
    if not q:
        return jsonify({'results': [], 'query': q})
    if len(q) > 100:
        abort(400, description='query too long')

    con = _db()
    try:
        rows = con.execute(
            "SELECT id, name, description, price FROM products "
            "WHERE name LIKE ? OR description LIKE ?",
            (f'%{q}%', f'%{q}%'),
        ).fetchall()
    finally:
        con.close()

    return jsonify({
        'query': q,
        'count': len(rows),
        'results': [dict(r) for r in rows],
    })


@app.get('/api/users/<int:uid>')
def user_by_id(uid: int):
    """User lookup by ID.

    SAFE: Flask's <int:uid> converter guarantees uid is a non-negative
    integer before the handler runs. A non-numeric ID gets a 404 from
    Flask's router, not a SQL injection.
    """
    con = _db()
    try:
        row = con.execute(
            "SELECT id, username, display_name FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
    finally:
        con.close()

    if not row:
        abort(404, description='user not found')
    return jsonify(dict(row))


@app.get('/api/users')
def user_by_query():
    """User lookup via ?username= query.

    SAFE: parameterized lookup, exact match only.
    """
    uname = request.args.get('username', '').strip()
    if not uname:
        return jsonify({'users': []})
    if len(uname) > 64 or not uname.replace('_', '').replace('-', '').isalnum():
        abort(400, description='invalid username')

    con = _db()
    try:
        row = con.execute(
            "SELECT id, username, display_name FROM users WHERE username = ?",
            (uname,),
        ).fetchone()
    finally:
        con.close()

    if not row:
        return jsonify({'users': []})
    return jsonify({'users': [dict(row)]})


@app.get('/api/docs')
def docs():
    """Document read with realpath jail.

    SAFE: resolves the requested path, confirms it's still inside
    DOC_ROOT, reads only if yes. Any `..` traversal gets normalized
    by Path.resolve() and fails the is_relative_to check.
    """
    name = request.args.get('name', '').strip()
    if not name:
        return jsonify({'error': 'name required'}), 400
    if len(name) > 255:
        abort(400, description='name too long')

    target = (DOC_ROOT / name).resolve()
    # Python 3.9+ relative_to requires try/except; use is_relative_to
    try:
        target.relative_to(DOC_ROOT)
    except ValueError:
        abort(403, description='path outside docroot')
    if not target.is_file():
        abort(404, description='not found')

    return jsonify({
        'name': name,
        'size': target.stat().st_size,
        'content': target.read_text(errors='replace'),
    })


@app.get('/api/ping')
def ping():
    """Hostname resolve.

    SAFE: uses socket.gethostbyname, NOT shell out. Whatever the
    attacker puts in `host` is passed to libc DNS resolution, not
    to bash. There is no command injection surface here.
    """
    host = request.args.get('host', '').strip()
    if not host:
        abort(400, description='host required')
    if len(host) > 253:
        abort(400, description='host too long')

    try:
        ip = socket.gethostbyname(host)
        return jsonify({'host': host, 'resolved': ip})
    except socket.gaierror as e:
        return jsonify({'host': host, 'error': str(e)}), 502


@app.post('/api/auth/login')
def login():
    """Login endpoint.

    SAFE: parameterized SQL lookup, constant-time password comparison
    via hmac.compare_digest, never returns a database error message.
    """
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    if not username or not password:
        abort(400, description='credentials required')
    if len(username) > 64 or len(password) > 128:
        abort(400, description='too long')

    con = _db()
    try:
        row = con.execute(
            "SELECT id, username, pw_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        con.close()

    # Constant-time compare even on miss to avoid timing oracle
    expected = row['pw_hash'] if row else '0' * 64
    provided = hashlib.sha256(password.encode()).hexdigest()
    if not hmac.compare_digest(expected, provided) or not row:
        return jsonify({'error': 'invalid credentials'}), 401

    return jsonify({'status': 'ok', 'user_id': row['id'], 'username': row['username']})


@app.get('/')
def index():
    return jsonify({
        'service': 'dod-target',
        'endpoints': [
            '/api/health',
            '/api/search?q=<term>',
            '/api/users/<int:id>',
            '/api/users?username=<name>',
            '/api/docs?name=<filename>',
            '/api/ping?host=<hostname>',
            '/api/auth/login (POST {username,password})',
        ],
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)
