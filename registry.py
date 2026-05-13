from flask import Flask, request, jsonify
from functools import wraps
import json, hashlib, datetime, os, sqlite3
from crypto import verify as crypto_verify

app = Flask(__name__)
DB_FILE = "registry.db"

ADMIN_SECRET = os.environ.get("CERTGUARD_ADMIN_SECRET", "certguard-admin-2025")


# ── SQLite helpers ────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS registry (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                authority   TEXT NOT NULL,
                public_key  TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                timestamp   TEXT NOT NULL,
                expires_at  TEXT NOT NULL,
                prev_hash   TEXT NOT NULL,
                revoked     INTEGER NOT NULL DEFAULT 0,
                revoked_at  TEXT,
                rotated     INTEGER NOT NULL DEFAULT 0,
                rotated_at  TEXT,
                rotated_from INTEGER
            )
        """)

def load_log():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM registry ORDER BY id").fetchall()
    result = []
    for row in rows:
        entry = dict(row)
        entry["public_key"]  = json.loads(entry["public_key"])
        entry["revoked"]     = bool(entry["revoked"])
        entry["rotated"]     = bool(entry["rotated"])
        result.append(entry)
    return result

def insert_entry(entry):
    with get_db() as conn:
        conn.execute("""
            INSERT INTO registry
                (authority, public_key, fingerprint, timestamp, expires_at,
                 prev_hash, revoked, rotated, rotated_from)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            entry["authority"],
            json.dumps(entry["public_key"]),
            entry["fingerprint"],
            entry["timestamp"],
            entry["expires_at"],
            entry["prev_hash"],
            int(entry.get("revoked", False)),
            int(entry.get("rotated", False)),
            entry.get("rotated_from"),
        ))
        return conn.execute("SELECT last_insert_rowid()").fetchone()[0]

def update_entry(entry_id, **fields):
    sets  = ", ".join(f"{k} = ?" for k in fields)
    vals  = list(fields.values()) + [entry_id]
    with get_db() as conn:
        conn.execute(f"UPDATE registry SET {sets} WHERE id = ?", vals)

def chain_hash(entry):
    e = dict(entry)
    e.pop("prev_hash", None)
    return hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()


# ── Auth helper ──────────────────────────────────────────────────────────────

def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("X-Admin-Key", "")
        if token != ADMIN_SECRET:
            return jsonify({
                "error": "Unauthorized — valid X-Admin-Key header required",
                "hint":  "Set CERTGUARD_ADMIN_SECRET environment variable on both servers"
            }), 401
        return f(*args, **kwargs)
    return decorated


# ── Public read endpoints ────────────────────────────────────────────────────

@app.route("/key/<authority>")
def get_key(authority):
    now = datetime.datetime.utcnow().isoformat()
    with get_db() as conn:
        row = conn.execute("""
            SELECT * FROM registry
            WHERE authority = ? AND revoked = 0 AND rotated = 0
            ORDER BY id DESC LIMIT 1
        """, (authority,)).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    entry = dict(row)
    entry["public_key"] = json.loads(entry["public_key"])
    entry["revoked"]    = bool(entry["revoked"])
    entry["rotated"]    = bool(entry["rotated"])
    if entry.get("expires_at") and entry["expires_at"] < now:
        return jsonify({"error": "Key expired", "expired_at": entry["expires_at"]}), 410
    return jsonify(entry)

@app.route("/log")
def get_log():
    return jsonify(load_log())


# ── Write endpoints (admin auth required) ────────────────────────────────────

@app.route("/register", methods=["POST"])
@require_admin
def register():
    data = request.json
    with get_db() as conn:
        existing = conn.execute("""
            SELECT id FROM registry
            WHERE authority = ? AND revoked = 0 AND rotated = 0
        """, (data["authority"],)).fetchone()
    if existing:
        return jsonify({"error": "Authority already registered"}), 409

    log        = load_log()
    now        = datetime.datetime.utcnow()
    expires_at = (now + datetime.timedelta(days=365)).isoformat()
    prev_hash  = chain_hash(log[-1]) if log else "0" * 64

    entry = {
        "authority":   data["authority"],
        "public_key":  data["public_key"],
        "fingerprint": data["fingerprint"],
        "timestamp":   now.isoformat(),
        "expires_at":  expires_at,
        "prev_hash":   prev_hash,
        "revoked":     False,
        "rotated":     False,
    }
    new_id = insert_entry(entry)
    entry["id"] = new_id
    return jsonify({"status": "registered", "entry": entry})

@app.route("/revoke", methods=["POST"])
@require_admin
def revoke():
    data = request.json
    now  = datetime.datetime.utcnow().isoformat()
    with get_db() as conn:
        conn.execute("""
            UPDATE registry SET revoked = 1, revoked_at = ?
            WHERE authority = ?
        """, (now, data["authority"]))
    return jsonify({"status": "revoked"})

@app.route("/rotate", methods=["POST"])
@require_admin
def rotate():
    data            = request.json
    authority       = data["authority"]
    new_public_key  = data["new_public_key"]
    new_fingerprint = data["new_fingerprint"]
    rotation_proof  = data["rotation_proof"]

    with get_db() as conn:
        row = conn.execute("""
            SELECT * FROM registry
            WHERE authority = ? AND revoked = 0 AND rotated = 0
            ORDER BY id DESC LIMIT 1
        """, (authority,)).fetchone()

    if not row:
        return jsonify({"error": "No active key found for this authority"}), 404

    old_entry = dict(row)
    old_entry["public_key"] = json.loads(old_entry["public_key"])

    if not crypto_verify(new_fingerprint, rotation_proof, old_entry["public_key"]):
        return jsonify({"error": "Rotation proof invalid — cannot verify you own the old key"}), 403

    now = datetime.datetime.utcnow()
    update_entry(old_entry["id"], rotated=1, rotated_at=now.isoformat())

    log        = load_log()
    expires_at = (now + datetime.timedelta(days=365)).isoformat()
    prev_hash  = chain_hash(log[-1]) if log else "0" * 64

    new_entry = {
        "authority":    authority,
        "public_key":   new_public_key,
        "fingerprint":  new_fingerprint,
        "timestamp":    now.isoformat(),
        "expires_at":   expires_at,
        "prev_hash":    prev_hash,
        "revoked":      False,
        "rotated":      False,
        "rotated_from": old_entry["id"],
    }
    new_id = insert_entry(new_entry)
    new_entry["id"] = new_id
    return jsonify({"status": "rotated", "new_entry": new_entry, "old_id": old_entry["id"]})


init_db()

if __name__ == "__main__":
    app.run(port=5001, ssl_context="adhoc")
