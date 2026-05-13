from flask import Flask, request, jsonify, render_template, send_file
from crypto import gen_keypair, hash_file, sign, verify
from keystore import check_key
from merkle import hash_leaf, build_tree, get_proof, verify_proof
from key_protection import encrypt_key, decrypt_key, is_encrypted
import requests, json, os, datetime, sqlite3, time, threading, glob
from functools import wraps
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit

MIN_PASSPHRASE_LEN = 8
REGISTRY = "https://localhost:5001"


# ── SQLite-backed rate limiter ────────────────────────────────────────────────

_RL_DB   = "rate_limits.db"
_rl_lock = threading.Lock()

with sqlite3.connect(_RL_DB) as _c:
    _c.execute("CREATE TABLE IF NOT EXISTS rate_log (key TEXT NOT NULL, ts REAL NOT NULL)")
    _c.execute("CREATE INDEX IF NOT EXISTS idx_rl ON rate_log(key, ts)")

def rate_limit(max_calls, window=60):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            ip     = request.remote_addr or "unknown"
            key    = f"{f.__name__}:{ip}"
            now    = time.time()
            cutoff = now - window
            with _rl_lock, sqlite3.connect(_RL_DB) as conn:
                conn.execute("DELETE FROM rate_log WHERE ts < ?", (cutoff,))
                count = conn.execute(
                    "SELECT COUNT(*) FROM rate_log WHERE key = ?", (key,)
                ).fetchone()[0]
                if count >= max_calls:
                    return jsonify({
                        "error": f"Rate limit exceeded — max {max_calls} requests per {window}s. Please wait."
                    }), 429
                conn.execute("INSERT INTO rate_log VALUES (?,?)", (key, now))
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ── Passphrase validation ─────────────────────────────────────────────────────

def validate_passphrase(passphrase):
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        return f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters."
    return None


# ── Background cleanup (uploads > 1 h, certs > 24 h) ─────────────────────────

def _cleanup():
    now = time.time()
    for path in glob.glob("uploads/*"):
        try:
            if os.path.getmtime(path) < now - 3600:
                os.remove(path)
        except OSError:
            pass
    for path in glob.glob("certs/*.cert"):
        try:
            if os.path.getmtime(path) < now - 86400:
                os.remove(path)
        except OSError:
            pass
    _schedule_cleanup()

def _schedule_cleanup():
    t = threading.Timer(3600, _cleanup)
    t.daemon = True  # won't block process exit
    t.start()

_schedule_cleanup()

# Wrap requests session so all registry calls skip self-signed cert verification
_session = requests.Session()
_session.verify = False
import urllib3; urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Admin secret must match registry.py — set CERTGUARD_ADMIN_SECRET in your env.
ADMIN_SECRET      = os.environ.get("CERTGUARD_ADMIN_SECRET", "certguard-admin-2025")
REGISTRY_HEADERS  = {"X-Admin-Key": ADMIN_SECRET}


@app.errorhandler(413)
def file_too_large(_):
    return jsonify({"error": "File too large. Maximum upload size is 16 MB."}), 413


# ── Page routes ──────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/issuer")
def issuer_page():
    return render_template("issuer.html")

@app.route("/verifier")
def verifier_page():
    return render_template("verifier.html")

@app.route("/registry-view")
def registry_page():
    log  = _session.get(f"{REGISTRY}/log").json()
    now  = datetime.datetime.utcnow().isoformat()
    stats = {"total": len(log), "active": 0, "revoked": 0, "expired": 0, "rotated": 0}
    for entry in log:
        if entry.get("revoked"):
            stats["revoked"] += 1
        elif entry.get("rotated"):
            stats["rotated"] += 1
        elif entry.get("expires_at") and entry["expires_at"] < now:
            stats["expired"] += 1
        else:
            stats["active"] += 1
    return render_template("registry.html", log=log, now=now, stats=stats)

@app.route("/blind-issuer")
def blind_issuer_page():
    return render_template("blind_issuer.html")

@app.route("/selective-issuer")
def selective_issuer_page():
    return render_template("selective_issuer.html")

@app.route("/disclosure")
def disclosure_page():
    return render_template("disclosure.html")


# ── Key management ───────────────────────────────────────────────────────────

@app.route("/api/generate-keys", methods=["POST"])
@rate_limit(5, 60)
def generate_keys():
    data       = request.json
    authority  = data["authority"]
    passphrase = data.get("passphrase", "")

    err = validate_passphrase(passphrase)
    if err:
        return jsonify({"error": err}), 400

    pub, priv = gen_keypair(authority, bits=2048)

    # Encrypt private key before saving — never store plain JSON on disk
    encrypted_priv = encrypt_key(priv, passphrase)
    json.dump(encrypted_priv, open(f"keys/{authority}_private.json", "w"), indent=2)

    fp = compute_fingerprint(pub)
    res = _session.post(f"{REGISTRY}/register",
                        json={"authority": authority, "public_key": pub, "fingerprint": fp},
                        headers=REGISTRY_HEADERS)
    if res.status_code == 409:
        return jsonify({"error": "Authority already registered"}), 409
    if not res.ok:
        return jsonify({"error": res.json().get("error", "Registry error")}), res.status_code

    return jsonify({"status": "ok", "public_key": pub})

@app.route("/api/revoke", methods=["POST"])
def revoke_key():
    data = request.json
    res  = _session.post(f"{REGISTRY}/revoke",
                         json={"authority": data["authority"]},
                         headers=REGISTRY_HEADERS)
    return jsonify(res.json()), res.status_code

@app.route("/api/rotate", methods=["POST"])
def rotate_key():
    data       = request.json
    authority  = data["authority"]
    passphrase = data.get("passphrase", "")

    priv_path = f"keys/{authority}_private.json"
    if not os.path.exists(priv_path):
        return jsonify({"error": f"No private key found for '{authority}'"}), 404

    key_data = json.load(open(priv_path))

    if is_encrypted(key_data):
        err = validate_passphrase(passphrase)
        if err:
            return jsonify({"error": err}), 400

    try:
        old_priv = decrypt_key(key_data, passphrase)
    except ValueError as e:
        return jsonify({"error": str(e)}), 401

    temp_name = f"__rottemp_{authority}"
    new_pub, new_priv = gen_keypair(temp_name, bits=2048)
    new_pub["authority"]  = authority
    new_priv["authority"] = authority

    new_fingerprint = compute_fingerprint(new_pub)
    rotation_proof  = sign(new_fingerprint, old_priv)

    res = _session.post(f"{REGISTRY}/rotate",
                        json={"authority": authority, "new_public_key": new_pub,
                              "new_fingerprint": new_fingerprint, "rotation_proof": rotation_proof},
                        headers=REGISTRY_HEADERS)

    for suffix in ["_public.json", "_private.json"]:
        try: os.remove(f"keys/{temp_name}{suffix}")
        except OSError: pass

    if not res.ok:
        return jsonify(res.json()), res.status_code

    # Encrypt the new private key with the same passphrase and save
    json.dump(encrypt_key(new_priv, passphrase),
              open(f"keys/{authority}_private.json", "w"), indent=2)
    json.dump(new_pub, open(f"keys/{authority}_public.json", "w"), indent=2)

    return jsonify({"status": "rotated", "new_fingerprint": new_fingerprint})


# ── Standard sign / verify ───────────────────────────────────────────────────

@app.route("/api/sign", methods=["POST"])
@rate_limit(10, 60)
def sign_document():
    authority  = request.form["authority"]
    passphrase = request.form.get("passphrase", "")
    doc        = request.files["document"]
    filename   = secure_filename(doc.filename)
    doc_path   = f"uploads/{filename}"
    doc.save(doc_path)

    priv_path = f"keys/{authority}_private.json"
    if not os.path.exists(priv_path):
        return jsonify({"error": f"No private key found for '{authority}'"}), 404

    key_data = json.load(open(priv_path))
    if is_encrypted(key_data):
        err = validate_passphrase(passphrase)
        if err:
            return jsonify({"error": err}), 400

    try:
        priv_key = decrypt_key(key_data, passphrase)
    except ValueError as e:
        return jsonify({"error": str(e)}), 401

    pub_resp = _session.get(f"{REGISTRY}/key/{authority}")
    if not pub_resp.ok:
        return jsonify({"error": "Authority not found or key expired in registry"}), 400

    doc_hash  = hash_file(doc_path)
    signature = sign(doc_hash, priv_key)
    cert = {
        "authority":    authority,
        "document":     filename,
        "timestamp":    datetime.datetime.utcnow().isoformat(),
        "fingerprint":  pub_resp.json()["fingerprint"],
        "document_hash": doc_hash,
        "signature":    signature,
    }
    cert_path = f"certs/{filename}.cert"
    json.dump(cert, open(cert_path, "w"), indent=2)
    return send_file(cert_path, as_attachment=True)

@app.route("/api/verify", methods=["POST"])
def verify_document():
    doc       = request.files["document"]
    cert_file = request.files["cert"]
    filename  = secure_filename(doc.filename)
    doc_path  = f"uploads/{filename}"
    doc.save(doc_path)
    cert = json.load(cert_file)

    reg_resp = _session.get(f"{REGISTRY}/key/{cert['authority']}")
    if reg_resp.status_code == 410:
        return jsonify({"result": "REJECTED", "reason": "Authority key has expired. The authority must rotate their key."})
    reg_entry = reg_resp.json()
    if "error" in reg_entry:
        return jsonify({"result": "REJECTED", "reason": "Authority not found in registry"})
    if reg_entry.get("revoked"):
        return jsonify({"result": "REJECTED", "reason": "Key has been revoked"})
    if cert.get("fingerprint") and reg_entry.get("fingerprint") != cert.get("fingerprint"):
        if reg_entry.get("rotated_from"):
            return jsonify({"result": "REJECTED", "reason": "Authority key has been rotated. Documents signed with the old key are no longer valid. Please re-sign with the current key."})

    pin_result = check_key(
        cert["authority"],
        reg_entry["fingerprint"],
        rotated=reg_entry.get("rotated_from") is not None
    )
    fresh_hash = hash_file(doc_path)
    is_valid   = verify(fresh_hash, cert["signature"], reg_entry["public_key"])
    if is_valid:
        return jsonify({"result": "AUTHENTIC", "pin_status": pin_result,
                        "authority": cert["authority"], "signed_at": cert["timestamp"]})
    return jsonify({"result": "REJECTED", "reason": "Signature does not match — document tampered or forged"})


# ── Blind signatures ─────────────────────────────────────────────────────────

@app.route("/api/pubkey/<authority>")
def get_pubkey(authority):
    reg_resp = _session.get(f"{REGISTRY}/key/{authority}")
    if reg_resp.status_code == 410:
        return jsonify({"error": "Key expired"}), 410
    if not reg_resp.ok:
        return jsonify({"error": "Authority not found"}), 404
    entry = reg_resp.json()
    pub   = entry["public_key"]
    return jsonify({"n_hex": hex(pub["n"]), "e": pub["e"],
                    "fingerprint": entry["fingerprint"], "authority": authority})

@app.route("/api/blind-sign", methods=["POST"])
@rate_limit(10, 60)
def blind_sign():
    data        = request.json
    authority   = data["authority"]
    blinded_hex = data["blinded_hash"]
    passphrase  = data.get("passphrase", "")

    priv_path = f"keys/{authority}_private.json"
    if not os.path.exists(priv_path):
        return jsonify({"error": f"No private key for '{authority}'"}), 404

    reg_resp = _session.get(f"{REGISTRY}/key/{authority}")
    if reg_resp.status_code == 410:
        return jsonify({"error": "Authority key has expired"}), 410
    if not reg_resp.ok:
        return jsonify({"error": "Authority not found in registry"}), 404

    key_data = json.load(open(priv_path))
    if is_encrypted(key_data):
        err = validate_passphrase(passphrase)
        if err:
            return jsonify({"error": err}), 400

    try:
        priv = decrypt_key(key_data, passphrase)
    except ValueError as e:
        return jsonify({"error": str(e)}), 401

    blind_sig = sign(blinded_hex, priv)
    return jsonify({"blind_signature": blind_sig, "authority": authority})


# ── Merkle selective disclosure ───────────────────────────────────────────────

@app.route("/api/sign-selective", methods=["POST"])
@rate_limit(10, 60)
def sign_selective():
    authority   = request.form["authority"]
    fields_json = request.form["fields"]
    passphrase  = request.form.get("passphrase", "")

    priv_path = f"keys/{authority}_private.json"
    if not os.path.exists(priv_path):
        return jsonify({"error": f"No private key for '{authority}'"}), 404

    try:
        fields = json.loads(fields_json)
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON fields"}), 400

    if not isinstance(fields, dict) or not fields:
        return jsonify({"error": "Fields must be a non-empty JSON object"}), 400

    reg_resp = _session.get(f"{REGISTRY}/key/{authority}")
    if reg_resp.status_code == 410:
        return jsonify({"error": "Authority key has expired"}), 410
    if not reg_resp.ok:
        return jsonify({"error": "Authority not found in registry"}), 404
    fingerprint = reg_resp.json()["fingerprint"]

    key_data = json.load(open(priv_path))
    if is_encrypted(key_data):
        err = validate_passphrase(passphrase)
        if err:
            return jsonify({"error": err}), 400

    try:
        priv = decrypt_key(key_data, passphrase)
    except ValueError as e:
        return jsonify({"error": str(e)}), 401

    field_names  = list(fields.keys())
    leaf_hashes  = [hash_leaf(k, fields[k]) for k in field_names]
    _, root      = build_tree(leaf_hashes)
    signature    = sign(root, priv)

    cert = {
        "type":        "selective",
        "authority":   authority,
        "timestamp":   datetime.datetime.utcnow().isoformat(),
        "fingerprint": fingerprint,
        "merkle_root": root,
        "signature":   signature,
        "field_count": len(field_names),
        "fields": {
            name: {"value": fields[name], "leaf_hash": leaf_hashes[i], "index": i}
            for i, name in enumerate(field_names)
        },
    }
    ts        = datetime.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    cert_path = f"certs/selective_{authority}_{ts}.cert"
    json.dump(cert, open(cert_path, "w"), indent=2)
    return send_file(cert_path, as_attachment=True)

@app.route("/api/generate-proof", methods=["POST"])
def generate_proof():
    data          = request.json
    cert          = data["cert"]
    reveal_fields = data["reveal_fields"]

    if cert.get("type") != "selective":
        return jsonify({"error": "Not a selective disclosure certificate"}), 400

    fields_data  = cert["fields"]
    sorted_items = sorted(fields_data.items(), key=lambda x: x[1]["index"])

    for name, fd in sorted_items:
        if hash_leaf(name, fd["value"]) != fd["leaf_hash"]:
            return jsonify({"error": f"Certificate integrity failed on field '{name}'"}), 400

    leaf_hashes  = [fd["leaf_hash"] for _, fd in sorted_items]
    levels, root = build_tree(leaf_hashes)

    if root != cert["merkle_root"]:
        return jsonify({"error": "Merkle root mismatch — certificate may be tampered"}), 400

    disclosed = {}
    for name in reveal_fields:
        if name not in fields_data:
            return jsonify({"error": f"Field '{name}' not in certificate"}), 400
        fd = fields_data[name]
        disclosed[name] = {"value": fd["value"], "leaf_hash": fd["leaf_hash"],
                           "proof": get_proof(levels, fd["index"])}

    return jsonify({
        "type":          "disclosure",
        "authority":     cert["authority"],
        "timestamp":     cert["timestamp"],
        "fingerprint":   cert["fingerprint"],
        "merkle_root":   cert["merkle_root"],
        "signature":     cert["signature"],
        "disclosed":     disclosed,
        "total_fields":  cert["field_count"],
        "hidden_fields": cert["field_count"] - len(disclosed),
    })

@app.route("/api/verify-selective", methods=["POST"])
def verify_selective():
    disclosure = request.json
    if disclosure.get("type") != "disclosure":
        return jsonify({"result": "REJECTED", "reason": "Not a disclosure proof"}), 400

    authority = disclosure["authority"]
    reg_resp  = _session.get(f"{REGISTRY}/key/{authority}")
    if reg_resp.status_code == 410:
        return jsonify({"result": "REJECTED", "reason": "Authority key has expired."})
    if not reg_resp.ok:
        return jsonify({"result": "REJECTED", "reason": "Authority not found in registry"})

    reg_entry = reg_resp.json()
    if reg_entry.get("revoked"):
        return jsonify({"result": "REJECTED", "reason": "Key has been revoked"})
    if reg_entry["fingerprint"] != disclosure.get("fingerprint"):
        return jsonify({"result": "REJECTED", "reason": "Certificate fingerprint does not match registry"})

    if not verify(disclosure["merkle_root"], disclosure["signature"], reg_entry["public_key"]):
        return jsonify({"result": "REJECTED", "reason": "RSA signature on Merkle root is invalid"})

    disclosed = disclosure["disclosed"]
    for name, fd in disclosed.items():
        if hash_leaf(name, fd["value"]) != fd["leaf_hash"]:
            return jsonify({"result": "REJECTED", "reason": f"Field value tampered: '{name}'"})
        if not verify_proof(fd["leaf_hash"], fd["proof"], disclosure["merkle_root"]):
            return jsonify({"result": "REJECTED", "reason": f"Merkle proof failed for field: '{name}'"})

    return jsonify({
        "result":           "AUTHENTIC",
        "authority":        authority,
        "signed_at":        disclosure["timestamp"],
        "disclosed_fields": list(disclosed.keys()),
        "total_fields":     disclosure["total_fields"],
        "hidden_fields":    disclosure["hidden_fields"],
    })


def compute_fingerprint(public_key):
    import hashlib
    return hashlib.sha256(json.dumps(public_key, sort_keys=True).encode()).hexdigest()

if __name__ == "__main__":
    app.run(port=5000, debug=True, ssl_context="adhoc")
