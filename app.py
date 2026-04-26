from flask import Flask, request, jsonify, render_template, send_file
from crypto import gen_keypair, hash_file, sign, verify
from keystore import check_key
import requests, json, os, datetime

app = Flask(__name__)
REGISTRY = "http://localhost:5001"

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
    log = requests.get(f"{REGISTRY}/log").json()
    return render_template("registry.html", log=log)

@app.route("/api/generate-keys", methods=["POST"])
def generate_keys():
    authority = request.json["authority"]
    pub, priv = gen_keypair(authority, bits=2048)
    # Register public key with registry
    requests.post(f"{REGISTRY}/register", json={
        "authority": authority,
        "public_key": pub,
        "fingerprint": compute_fingerprint(pub)
    })
    # Save private key locally
    path = f"keys/{authority}_private.json"
    json.dump(priv, open(path, "w"))
    return jsonify({"status": "ok", "public_key": pub})

@app.route("/api/sign", methods=["POST"])
def sign_document():
    doc = request.files["document"]
    authority = request.form["authority"]
    doc_path = f"uploads/{doc.filename}"
    doc.save(doc_path)
    # Load private key
    priv = json.load(open(f"keys/{authority}_private.json"))
    # Hash + sign
    doc_hash = hash_file(doc_path)
    priv_key = json.load(open(f"keys/{authority}_private.json"))
    pub_resp = requests.get(f"{REGISTRY}/key/{authority}").json()
    signature = sign(doc_hash, priv_key)
    cert = {
        "authority": authority,
        "document": doc.filename,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "fingerprint": pub_resp["fingerprint"],
        "document_hash": doc_hash,
        "signature": signature
    }
    cert_path = f"certs/{doc.filename}.cert"
    json.dump(cert, open(cert_path, "w"), indent=2)
    return send_file(cert_path, as_attachment=True)

@app.route("/api/verify", methods=["POST"])
def verify_document():
    doc  = request.files["document"]
    cert_file = request.files["cert"]
    doc_path = f"uploads/{doc.filename}"
    doc.save(doc_path)
    cert = json.load(cert_file)
    # Fetch public key from registry using fingerprint
    reg_entry = requests.get(f"{REGISTRY}/key/{cert['authority']}").json()
    if "error" in reg_entry:
        return jsonify({"result": "REJECTED", "reason": "Authority not found in registry"})
    # Check revocation
    if reg_entry.get("revoked"):
        return jsonify({"result": "REJECTED", "reason": "Key has been revoked"})
    # TOFU check
    pin_result = check_key(cert["authority"], reg_entry["fingerprint"])
    # Hash the received document
    fresh_hash = hash_file(doc_path)
    # Verify signature
    pub_key = reg_entry["public_key"]
    is_valid = verify(fresh_hash, cert["signature"], pub_key)
    if is_valid:
        return jsonify({"result": "AUTHENTIC", "pin_status": pin_result, "authority": cert["authority"], "signed_at": cert["timestamp"]})
    else:
        return jsonify({"result": "REJECTED", "reason": "Signature does not match — document tampered or forged"})

def compute_fingerprint(public_key):
    import hashlib
    return hashlib.sha256(json.dumps(public_key, sort_keys=True).encode()).hexdigest()

if __name__ == "__main__":
    app.run(port=5000, debug=True)
