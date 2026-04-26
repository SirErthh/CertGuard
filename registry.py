from flask import Flask, request, jsonify
import json, hashlib, datetime

app = Flask(__name__)
LOG_FILE = "registry_log.json"

def load_log():
    try:
        return json.load(open(LOG_FILE))
    except:
        return []

def save_log(log):
    json.dump(log, open(LOG_FILE, "w"), indent=2)

def chain_hash(entry):
    # Hash this entry to chain with the next one
    return hashlib.sha256(json.dumps(entry).encode()).hexdigest()

@app.route("/register", methods=["POST"])
def register():
    data = request.json
    log = load_log()
    # Check for duplicate authority
    for entry in log:
        if entry["authority"] == data["authority"] and not entry.get("revoked"):
            return jsonify({"error": "Authority already registered"}), 409
    prev_hash = chain_hash(log[-1]) if log else "0" * 64
    entry = {
        "id": len(log) + 1,
        "authority": data["authority"],
        "public_key": data["public_key"],
        "fingerprint": data["fingerprint"],
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "prev_hash": prev_hash,
        "revoked": False
    }
    log.append(entry)
    save_log(log)
    return jsonify({"status": "registered", "entry": entry})

@app.route("/key/<authority>")
def get_key(authority):
    log = load_log()
    for entry in reversed(log):
        if entry["authority"] == authority and not entry["revoked"]:
            return jsonify(entry)
    return jsonify({"error": "Not found"}), 404

@app.route("/log")
def get_log():
    return jsonify(load_log())

@app.route("/revoke", methods=["POST"])
def revoke():
    data = request.json
    log = load_log()
    for entry in log:
        if entry["authority"] == data["authority"]:
            entry["revoked"] = True
            entry["revoked_at"] = datetime.datetime.utcnow().isoformat()
    save_log(log)
    return jsonify({"status": "revoked"})

if __name__ == "__main__":
    app.run(port=5001)
