import json, os

STORE_FILE = "keystore.json"

def load_store():
    try:
        return json.load(open(STORE_FILE))
    except:
        return {}

def save_store(store):
    json.dump(store, open(STORE_FILE, "w"), indent=2)

def pin_key(authority, fingerprint):
    store = load_store()
    store[authority] = fingerprint
    save_store(store)

def check_key(authority, fingerprint, rotated=False):
    store = load_store()
    if authority not in store:
        pin_key(authority, fingerprint)
        return "first_use"          # first time — pinned
    if store[authority] == fingerprint:
        return "ok"                 # matches pinned key
    if rotated:
        pin_key(authority, fingerprint)   # legitimate rotation — update pin
        return "rotated"
    return "warning"                # key changed with no rotation record — possible attack
