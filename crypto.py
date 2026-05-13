import hashlib
import json
import os
import random


# ── STEP 1: MODULAR EXPONENTIATION ──────────────────────

def mod_exp(base, exp, mod):
    if mod == 1:
        return 0
    result = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp = exp // 2
    return result


# ── STEP 2: PRIME NUMBER GENERATION ─────────────────────

def is_prime(n, k=20):
    if n < 2:
        return False
    if n in (2, 3, 5, 7):
        return True
    if n % 2 == 0:
        return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = mod_exp(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(r - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True


def gen_prime(bits):
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1))
        candidate |= 1
        if is_prime(candidate):
            return candidate


# ── STEP 3: RSA KEY GENERATION ──────────────────────────

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y


def mod_inverse(e, phi):
    gcd, x, _ = extended_gcd(e % phi, phi)
    if gcd != 1:
        raise ValueError("e and phi are not coprime")
    return x % phi


def gen_keypair(authority, bits=2048):
    p = gen_prime(bits // 2)
    q = gen_prime(bits // 2)
    while q == p:
        q = gen_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = mod_inverse(e, phi)
    public_key  = {"authority": authority, "n": n, "e": e}
    private_key = {"authority": authority, "n": n, "d": d}
    os.makedirs("keys", exist_ok=True)
    with open(f"keys/{authority}_public.json", "w") as f:
        json.dump(public_key, f, indent=2)
    with open(f"keys/{authority}_private.json", "w") as f:
        json.dump(private_key, f, indent=2)
    return public_key, private_key


def load_public_key(authority):
    with open(f"keys/{authority}_public.json") as f:
        return json.load(f)


def load_private_key(authority):
    with open(f"keys/{authority}_private.json") as f:
        return json.load(f)


# ── STEP 4: SHA-256 DOCUMENT HASHING ────────────────────

def hash_file(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(public_key):
    key_str = json.dumps(public_key, sort_keys=True)
    return hash_bytes(key_str.encode())


# ── STEP 5: SIGN AND VERIFY ──────────────────────────────

def sign(hash_hex, private_key):
    hash_int      = int(hash_hex, 16)
    n             = private_key["n"]
    d             = private_key["d"]
    signature_int = mod_exp(hash_int, d, n)
    return hex(signature_int)


def verify(hash_hex, signature_hex, public_key):
    hash_int      = int(hash_hex, 16)
    sig_int       = int(signature_hex, 16)
    n             = public_key["n"]
    e             = public_key["e"]
    recovered_int = mod_exp(sig_int, e, n)
    return recovered_int == hash_int

'''
# ── TESTS ────────────────────────────────────────────────

if __name__ == "__main__":
    import tempfile

    print("=" * 50)
    print("CertGuard crypto.py — Full Test Suite")
    print("=" * 50)

    print("\n[Step 1] mod_exp")
    assert mod_exp(2, 10, 15) == 4
    assert mod_exp(123456789, 65537, 999999937) == pow(123456789, 65537, 999999937)
    assert mod_exp(999, 0, 100) == 1
    assert mod_exp(0, 999, 100) == 0
    print("  PASSED")

    print("\n[Step 2] is_prime + gen_prime")
    for p in [2, 3, 5, 7, 11, 97, 7919]:
        assert is_prime(p) == True
    for c in [4, 6, 9, 15, 100]:
        assert is_prime(c) == False
    prime = gen_prime(512)
    assert prime.bit_length() == 512 and is_prime(prime)
    print("  PASSED")

    print("\n[Step 3] gen_keypair (512-bit for speed)")
    pub, priv = gen_keypair("TEST_AUTHORITY", bits=512)
    assert "n" in pub and "e" in pub
    assert "n" in priv and "d" in priv
    assert pub["n"] == priv["n"]
    print("  PASSED")

    print("\n[Step 4] hash_file")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="w") as f:
        f.write("This is a test document for CertGuard.")
        tmp_path = f.name
    h1 = hash_file(tmp_path)
    assert len(h1) == 64
    assert h1 == hash_file(tmp_path)
    print(f"  Hash: {h1[:32]}...")
    print("  PASSED")

    print("\n[Step 5A] legitimate document")
    sig = sign(h1, priv)
    assert verify(h1, sig, pub) == True
    print("  PASSED — accepted")

    print("\n[Step 5B] tampered document")
    with open(tmp_path, "w") as f:
        f.write("This is a TAMPERED document.")
    h_tampered = hash_file(tmp_path)
    assert verify(h_tampered, sig, pub) == False
    print("  PASSED — rejected")

    print("\n[Step 5C] wrong public key")
    pub2, priv2 = gen_keypair("ATTACKER", bits=512)
    assert verify(h1, sig, pub2) == False
    print("  PASSED — rejected")

    print("\n[Step 5D] forged signature")
    fake_sig = sign(h1, priv2)
    assert verify(h1, fake_sig, pub) == False
    print("  PASSED — rejected")

    os.unlink(tmp_path)

    print("\n" + "=" * 50)
    print("ALL TESTS PASSED — ready for Week 2")
    print("=" * 50)
    '''