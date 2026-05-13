"""
Private key encryption at rest using AES-256-GCM + PBKDF2-SHA256.

Every new private key is encrypted with a passphrase before being written
to disk. The format stored in the JSON file is:

  {
    "encrypted": true,
    "salt":       "<32 hex chars — 16 random bytes>",
    "nonce":      "<24 hex chars — 12 random bytes>",
    "ciphertext": "<hex of AES-GCM ciphertext + 16-byte auth tag>"
  }

Legacy keys (plain JSON with no "encrypted" field) are still accepted so
existing TEST_AUTHORITY / ATTACKER keypairs keep working.
"""

import os, json
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    """PBKDF2-SHA256 with 310 000 iterations → 256-bit AES key."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=310_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_key(key_dict: dict, passphrase: str) -> dict:
    """
    Encrypt a private key dict with a passphrase.
    Returns an encrypted envelope dict ready to be written to JSON.
    """
    salt      = os.urandom(16)
    nonce     = os.urandom(12)
    aes_key   = _derive_key(passphrase, salt)
    aesgcm    = AESGCM(aes_key)
    plaintext = json.dumps(key_dict).encode("utf-8")
    # AESGCM.encrypt appends the 16-byte auth tag to the ciphertext
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return {
        "encrypted":  True,
        "salt":       salt.hex(),
        "nonce":      nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def decrypt_key(key_data: dict, passphrase: str) -> dict:
    """
    Decrypt a private key dict.
    - Encrypted keys: use passphrase.
    - Legacy plain-JSON keys: returned as-is (backward compatibility).
    Raises ValueError with a clear message if the passphrase is wrong.
    """
    if not key_data.get("encrypted"):
        return key_data                # legacy unencrypted key — still works

    salt       = bytes.fromhex(key_data["salt"])
    nonce      = bytes.fromhex(key_data["nonce"])
    ciphertext = bytes.fromhex(key_data["ciphertext"])
    aes_key    = _derive_key(passphrase, salt)
    aesgcm     = AESGCM(aes_key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Incorrect passphrase — cannot decrypt private key")

    return json.loads(plaintext.decode("utf-8"))


def is_encrypted(key_data: dict) -> bool:
    return bool(key_data.get("encrypted"))
