"""End-to-End Encryption (E2EE) using X25519 ECDH, HKDF-SHA256, and AES-256-GCM."""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HKDF_INFO = b"intrasocial-e2ee-dm-v1"
VAULT_PBKDF2_ITERATIONS = 310_000


@dataclass(frozen=True)
class KeyPairBundle:
    """Generated identity keypair and encrypted vault representation."""

    public_key_b64: str
    private_key_b64: str
    encrypted_private_key_b64: str
    key_salt_b64: str
    key_nonce_b64: str
    key_fingerprint: str


def compute_key_fingerprint(public_key_b64: str) -> str:
    """Compute a human-verifiable SHA-256 fingerprint for an X25519 public key."""
    raw = base64.b64decode(public_key_b64.encode("ascii"))
    digest = hashlib.sha256(raw).hexdigest().upper()
    return ":".join(digest[i : i + 4] for i in range(0, 32, 4))


def _derive_vault_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=VAULT_PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def generate_identity_bundle(password: str) -> KeyPairBundle:
    """Generate an X25519 identity keypair and encrypt the private key for client vault storage."""
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()

    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    public_key_b64 = base64.b64encode(pub_bytes).decode("ascii")
    private_key_b64 = base64.b64encode(priv_bytes).decode("ascii")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    vault_key = _derive_vault_key(password, salt)
    encrypted_priv = AESGCM(vault_key).encrypt(nonce, priv_bytes, b"intrasocial-key-vault-v1")

    return KeyPairBundle(
        public_key_b64=public_key_b64,
        private_key_b64=private_key_b64,
        encrypted_private_key_b64=base64.b64encode(encrypted_priv).decode("ascii"),
        key_salt_b64=base64.b64encode(salt).decode("ascii"),
        key_nonce_b64=base64.b64encode(nonce).decode("ascii"),
        key_fingerprint=compute_key_fingerprint(public_key_b64),
    )


def unlock_private_key(
    encrypted_private_key_b64: str,
    key_salt_b64: str,
    key_nonce_b64: str,
    password: str,
) -> str:
    """Decrypt the user's X25519 private key in memory using their login password."""
    salt = base64.b64decode(key_salt_b64.encode("ascii"))
    nonce = base64.b64decode(key_nonce_b64.encode("ascii"))
    encrypted_priv = base64.b64decode(encrypted_private_key_b64.encode("ascii"))
    vault_key = _derive_vault_key(password, salt)
    try:
        priv_bytes = AESGCM(vault_key).decrypt(nonce, encrypted_priv, b"intrasocial-key-vault-v1")
    except Exception as exc:
        raise ValueError("Failed to unlock E2EE private key vault.") from exc
    return base64.b64encode(priv_bytes).decode("ascii")


def derive_shared_aes_key(my_private_key_b64: str, peer_public_key_b64: str) -> bytes:
    """Derive a 256-bit AES-GCM key via X25519 ECDH and HKDF-SHA256."""
    priv_bytes = base64.b64decode(my_private_key_b64.encode("ascii"))
    pub_bytes = base64.b64decode(peer_public_key_b64.encode("ascii"))
    priv_key = X25519PrivateKey.from_private_bytes(priv_bytes)
    peer_pub_key = X25519PublicKey.from_public_bytes(pub_bytes)
    shared_secret = priv_key.exchange(peer_pub_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO,
    ).derive(shared_secret)


def encrypt_direct_message(
    plaintext: str,
    my_private_key_b64: str,
    peer_public_key_b64: str,
    sender_username: str,
    recipient_username: str,
    created_at: str,
) -> dict[str, str]:
    """Encrypt a direct message client-side with AES-256-GCM and authenticated metadata."""
    if not plaintext.strip():
        raise ValueError("Message cannot be empty.")
    aes_key = derive_shared_aes_key(my_private_key_b64, peer_public_key_b64)
    nonce = os.urandom(12)
    aad = f"{sender_username}|{recipient_username}|{created_at}"
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad.encode("utf-8"),
    )
    return {
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "aad": aad,
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    aad: str,
    my_private_key_b64: str,
    peer_public_key_b64: str,
) -> str:
    """Decrypt an AES-256-GCM direct message using the local private key and peer public key."""
    aes_key = derive_shared_aes_key(my_private_key_b64, peer_public_key_b64)
    ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"))
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(nonce, ciphertext, aad.encode("utf-8"))
    except Exception as exc:
        raise ValueError("Unable to decrypt message: authentication tag or key mismatch.") from exc
    return plaintext_bytes.decode("utf-8")
