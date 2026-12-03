"""Issuer cryptographic key store."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Optional
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from rctyping_common.certificate import (
    Ed25519KeyStore,
    b64url_decode,
    b64url_encode,
)

_BRAIN_KEY_ENC_PREFIX = "enc:v1:"


def _derive_kek(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


class KeyStore(Ed25519KeyStore):
    """Manages the local Ed25519 signing keypair and local AES-256-GCM encryption key."""

    def __init__(self, keys_dir: Path, passphrase: Optional[str] = None) -> None:
        self.brain_key_file = Path(keys_dir) / "brain.key"
        self._brain_key: Optional[bytes] = None
        super().__init__(keys_dir=keys_dir, passphrase=passphrase, key_filename="issuer.key")

    def _encrypt_brain_key(self, raw_key: bytes, passphrase: str) -> str:
        salt = os.urandom(16)
        kek = _derive_kek(passphrase, salt)
        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, raw_key, b"brain.key.v1")
        return f"{_BRAIN_KEY_ENC_PREFIX}{b64url_encode(salt)}:{b64url_encode(nonce + ct)}"

    def _decrypt_brain_key(self, stored: str, passphrase: Optional[str]) -> bytes:
        if stored.startswith(_BRAIN_KEY_ENC_PREFIX):
            if not passphrase:
                raise ValueError("brain.key is encrypted; RCTYPING_KEY_PASSPHRASE is required")
            parts = stored[len(_BRAIN_KEY_ENC_PREFIX):].split(":", 1)
            if len(parts) != 2:
                raise ValueError("Malformed encrypted brain.key")
            salt = b64url_decode(parts[0])
            raw_ct = b64url_decode(parts[1])
            kek = _derive_kek(passphrase, salt)
            nonce, ct = raw_ct[:12], raw_ct[12:]
            return AESGCM(kek).decrypt(nonce, ct, b"brain.key.v1")
        return b64url_decode(stored)

    def _load_or_generate(self) -> None:
        super()._load_or_generate()
        if self.brain_key_file.exists():
            with open(self.brain_key_file, "r", encoding="utf-8") as f:
                stored = f.read().strip()
            self._brain_key = self._decrypt_brain_key(stored, self.passphrase)
            if self.passphrase and not stored.startswith(_BRAIN_KEY_ENC_PREFIX):
                with open(self.brain_key_file, "w", encoding="utf-8") as f:
                    f.write(self._encrypt_brain_key(self._brain_key, self.passphrase))
                self._secure_file_permissions(self.brain_key_file)
        else:
            self._brain_key = AESGCM.generate_key(bit_length=256)
            encoded = (
                self._encrypt_brain_key(self._brain_key, self.passphrase)
                if self.passphrase
                else b64url_encode(self._brain_key)
            )
            with open(self.brain_key_file, "w", encoding="utf-8") as f:
                f.write(encoded)
            self._secure_file_permissions(self.brain_key_file)

    @property
    def cookie_secret(self) -> bytes:
        """Derive a stable HMAC key for signing visitor session cookies."""
        raw_priv = self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return hashlib.sha256(b"rctyping-visitor-cookie-v1:" + raw_priv).digest()

    def encrypt_text(self, plaintext: str) -> str:
        """Encrypt UTF-8 plaintext using local AES-256-GCM key."""
        assert self._brain_key is not None
        nonce = os.urandom(12)
        aesgcm = AESGCM(self._brain_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return b64url_encode(nonce + ciphertext)

    def decrypt_text(self, token: str) -> str:
        """Decrypt base64url AES-256-GCM token back to UTF-8 plaintext."""
        assert self._brain_key is not None
        raw = b64url_decode(token)
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(self._brain_key)
        return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
