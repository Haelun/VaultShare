"""RSA key generation, secure PEM storage, loading, and SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import RSA_PUBLIC_EXPONENT, SUPPORTED_RSA_KEY_SIZES
from .exceptions import KeyLoadError


def generate_rsa_keypair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate a new RSA private/public key pair."""
    if key_size not in SUPPORTED_RSA_KEY_SIZES:
        raise ValueError(
            f"Unsupported RSA key size {key_size}. Allowed: {SUPPORTED_RSA_KEY_SIZES}."
        )
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def save_keypair(
    private_key: rsa.RSAPrivateKey,
    private_key_path: Path | str,
    public_key_path: Path | str,
    passphrase: str | None = None,
) -> tuple[Path, Path]:
    """Serialize and save an RSA key pair in PKCS#8 / SubjectPublicKeyInfo PEM format.

    If a non-empty passphrase is provided, the private key is encrypted using
    BestAvailableEncryption (PBKDF2 + AES-256-CBC/GCM inside PKCS#8).
    """
    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    encryption: serialization.KeySerializationEncryption
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(priv_pem)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        # Windows does not enforce POSIX chmod bits; safe to ignore.
        pass
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def load_private_key(
    private_key_path: Path | str,
    passphrase: str | None = None,
) -> rsa.RSAPrivateKey:
    """Load an RSA private key from a PEM file."""
    path = Path(private_key_path)
    if not path.is_file():
        raise KeyLoadError(f"Private key file not found: {path}")

    password_bytes = passphrase.encode("utf-8") if passphrase else None
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=password_bytes)
    except (ValueError, TypeError) as exc:
        raise KeyLoadError(f"Failed to load private key '{path}': {exc}") from exc

    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyLoadError(f"Key in '{path}' is not an RSA private key.")
    return key


def load_public_key(public_key_path: Path | str) -> rsa.RSAPublicKey:
    """Load an RSA public key from a PEM file."""
    path = Path(public_key_path)
    if not path.is_file():
        raise KeyLoadError(f"Public key file not found: {path}")

    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except ValueError as exc:
        raise KeyLoadError(f"Failed to load public key '{path}': {exc}") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise KeyLoadError(f"Key in '{path}' is not an RSA public key.")
    return key


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Return the hex SHA-256 fingerprint of a public key's SPKI DER encoding."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()
