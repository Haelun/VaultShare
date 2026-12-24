"""Core hybrid encryption, digital signature, and verification engine.

Security architecture (Encrypt-then-Sign / Verify-then-Decrypt):
1. Generate fresh 256-bit File Encryption Key (FEK) and 96-bit AES-GCM nonce.
2. Compute SHA-256 of raw plaintext and prepend it inside the encrypted envelope
   (keeps plaintext digest confidential from passive observers).
3. Encrypt envelope using AES-256-GCM with canonical header JSON as AAD.
4. Wrap FEK for the recipient using RSA-OAEP (SHA-256, MGF1-SHA-256).
5. Sign domain-separated digest of (header, encrypted_key, nonce, ciphertext, auth_tag)
   using sender's RSA-PSS (SHA-256, MGF1-SHA-256, MAX_LENGTH salt).
6. On receipt: verify key fingerprints, verify RSA-PSS signature first, check expiry
   and replay cache, unwrap FEK via RSA-OAEP, decrypt & authenticate via AES-256-GCM,
   and confirm embedded plaintext SHA-256 in constant time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import (
    AES_KEY_BYTES,
    EXPECTED_ALGORITHMS,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    PROTOCOL_VERSION,
    SIGNING_DOMAIN_SEPARATOR,
)
from .exceptions import (
    DecryptionError,
    IntegrityError,
    PackageExpiredError,
    PackageFormatError,
    RecipientMismatchError,
    SenderMismatchError,
    SignatureVerificationError,
)
from .keys import public_key_fingerprint
from .replay_guard import ReplayGuard

SHA256_DIGEST_BYTES = 32


@dataclass(frozen=True)
class DecryptedResult:
    """Structured outcome returned after verifying and decrypting a package."""

    filename: str
    plaintext: bytes
    plaintext_sha256: str
    package_id: str
    sender_key_id: str
    recipient_key_id: str
    created_at: str
    expires_at: str


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically for AAD binding and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(text: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise PackageFormatError(f"Invalid Base64 encoding in field '{field_name}'.") from exc


def _parse_iso_utc(timestamp: str, field_name: str) -> datetime:
    try:
        normalized = timestamp.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise PackageFormatError(f"Invalid ISO-8601 timestamp in '{field_name}': {timestamp}") from exc


def _sanitize_filename(filename: str) -> str:
    """Strip directory traversal components from a package filename."""
    clean = Path(filename.replace("\\", "/")).name
    if not clean or clean in {".", ".."}:
        return "decrypted_file.bin"
    return clean


def _build_signing_input(
    header_bytes: bytes,
    encrypted_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    auth_tag: bytes,
) -> bytes:
    """Construct fixed-length domain-separated input for RSA-PSS signing/verification."""
    return b"".join(
        [
            SIGNING_DOMAIN_SEPARATOR,
            hashlib.sha256(header_bytes).digest(),
            hashlib.sha256(encrypted_key).digest(),
            nonce,
            hashlib.sha256(ciphertext).digest(),
            auth_tag,
        ]
    )


def encrypt_and_sign_bytes(
    plaintext: bytes,
    filename: str,
    sender_private_key: rsa.RSAPrivateKey,
    recipient_public_key: rsa.RSAPublicKey,
    ttl_seconds: int = 86400,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Encrypt raw bytes for a recipient and sign the resulting package as the sender."""
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer.")

    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_time = current_time + timedelta(seconds=ttl_seconds)

    safe_name = _sanitize_filename(filename)
    header: dict[str, Any] = {
        "version": PROTOCOL_VERSION,
        "package_id": str(uuid.uuid4()),
        "sender_key_id": public_key_fingerprint(sender_private_key.public_key()),
        "recipient_key_id": public_key_fingerprint(recipient_public_key),
        "filename": safe_name,
        "created_at": current_time.isoformat().replace("+00:00", "Z"),
        "expires_at": expires_time.isoformat().replace("+00:00", "Z"),
        "algorithms": dict(EXPECTED_ALGORITHMS),
    }
    aad = _canonical_json_bytes(header)

    # 1. Embed plaintext SHA-256 inside the encrypted payload (confidential integrity check)
    plaintext_digest = hashlib.sha256(plaintext).digest()
    envelope = plaintext_digest + plaintext

    # 2. Symmetric authenticated encryption (AES-256-GCM) with fresh FEK and 96-bit nonce
    fek = os.urandom(AES_KEY_BYTES)
    nonce = os.urandom(GCM_NONCE_BYTES)
    aesgcm = AESGCM(fek)
    ciphertext_with_tag = aesgcm.encrypt(nonce, envelope, aad)
    ciphertext = ciphertext_with_tag[:-GCM_TAG_BYTES]
    auth_tag = ciphertext_with_tag[-GCM_TAG_BYTES:]

    # 3. Hybrid key encapsulation (RSA-OAEP with SHA-256)
    encrypted_key = recipient_public_key.encrypt(
        fek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 4. Digital signature over full package state (RSA-PSS with SHA-256)
    signing_input = _build_signing_input(aad, encrypted_key, nonce, ciphertext, auth_tag)
    signature = sender_private_key.sign(
        signing_input,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return {
        "header": header,
        "encrypted_key": _b64_encode(encrypted_key),
        "nonce": _b64_encode(nonce),
        "ciphertext": _b64_encode(ciphertext),
        "auth_tag": _b64_encode(auth_tag),
        "signature": _b64_encode(signature),
    }


def _validate_package_structure(package: dict[str, Any]) -> tuple[dict[str, Any], bytes, bytes, bytes, bytes, bytes]:
    """Validate required fields, algorithm identifiers, and Base64 decoding."""
    if not isinstance(package, dict):
        raise PackageFormatError("Package root must be a JSON object.")

    required_top = ("header", "encrypted_key", "nonce", "ciphertext", "auth_tag", "signature")
    for key in required_top:
        if key not in package:
            raise PackageFormatError(f"Missing required top-level field: '{key}'.")

    header = package["header"]
    if not isinstance(header, dict):
        raise PackageFormatError("Field 'header' must be a JSON object.")

    required_header = (
        "version",
        "package_id",
        "sender_key_id",
        "recipient_key_id",
        "filename",
        "created_at",
        "expires_at",
        "algorithms",
    )
    for key in required_header:
        if key not in header:
            raise PackageFormatError(f"Missing required header field: '{key}'.")

    if header["version"] != PROTOCOL_VERSION:
        raise PackageFormatError(f"Unsupported protocol version: {header['version']}.")

    if header["algorithms"] != EXPECTED_ALGORITHMS:
        raise PackageFormatError("Algorithm mismatch or potential downgrade attempt detected.")

    encrypted_key = _b64_decode(package["encrypted_key"], "encrypted_key")
    nonce = _b64_decode(package["nonce"], "nonce")
    ciphertext = _b64_decode(package["ciphertext"], "ciphertext")
    auth_tag = _b64_decode(package["auth_tag"], "auth_tag")
    signature = _b64_decode(package["signature"], "signature")

    if len(nonce) != GCM_NONCE_BYTES:
        raise PackageFormatError(
            f"Invalid nonce length: expected {GCM_NONCE_BYTES} bytes, got {len(nonce)}."
        )
    if len(auth_tag) != GCM_TAG_BYTES:
        raise PackageFormatError(
            f"Invalid GCM auth tag length: expected {GCM_TAG_BYTES} bytes, got {len(auth_tag)}."
        )

    return header, encrypted_key, nonce, ciphertext, auth_tag, signature


def verify_and_decrypt_package(
    package: dict[str, Any],
    recipient_private_key: rsa.RSAPrivateKey,
    sender_public_key: rsa.RSAPublicKey,
    replay_guard: ReplayGuard | None = None,
    check_expiry: bool = True,
    max_clock_skew_seconds: int = 300,
    now: datetime | None = None,
) -> DecryptedResult:
    """Verify authenticity, freshness, and integrity, then decrypt a secure package."""
    header, encrypted_key, nonce, ciphertext, auth_tag, signature = _validate_package_structure(package)
    aad = _canonical_json_bytes(header)

    # 1. Verify expected sender and recipient public key fingerprints
    expected_sender_id = public_key_fingerprint(sender_public_key)
    if not hmac.compare_digest(header["sender_key_id"], expected_sender_id):
        raise SenderMismatchError(
            "Sender key fingerprint in package header does not match the provided sender public key."
        )

    expected_recipient_id = public_key_fingerprint(recipient_private_key.public_key())
    if not hmac.compare_digest(header["recipient_key_id"], expected_recipient_id):
        raise RecipientMismatchError(
            "Recipient key fingerprint in package header does not match your private key."
        )

    # 2. Verify RSA-PSS digital signature BEFORE any decryption (Verify-then-Decrypt)
    signing_input = _build_signing_input(aad, encrypted_key, nonce, ciphertext, auth_tag)
    try:
        sender_public_key.verify(
            signature,
            signing_input,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise SignatureVerificationError(
            "RSA-PSS signature verification failed: package was tampered with or signed by an untrusted key."
        ) from exc

    # 3. Check temporal validity (created_at & expires_at)
    if check_expiry:
        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        created_dt = _parse_iso_utc(header["created_at"], "created_at")
        expires_dt = _parse_iso_utc(header["expires_at"], "expires_at")
        if expires_dt <= created_dt:
            raise PackageExpiredError("Package expires_at must be later than created_at.")
        if current_time > expires_dt:
            raise PackageExpiredError(
                f"Package expired at {header['expires_at']} (current UTC: {current_time.isoformat()})."
            )
        if created_dt > current_time + timedelta(seconds=max_clock_skew_seconds):
            raise PackageExpiredError(
                f"Package created_at ({header['created_at']}) is too far in the future."
            )

    # 4. Replay check (performed AFTER signature verification to prevent unauthenticated cache pollution)
    if replay_guard is not None:
        replay_guard.check_not_replayed(header["package_id"])

    # 5. Unwrap ephemeral FEK using RSA-OAEP (SHA-256)
    try:
        fek = recipient_private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise DecryptionError("RSA-OAEP key unwrapping failed: wrong key or corrupted encrypted_key.") from exc

    if len(fek) != AES_KEY_BYTES:
        raise DecryptionError(f"Unwrapped AES key has unexpected length: {len(fek)} bytes.")

    # 6. Decrypt and authenticate envelope via AES-256-GCM with AAD
    aesgcm = AESGCM(fek)
    try:
        envelope = aesgcm.decrypt(nonce, ciphertext + auth_tag, aad)
    except InvalidTag as exc:
        raise DecryptionError(
            "AES-256-GCM authentication tag verification failed: ciphertext, tag, or header AAD was modified."
        ) from exc

    # 7. Verify embedded plaintext SHA-256 digest
    if len(envelope) < SHA256_DIGEST_BYTES:
        raise IntegrityError("Decrypted envelope is shorter than a SHA-256 digest.")

    embedded_digest = envelope[:SHA256_DIGEST_BYTES]
    plaintext = envelope[SHA256_DIGEST_BYTES:]
    computed_digest = hashlib.sha256(plaintext).digest()
    if not hmac.compare_digest(embedded_digest, computed_digest):
        raise IntegrityError("Plaintext SHA-256 digest mismatch after decryption.")

    # 8. Record package_id to prevent future replay
    if replay_guard is not None:
        replay_guard.record(header["package_id"], header["expires_at"])

    return DecryptedResult(
        filename=_sanitize_filename(header["filename"]),
        plaintext=plaintext,
        plaintext_sha256=computed_digest.hex(),
        package_id=header["package_id"],
        sender_key_id=header["sender_key_id"],
        recipient_key_id=header["recipient_key_id"],
        created_at=header["created_at"],
        expires_at=header["expires_at"],
    )


def encrypt_file(
    input_path: Path | str,
    output_package_path: Path | str,
    sender_private_key: rsa.RSAPrivateKey,
    recipient_public_key: rsa.RSAPublicKey,
    ttl_seconds: int = 86400,
) -> dict[str, Any]:
    """Read a local file, encrypt & sign it, and write the JSON package to disk."""
    in_path = Path(input_path)
    out_path = Path(output_package_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"Input file not found: {in_path}")

    plaintext = in_path.read_bytes()
    package = encrypt_and_sign_bytes(
        plaintext=plaintext,
        filename=in_path.name,
        sender_private_key=sender_private_key,
        recipient_public_key=recipient_public_key,
        ttl_seconds=ttl_seconds,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(package, indent=2), encoding="utf-8")
    return package


def decrypt_file(
    package_path: Path | str,
    output_dir: Path | str,
    recipient_private_key: rsa.RSAPrivateKey,
    sender_public_key: rsa.RSAPublicKey,
    replay_guard: ReplayGuard | None = None,
    output_filename: str | None = None,
    check_expiry: bool = True,
) -> tuple[Path, DecryptedResult]:
    """Load a JSON package, verify & decrypt it, and save the recovered file safely."""
    pkg_path = Path(package_path)
    if not pkg_path.is_file():
        raise FileNotFoundError(f"Package file not found: {pkg_path}")

    try:
        package = json.loads(pkg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PackageFormatError(f"Package file '{pkg_path}' is not valid JSON.") from exc

    result = verify_and_decrypt_package(
        package=package,
        recipient_private_key=recipient_private_key,
        sender_public_key=sender_public_key,
        replay_guard=replay_guard,
        check_expiry=check_expiry,
    )

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _sanitize_filename(output_filename or result.filename)
    destination = out_dir / safe_name
    destination.write_bytes(result.plaintext)
    return destination, result


def inspect_package(package_path: Path | str) -> dict[str, Any]:
    """Return non-sensitive metadata from a secure package without decrypting it."""
    pkg_path = Path(package_path)
    if not pkg_path.is_file():
        raise FileNotFoundError(f"Package file not found: {pkg_path}")
    try:
        package = json.loads(pkg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PackageFormatError(f"Package file '{pkg_path}' is not valid JSON.") from exc

    header, encrypted_key, nonce, ciphertext, auth_tag, signature = _validate_package_structure(package)
    return {
        "header": header,
        "sizes_bytes": {
            "encrypted_key": len(encrypted_key),
            "nonce": len(nonce),
            "ciphertext": len(ciphertext),
            "auth_tag": len(auth_tag),
            "signature": len(signature),
            "package_file": pkg_path.stat().st_size,
        },
    }
