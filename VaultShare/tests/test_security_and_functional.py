"""Comprehensive functional and security test suite for Secure File Sharing System.

Covers all required testing categories:
1. Normal functionality (T01-T04)
2. Wrong keys / credentials (T05-T08)
3. Data / signature / tag / AAD tampering & defense-in-depth (T09-T14)
4. Application-specific threats: replay, expiry, impersonation, downgrade,
   path traversal, and nonce uniqueness (T15-T20)
"""

from __future__ import annotations

import base64
import copy
import hashlib
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli import main as cli_main
from src.crypto_engine import (
    _build_signing_input,
    _canonical_json_bytes,
    decrypt_file,
    encrypt_and_sign_bytes,
    encrypt_file,
    inspect_package,
    verify_and_decrypt_package,
)
from src.exceptions import (
    DecryptionError,
    KeyLoadError,
    PackageExpiredError,
    PackageFormatError,
    RecipientMismatchError,
    ReplayAttackError,
    SenderMismatchError,
    SignatureVerificationError,
)
from src.keys import (
    generate_rsa_keypair,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
    save_keypair,
)
from src.replay_guard import ReplayGuard


def _flip_b64_bit(b64_text: str, byte_index: int = 0, bit_mask: int = 0x01) -> str:
    raw = bytearray(base64.b64decode(b64_text))
    raw[byte_index] ^= bit_mask
    return base64.b64encode(bytes(raw)).decode("ascii")


class TestSecureFileSharing(unittest.TestCase):
    """20 systematic positive and negative tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair(2048)
        cls.bob_priv, cls.bob_pub = generate_rsa_keypair(2048)
        cls.charlie_priv, cls.charlie_pub = generate_rsa_keypair(2048)
        cls.sample_bytes = (ROOT / "examples" / "sample_message.txt").read_bytes()

    # ------------------------------------------------------------------
    # Category 1: Normal Functionality
    # ------------------------------------------------------------------
    def test_T01_keygen_passphrase_and_fingerprint(self) -> None:
        """Normal functionality: encrypted keypair save/load and deterministic SHA-256 fingerprint."""
        with tempfile.TemporaryDirectory() as tmp:
            priv_p = Path(tmp) / "alice_private.pem"
            pub_p = Path(tmp) / "alice_public.pem"
            save_keypair(self.alice_priv, priv_p, pub_p, passphrase="correct-horse-battery")

            loaded_priv = load_private_key(priv_p, passphrase="correct-horse-battery")
            loaded_pub = load_public_key(pub_p)
            self.assertEqual(
                public_key_fingerprint(loaded_priv.public_key()),
                public_key_fingerprint(loaded_pub),
            )
            self.assertEqual(len(public_key_fingerprint(loaded_pub)), 64)

    def test_T02_normal_encrypt_sign_verify_decrypt_text(self) -> None:
        """Normal functionality: Alice encrypts/signs text file; Bob verifies and recovers exact plaintext."""
        pkg = encrypt_and_sign_bytes(
            plaintext=self.sample_bytes,
            filename="sample_message.txt",
            sender_private_key=self.alice_priv,
            recipient_public_key=self.bob_pub,
            ttl_seconds=3600,
        )
        res = verify_and_decrypt_package(pkg, self.bob_priv, self.alice_pub)
        self.assertEqual(res.plaintext, self.sample_bytes)
        self.assertEqual(res.filename, "sample_message.txt")
        self.assertEqual(res.plaintext_sha256, hashlib.sha256(self.sample_bytes).hexdigest())

    def test_T03_binary_and_empty_file_roundtrip(self) -> None:
        """Normal functionality: handles 0-byte empty files and 64 KB arbitrary binary payloads."""
        for name, payload in [("empty.bin", b""), ("random_64k.bin", os.urandom(65536))]:
            with self.subTest(name=name):
                pkg = encrypt_and_sign_bytes(payload, name, self.alice_priv, self.bob_pub)
                res = verify_and_decrypt_package(pkg, self.bob_priv, self.alice_pub)
                self.assertEqual(res.plaintext, payload)
                self.assertEqual(res.plaintext_sha256, hashlib.sha256(payload).hexdigest())

    def test_T04_end_to_end_cli_workflow(self) -> None:
        """Normal functionality: CLI keygen, fingerprint, send, inspect, and receive succeed end-to-end."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            keys_dir = tmp_dir / "keys"
            pkg_path = tmp_dir / "msg.sfs.json"
            out_dir = tmp_dir / "inbox"
            cache_path = tmp_dir / "replay.json"

            self.assertEqual(cli_main(["keygen", "--name", "alice", "--out-dir", str(keys_dir)]), 0)
            self.assertEqual(cli_main(["keygen", "--name", "bob", "--out-dir", str(keys_dir)]), 0)
            self.assertEqual(
                cli_main(["fingerprint", "--public-key", str(keys_dir / "alice_public.pem")]),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "send",
                        "--input",
                        str(ROOT / "examples" / "sample_message.txt"),
                        "--output",
                        str(pkg_path),
                        "--sender-key",
                        str(keys_dir / "alice_private.pem"),
                        "--recipient-pub",
                        str(keys_dir / "bob_public.pem"),
                    ]
                ),
                0,
            )
            self.assertEqual(cli_main(["inspect", "--package", str(pkg_path)]), 0)
            info = inspect_package(pkg_path)
            self.assertEqual(info["header"]["filename"], "sample_message.txt")

            self.assertEqual(
                cli_main(
                    [
                        "receive",
                        "--package",
                        str(pkg_path),
                        "--out-dir",
                        str(out_dir),
                        "--recipient-key",
                        str(keys_dir / "bob_private.pem"),
                        "--sender-pub",
                        str(keys_dir / "alice_public.pem"),
                        "--replay-cache",
                        str(cache_path),
                    ]
                ),
                0,
            )
            self.assertEqual((out_dir / "sample_message.txt").read_bytes(), self.sample_bytes)

    # ------------------------------------------------------------------
    # Category 2: Wrong Keys / Credentials
    # ------------------------------------------------------------------
    def test_T05_wrong_recipient_private_key_rejected(self) -> None:
        """Wrong key: unauthorized recipient (Charlie) cannot decrypt Bob's package."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        with self.assertRaises(RecipientMismatchError):
            verify_and_decrypt_package(pkg, self.charlie_priv, self.alice_pub)

    def test_T06_wrong_rsa_oaep_unwrapping_rejected_even_if_header_forged(self) -> None:
        """Wrong key: RSA-OAEP unwrapping fails if encrypted_key does not match recipient private key."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        # Re-point header recipient_key_id to Charlie and re-sign with Alice's key to reach RSA-OAEP step
        forged = copy.deepcopy(pkg)
        forged["header"]["recipient_key_id"] = public_key_fingerprint(self.charlie_pub)
        aad = _canonical_json_bytes(forged["header"])
        sig_input = _build_signing_input(
            aad,
            base64.b64decode(forged["encrypted_key"]),
            base64.b64decode(forged["nonce"]),
            base64.b64decode(forged["ciphertext"]),
            base64.b64decode(forged["auth_tag"]),
        )
        forged["signature"] = base64.b64encode(
            self.alice_priv.sign(
                sig_input,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        ).decode("ascii")
        with self.assertRaises(DecryptionError):
            verify_and_decrypt_package(forged, self.charlie_priv, self.alice_pub)

    def test_T07_wrong_sender_public_key_rejected(self) -> None:
        """Wrong key: verifying Alice's package using Charlie's public key is rejected."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        with self.assertRaises(SenderMismatchError):
            verify_and_decrypt_package(pkg, self.bob_priv, self.charlie_pub)

    def test_T08_wrong_private_key_passphrase_rejected(self) -> None:
        """Wrong credentials: loading passphrase-encrypted private key with wrong passphrase fails."""
        with tempfile.TemporaryDirectory() as tmp:
            priv_p = Path(tmp) / "enc_priv.pem"
            pub_p = Path(tmp) / "enc_pub.pem"
            save_keypair(self.alice_priv, priv_p, pub_p, passphrase="RightPassword!123")
            with self.assertRaises(KeyLoadError):
                load_private_key(priv_p, passphrase="WrongPassword!999")
            with self.assertRaises(KeyLoadError):
                load_private_key(priv_p, passphrase=None)

    # ------------------------------------------------------------------
    # Category 3: Data / Signature / Tag / AAD Tampering
    # ------------------------------------------------------------------
    def test_T09_ciphertext_bitflip_detected(self) -> None:
        """Tampering: flipping 1 bit in ciphertext is detected and rejected."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        tampered = copy.deepcopy(pkg)
        tampered["ciphertext"] = _flip_b64_bit(tampered["ciphertext"], byte_index=5)
        with self.assertRaises(SignatureVerificationError):
            verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    def test_T10_gcm_auth_tag_bitflip_detected(self) -> None:
        """Tampering: flipping 1 bit in GCM auth_tag is detected and rejected."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        tampered = copy.deepcopy(pkg)
        tampered["auth_tag"] = _flip_b64_bit(tampered["auth_tag"], byte_index=0)
        with self.assertRaises(SignatureVerificationError):
            verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    def test_T11_encrypted_key_bitflip_detected(self) -> None:
        """Tampering: flipping 1 bit in RSA-OAEP encrypted_key is detected and rejected."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        tampered = copy.deepcopy(pkg)
        tampered["encrypted_key"] = _flip_b64_bit(tampered["encrypted_key"], byte_index=10)
        with self.assertRaises(SignatureVerificationError):
            verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    def test_T12_signature_bitflip_detected(self) -> None:
        """Tampering: flipping 1 bit in RSA-PSS signature is detected and rejected."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "secret.txt", self.alice_priv, self.bob_pub)
        tampered = copy.deepcopy(pkg)
        tampered["signature"] = _flip_b64_bit(tampered["signature"], byte_index=12)
        with self.assertRaises(SignatureVerificationError):
            verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    def test_T13_header_aad_metadata_tampering_detected(self) -> None:
        """Tampering: modifying header filename or expires_at invalidates signature and AAD."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "invoice.pdf", self.alice_priv, self.bob_pub)
        for field, new_val in [("filename", "malware.exe"), ("expires_at", "2099-01-01T00:00:00Z")]:
            with self.subTest(field=field):
                tampered = copy.deepcopy(pkg)
                tampered["header"][field] = new_val
                with self.assertRaises(SignatureVerificationError):
                    verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    def test_T14_aes_gcm_defense_in_depth_detects_tampering_after_resign(self) -> None:
        """Tampering (defense-in-depth): even if re-signed with sender key, AES-256-GCM rejects modified ciphertext/AAD."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "invoice.pdf", self.alice_priv, self.bob_pub)
        for mutation in ("ciphertext", "auth_tag", "aad_filename"):
            with self.subTest(mutation=mutation):
                tampered = copy.deepcopy(pkg)
                if mutation == "ciphertext":
                    tampered["ciphertext"] = _flip_b64_bit(tampered["ciphertext"], byte_index=2)
                elif mutation == "auth_tag":
                    tampered["auth_tag"] = _flip_b64_bit(tampered["auth_tag"], byte_index=3)
                else:
                    tampered["header"]["filename"] = "altered.pdf"

                # Re-sign with Alice's key to test that AES-GCM independently blocks tampering
                aad = _canonical_json_bytes(tampered["header"])
                sig_input = _build_signing_input(
                    aad,
                    base64.b64decode(tampered["encrypted_key"]),
                    base64.b64decode(tampered["nonce"]),
                    base64.b64decode(tampered["ciphertext"]),
                    base64.b64decode(tampered["auth_tag"]),
                )
                tampered["signature"] = base64.b64encode(
                    self.alice_priv.sign(
                        sig_input,
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256(),
                    )
                ).decode("ascii")

                with self.assertRaises(DecryptionError):
                    verify_and_decrypt_package(tampered, self.bob_priv, self.alice_pub)

    # ------------------------------------------------------------------
    # Category 4: Application-Specific Threats
    # ------------------------------------------------------------------
    def test_T15_replay_attack_rejected(self) -> None:
        """Application threat: replaying an already-accepted package is rejected by ReplayGuard."""
        with tempfile.TemporaryDirectory() as tmp:
            guard = ReplayGuard(Path(tmp) / "replay_cache.json")
            pkg = encrypt_and_sign_bytes(self.sample_bytes, "transfer.txt", self.alice_priv, self.bob_pub)

            # First delivery succeeds
            res = verify_and_decrypt_package(pkg, self.bob_priv, self.alice_pub, replay_guard=guard)
            self.assertEqual(res.plaintext, self.sample_bytes)

            # Exact replay is rejected
            with self.assertRaises(ReplayAttackError):
                verify_and_decrypt_package(pkg, self.bob_priv, self.alice_pub, replay_guard=guard)

    def test_T16_expired_package_rejected(self) -> None:
        """Application threat: package whose expires_at is in the past is rejected."""
        past = datetime.now(timezone.utc) - timedelta(hours=2)
        pkg = encrypt_and_sign_bytes(
            self.sample_bytes,
            "short_lived.txt",
            self.alice_priv,
            self.bob_pub,
            ttl_seconds=60,
            now=past,
        )
        with self.assertRaises(PackageExpiredError):
            verify_and_decrypt_package(pkg, self.bob_priv, self.alice_pub)

    def test_T17_sender_impersonation_rejected(self) -> None:
        """Application threat: Charlie signs a forged package claiming Alice's sender_key_id."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "fake.txt", self.charlie_priv, self.bob_pub)
        # Charlie replaces sender_key_id with Alice's fingerprint and signs with Charlie's key
        forged = copy.deepcopy(pkg)
        forged["header"]["sender_key_id"] = public_key_fingerprint(self.alice_pub)
        aad = _canonical_json_bytes(forged["header"])
        sig_input = _build_signing_input(
            aad,
            base64.b64decode(forged["encrypted_key"]),
            base64.b64decode(forged["nonce"]),
            base64.b64decode(forged["ciphertext"]),
            base64.b64decode(forged["auth_tag"]),
        )
        forged["signature"] = base64.b64encode(
            self.charlie_priv.sign(
                sig_input,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        ).decode("ascii")
        with self.assertRaises(SignatureVerificationError):
            verify_and_decrypt_package(forged, self.bob_priv, self.alice_pub)

    def test_T18_algorithm_downgrade_rejected(self) -> None:
        """Application threat: modifying algorithm suite (e.g., to RC4) is rejected immediately."""
        pkg = encrypt_and_sign_bytes(self.sample_bytes, "doc.txt", self.alice_priv, self.bob_pub)
        downgraded = copy.deepcopy(pkg)
        downgraded["header"]["algorithms"]["symmetric"] = "RC4"
        with self.assertRaises(PackageFormatError):
            verify_and_decrypt_package(downgraded, self.bob_priv, self.alice_pub)

    def test_T19_path_traversal_filename_sanitized(self) -> None:
        """Application threat: path traversal filename '../../evil.txt' is neutralized on disk."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pkg_path = tmp_dir / "tricky.sfs.json"
            out_dir = tmp_dir / "safe_inbox"
            pkg = encrypt_and_sign_bytes(self.sample_bytes, "../../evil.txt", self.alice_priv, self.bob_pub)
            import json

            pkg_path.write_text(json.dumps(pkg), encoding="utf-8")
            saved_path, res = decrypt_file(pkg_path, out_dir, self.bob_priv, self.alice_pub)
            self.assertEqual(saved_path.parent.resolve(), out_dir.resolve())
            self.assertEqual(saved_path.name, "evil.txt")
            self.assertEqual(res.filename, "evil.txt")

    def test_T20_nonce_uniqueness_and_semantic_security(self) -> None:
        """Cryptographic property: encrypting identical plaintext twice produces distinct nonces and ciphertexts."""
        pkg1 = encrypt_and_sign_bytes(self.sample_bytes, "same.txt", self.alice_priv, self.bob_pub)
        pkg2 = encrypt_and_sign_bytes(self.sample_bytes, "same.txt", self.alice_priv, self.bob_pub)
        self.assertNotEqual(pkg1["header"]["package_id"], pkg2["header"]["package_id"])
        self.assertNotEqual(pkg1["nonce"], pkg2["nonce"])
        self.assertNotEqual(pkg1["encrypted_key"], pkg2["encrypted_key"])
        self.assertNotEqual(pkg1["ciphertext"], pkg2["ciphertext"])
        self.assertNotEqual(pkg1["auth_tag"], pkg2["auth_tag"])
        self.assertNotEqual(pkg1["signature"], pkg2["signature"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
