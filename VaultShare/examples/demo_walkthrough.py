"""Interactive end-to-end demonstration of the Secure File Sharing System.

Runs in an isolated temporary directory (leaves no private keys in the repository)
and demonstrates:
  1. Normal secure file exchange (Alice -> Bob)
  2. Unauthorized recipient rejection (Charlie tries to decrypt)
  3. Ciphertext tampering detection (Eve flips 1 bit)
  4. Replay attack rejection (Eve resends the original valid package)
"""

from __future__ import annotations

import base64
import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.crypto_engine import decrypt_file, encrypt_file, verify_and_decrypt_package
from src.exceptions import SFSError
from src.keys import generate_rsa_keypair, public_key_fingerprint
from src.replay_guard import ReplayGuard


def main() -> None:
    sample_file = ROOT / "examples" / "sample_message.txt"
    print("=== Secure File Sharing System: Live Demo ===\n")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        alice_priv, alice_pub = generate_rsa_keypair(2048)
        bob_priv, bob_pub = generate_rsa_keypair(2048)
        charlie_priv, _charlie_pub = generate_rsa_keypair(2048)

        print(f"Alice FP : {public_key_fingerprint(alice_pub)[:24]}...")
        print(f"Bob FP   : {public_key_fingerprint(bob_pub)[:24]}...\n")

        # 1. Normal send & receive
        pkg_path = tmp_dir / "secret.sfs.json"
        out_dir = tmp_dir / "bob_inbox"
        replay_guard = ReplayGuard(tmp_dir / "bob_replay_cache.json")

        encrypt_file(sample_file, pkg_path, alice_priv, bob_pub, ttl_seconds=3600)
        saved_path, result = decrypt_file(pkg_path, out_dir, bob_priv, alice_pub, replay_guard=replay_guard)
        assert saved_path.read_bytes() == sample_file.read_bytes()
        print("[1] Normal Delivery (Alice -> Bob): PASS")
        print(f"    Recovered '{saved_path.name}' ({len(result.plaintext)} bytes), SHA-256={result.plaintext_sha256[:16]}...\n")

        package = json.loads(pkg_path.read_text(encoding="utf-8"))

        # 2. Wrong recipient (Charlie)
        try:
            verify_and_decrypt_package(package, charlie_priv, alice_pub)
            print("[2] Unauthorized Recipient (Charlie): FAIL (unexpectedly accepted)")
        except SFSError as exc:
            print(f"[2] Unauthorized Recipient (Charlie): PASS (rejected with {type(exc).__name__})")
            print(f"    Reason: {exc}\n")

        # 3. Tampered ciphertext (Eve flips 1 bit)
        tampered = copy.deepcopy(package)
        ct = bytearray(base64.b64decode(tampered["ciphertext"]))
        ct[0] ^= 0x01
        tampered["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
        try:
            verify_and_decrypt_package(tampered, bob_priv, alice_pub)
            print("[3] Ciphertext Tampering (Eve): FAIL (unexpectedly accepted)")
        except SFSError as exc:
            print(f"[3] Ciphertext Tampering (Eve): PASS (rejected with {type(exc).__name__})")
            print(f"    Reason: {exc}\n")

        # 4. Replay attack (Eve resends unmodified valid package)
        try:
            verify_and_decrypt_package(package, bob_priv, alice_pub, replay_guard=replay_guard)
            print("[4] Replay Attack (Eve): FAIL (unexpectedly accepted)")
        except SFSError as exc:
            print(f"[4] Replay Attack (Eve): PASS (rejected with {type(exc).__name__})")
            print(f"    Reason: {exc}\n")

    print("=== Demo completed cleanly (temporary keys discarded) ===")


if __name__ == "__main__":
    main()
