"""Simple command-line interface for the Secure File Sharing System (SFS)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__
from .config import SFSConfig, SUPPORTED_RSA_KEY_SIZES
from .crypto_engine import decrypt_file, encrypt_file, inspect_package
from .exceptions import SFSError
from .keys import generate_rsa_keypair, load_private_key, load_public_key, public_key_fingerprint, save_keypair
from .replay_guard import ReplayGuard


def _resolve_passphrase(passphrase_arg: str | None, prompt_flag: bool, prompt_label: str) -> str | None:
    if passphrase_arg is not None:
        return passphrase_arg
    if prompt_flag:
        return getpass.getpass(prompt_label)
    return None


def cmd_keygen(args: argparse.Namespace, cfg: SFSConfig) -> int:
    key_size = args.key_size or cfg.rsa_key_size
    passphrase = _resolve_passphrase(args.passphrase, args.prompt_passphrase, "Enter passphrase for new private key: ")

    out_dir = Path(args.out_dir)
    priv_path = out_dir / f"{args.name}_private.pem"
    pub_path = out_dir / f"{args.name}_public.pem"

    private_key, public_key = generate_rsa_keypair(key_size=key_size)
    save_keypair(private_key, priv_path, pub_path, passphrase=passphrase)

    fp = public_key_fingerprint(public_key)
    print(f"[OK] Generated RSA-{key_size} key pair for '{args.name}'")
    print(f"     Private key : {priv_path}{' (passphrase-protected)' if passphrase else ' (unencrypted)'}")
    print(f"     Public key  : {pub_path}")
    print(f"     Fingerprint : {fp}")
    return 0


def cmd_fingerprint(args: argparse.Namespace, _cfg: SFSConfig) -> int:
    pub_key = load_public_key(args.public_key)
    fp = public_key_fingerprint(pub_key)
    print(f"Public key  : {args.public_key}")
    print(f"Key size    : {pub_key.key_size} bits")
    print(f"SHA-256 FP  : {fp}")
    return 0


def cmd_send(args: argparse.Namespace, cfg: SFSConfig) -> int:
    passphrase = _resolve_passphrase(args.passphrase, args.prompt_passphrase, "Enter sender private key passphrase: ")
    sender_priv = load_private_key(args.sender_key, passphrase=passphrase)
    recipient_pub = load_public_key(args.recipient_pub)

    ttl = args.ttl if args.ttl is not None else cfg.default_ttl_seconds
    package = encrypt_file(
        input_path=args.input,
        output_package_path=args.output,
        sender_private_key=sender_priv,
        recipient_public_key=recipient_pub,
        ttl_seconds=ttl,
    )
    header = package["header"]
    print(f"[OK] Encrypted & signed file saved to: {args.output}")
    print(f"     Package ID   : {header['package_id']}")
    print(f"     Filename     : {header['filename']}")
    print(f"     Sender FP    : {header['sender_key_id'][:16]}...")
    print(f"     Recipient FP : {header['recipient_key_id'][:16]}...")
    print(f"     Expires (UTC): {header['expires_at']}")
    return 0


def cmd_receive(args: argparse.Namespace, cfg: SFSConfig) -> int:
    passphrase = _resolve_passphrase(args.passphrase, args.prompt_passphrase, "Enter recipient private key passphrase: ")
    recipient_priv = load_private_key(args.recipient_key, passphrase=passphrase)
    sender_pub = load_public_key(args.sender_pub)

    replay_guard = None
    if not args.no_replay_check:
        cache_path = Path(args.replay_cache) if args.replay_cache else cfg.replay_cache_path
        replay_guard = ReplayGuard(cache_path)

    saved_path, result = decrypt_file(
        package_path=args.package,
        output_dir=args.out_dir,
        recipient_private_key=recipient_priv,
        sender_public_key=sender_pub,
        replay_guard=replay_guard,
        output_filename=args.output_name,
        check_expiry=not args.no_expiry_check,
    )
    print(f"[OK] Verified & decrypted file saved to: {saved_path}")
    print(f"     Package ID      : {result.package_id}")
    print(f"     Plaintext Size  : {len(result.plaintext)} bytes")
    print(f"     Plaintext SHA256: {result.plaintext_sha256}")
    return 0


def cmd_inspect(args: argparse.Namespace, _cfg: SFSConfig) -> int:
    info = inspect_package(args.package)
    print(json.dumps(info, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sfs",
        description=(
            "Simple Secure File Sharing System (AES-256-GCM + RSA-OAEP + RSA-PSS + SHA-256)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sfs {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_key = sub.add_parser("keygen", help="Generate an RSA key pair (PEM).")
    p_key.add_argument("--name", required=True, help="Key owner label (e.g., alice, bob).")
    p_key.add_argument("--out-dir", default="keys", help="Output directory for PEM files (default: keys).")
    p_key.add_argument(
        "--key-size",
        type=int,
        choices=SUPPORTED_RSA_KEY_SIZES,
        default=None,
        help="RSA modulus size in bits (default from config: 2048).",
    )
    p_key.add_argument("--passphrase", default=None, help="Optional passphrase to encrypt private key.")
    p_key.add_argument(
        "--prompt-passphrase",
        action="store_true",
        help="Interactively prompt for private key passphrase.",
    )
    p_key.set_defaults(func=cmd_keygen)

    # fingerprint
    p_fp = sub.add_parser("fingerprint", help="Print SHA-256 fingerprint of an RSA public key.")
    p_fp.add_argument("--public-key", required=True, help="Path to PEM public key.")
    p_fp.set_defaults(func=cmd_fingerprint)

    # send
    p_send = sub.add_parser("send", help="Encrypt and sign a file into a secure .sfs.json package.")
    p_send.add_argument("--input", required=True, help="Path to plaintext input file.")
    p_send.add_argument("--output", required=True, help="Path to output .sfs.json package.")
    p_send.add_argument("--sender-key", required=True, help="Path to sender RSA private key PEM.")
    p_send.add_argument("--recipient-pub", required=True, help="Path to recipient RSA public key PEM.")
    p_send.add_argument("--ttl", type=int, default=None, help="Package validity in seconds (default: 86400).")
    p_send.add_argument("--passphrase", default=None, help="Sender private key passphrase (if encrypted).")
    p_send.add_argument(
        "--prompt-passphrase",
        action="store_true",
        help="Interactively prompt for sender private key passphrase.",
    )
    p_send.set_defaults(func=cmd_send)

    # receive
    p_recv = sub.add_parser("receive", help="Verify signature, freshness, replay cache, and decrypt package.")
    p_recv.add_argument("--package", required=True, help="Path to .sfs.json package.")
    p_recv.add_argument("--out-dir", default="received", help="Directory where decrypted file is saved.")
    p_recv.add_argument("--output-name", default=None, help="Optional override filename.")
    p_recv.add_argument("--recipient-key", required=True, help="Path to recipient RSA private key PEM.")
    p_recv.add_argument("--sender-pub", required=True, help="Path to trusted sender RSA public key PEM.")
    p_recv.add_argument("--replay-cache", default=None, help="Path to replay cache JSON file.")
    p_recv.add_argument("--no-replay-check", action="store_true", help="Disable replay cache check.")
    p_recv.add_argument("--no-expiry-check", action="store_true", help="Disable package expiry check.")
    p_recv.add_argument("--passphrase", default=None, help="Recipient private key passphrase (if encrypted).")
    p_recv.add_argument(
        "--prompt-passphrase",
        action="store_true",
        help="Interactively prompt for recipient private key passphrase.",
    )
    p_recv.set_defaults(func=cmd_receive)

    # inspect
    p_ins = sub.add_parser("inspect", help="Display public header metadata and component sizes of a package.")
    p_ins.add_argument("--package", required=True, help="Path to .sfs.json package.")
    p_ins.set_defaults(func=cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    cfg = SFSConfig.from_env()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args, cfg)
    except (SFSError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
