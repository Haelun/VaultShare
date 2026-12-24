"""Configuration defaults and optional .env file loading."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROTOCOL_VERSION = "1.0"
SIGNING_DOMAIN_SEPARATOR = b"SFS-v1-SIGN|"

# Cryptographic parameter constants
AES_KEY_BYTES = 32  # 256-bit AES key
GCM_NONCE_BYTES = 12  # 96-bit recommended nonce length (NIST SP 800-38D)
GCM_TAG_BYTES = 16  # 128-bit authentication tag
RSA_PUBLIC_EXPONENT = 65537
SUPPORTED_RSA_KEY_SIZES = (2048, 3072, 4096)

EXPECTED_ALGORITHMS = {
    "symmetric": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "signature": "RSA-PSS-SHA256",
    "hash": "SHA-256",
}


def _load_dotenv(env_path: Path | None = None) -> None:
    """Load simple KEY=VALUE pairs from a local .env file without overwriting os.environ."""
    path = env_path or Path(".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class SFSConfig:
    """Runtime settings for the Secure File Sharing application."""

    rsa_key_size: int = 2048
    default_ttl_seconds: int = 86400  # 24 hours
    max_clock_skew_seconds: int = 300  # 5 minutes
    replay_cache_path: Path = Path("replay_cache.json")

    @classmethod
    def from_env(cls, env_path: Path | None = None) -> "SFSConfig":
        """Build configuration from environment variables (with optional .env)."""
        _load_dotenv(env_path)
        rsa_key_size = int(os.environ.get("SFS_RSA_KEY_SIZE", "2048"))
        if rsa_key_size not in SUPPORTED_RSA_KEY_SIZES:
            raise ValueError(
                f"Unsupported SFS_RSA_KEY_SIZE={rsa_key_size}. "
                f"Choose from {SUPPORTED_RSA_KEY_SIZES}."
            )
        default_ttl = int(os.environ.get("SFS_DEFAULT_TTL_SECONDS", "86400"))
        max_skew = int(os.environ.get("SFS_MAX_CLOCK_SKEW_SECONDS", "300"))
        replay_cache = Path(os.environ.get("SFS_REPLAY_CACHE_PATH", "replay_cache.json"))
        return cls(
            rsa_key_size=rsa_key_size,
            default_ttl_seconds=default_ttl,
            max_clock_skew_seconds=max_skew,
            replay_cache_path=replay_cache,
        )
