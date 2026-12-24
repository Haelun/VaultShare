"""Replay attack protection using a persistent seen-package registry."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .exceptions import ReplayAttackError


class ReplayGuard:
    """Tracks processed package IDs to detect and reject replayed packages."""

    def __init__(self, cache_path: Path | str) -> None:
        self.cache_path = Path(cache_path)

    def _load(self) -> dict[str, dict[str, str]]:
        if not self.cache_path.is_file():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, records: dict[str, dict[str, str]]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(records, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def check_not_replayed(self, package_id: str) -> None:
        """Raise ReplayAttackError if package_id was already accepted."""
        records = self._load()
        if package_id in records:
            seen_at = records[package_id].get("received_at", "unknown time")
            raise ReplayAttackError(
                f"Replay detected: package_id '{package_id}' was already processed at {seen_at}."
            )

    def record(self, package_id: str, expires_at: str) -> None:
        """Persist package_id after successful verification and decryption."""
        records = self._load()
        records[package_id] = {
            "received_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "expires_at": expires_at,
        }
        self._save(records)

    def clear(self) -> None:
        """Remove the replay cache file (useful in tests or administrative resets)."""
        if self.cache_path.exists():
            self.cache_path.unlink()
