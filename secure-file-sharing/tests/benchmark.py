"""Reproducible performance benchmark for the Secure File Sharing System.

Measures send (encrypt + sign) and receive (verify + decrypt) latency,
throughput (MB/s), and package size overhead across controlled file sizes
and RSA key sizes (2048-bit vs 3072-bit) with multiple repetitions.
"""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import cryptography

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.crypto_engine import encrypt_and_sign_bytes, verify_and_decrypt_package
from src.keys import generate_rsa_keypair

# Controlled payload sizes: 1 KB, 10 KB, 100 KB, 1 MB, 5 MB, 10 MB
PAYLOAD_SIZES = [
    ("1 KB", 1024),
    ("10 KB", 10 * 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("5 MB", 5 * 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
]
RSA_KEY_SIZES = [2048, 3072]
REPETITIONS = 10


def run_benchmarks() -> dict[str, object]:
    env_info = {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "repetitions": REPETITIONS,
    }

    keygen_timings_ms: dict[str, dict[str, float]] = {}
    rows: list[dict[str, object]] = []

    for key_size in RSA_KEY_SIZES:
        # Measure RSA key generation time (5 trials)
        kg_samples = []
        sender_priv = sender_pub = recipient_priv = recipient_pub = None
        for _ in range(5):
            t0 = time.perf_counter()
            sender_priv, sender_pub = generate_rsa_keypair(key_size)
            kg_samples.append((time.perf_counter() - t0) * 1000.0)
        recipient_priv, recipient_pub = generate_rsa_keypair(key_size)
        keygen_timings_ms[str(key_size)] = {
            "mean_ms": round(statistics.mean(kg_samples), 2),
            "stdev_ms": round(statistics.stdev(kg_samples), 2),
        }

        for label, size_bytes in PAYLOAD_SIZES:
            payload = os.urandom(size_bytes)
            send_times_ms: list[float] = []
            recv_times_ms: list[float] = []
            pkg_json_bytes = 0

            # Warm-up 1 iteration
            warm_pkg = encrypt_and_sign_bytes(payload, f"bench_{label}.bin", sender_priv, recipient_pub)
            _ = verify_and_decrypt_package(warm_pkg, recipient_priv, sender_pub)

            for _ in range(REPETITIONS):
                t0 = time.perf_counter()
                pkg = encrypt_and_sign_bytes(payload, f"bench_{label}.bin", sender_priv, recipient_pub)
                t1 = time.perf_counter()
                res = verify_and_decrypt_package(pkg, recipient_priv, sender_pub)
                t2 = time.perf_counter()

                assert len(res.plaintext) == size_bytes
                send_times_ms.append((t1 - t0) * 1000.0)
                recv_times_ms.append((t2 - t1) * 1000.0)
                if pkg_json_bytes == 0:
                    pkg_json_bytes = len(json.dumps(pkg).encode("utf-8"))

            send_mean = statistics.mean(send_times_ms)
            send_std = statistics.stdev(send_times_ms)
            recv_mean = statistics.mean(recv_times_ms)
            recv_std = statistics.stdev(recv_times_ms)

            size_mb = size_bytes / (1024 * 1024)
            send_tp = size_mb / (send_mean / 1000.0)
            recv_tp = size_mb / (recv_mean / 1000.0)
            overhead_bytes = pkg_json_bytes - size_bytes
            overhead_pct = (overhead_bytes / size_bytes) * 100.0

            row = {
                "rsa_bits": key_size,
                "size_label": label,
                "size_bytes": size_bytes,
                "repetitions": REPETITIONS,
                "send_mean_ms": round(send_mean, 3),
                "send_std_ms": round(send_std, 3),
                "recv_mean_ms": round(recv_mean, 3),
                "recv_std_ms": round(recv_std, 3),
                "send_throughput_mb_s": round(send_tp, 2),
                "recv_throughput_mb_s": round(recv_tp, 2),
                "package_bytes": pkg_json_bytes,
                "overhead_bytes": overhead_bytes,
                "overhead_pct": round(overhead_pct, 2),
            }
            rows.append(row)
            print(
                f"RSA-{key_size} | {label:>6} | send={send_mean:7.2f} ms ({send_tp:6.2f} MB/s) | "
                f"recv={recv_mean:7.2f} ms ({recv_tp:6.2f} MB/s) | pkg={pkg_json_bytes:,} B"
            )

    return {
        "executed_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "environment": env_info,
        "keygen_timings_ms": keygen_timings_ms,
        "benchmarks": rows,
    }


def main() -> None:
    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    data = run_benchmarks()
    json_path = results_dir / "benchmark_results.json"
    csv_path = results_dir / "benchmark_results.csv"

    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    fieldnames = list(data["benchmarks"][0].keys())
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(data["benchmarks"])

    print(f"\nSaved benchmark JSON: {json_path}")
    print(f"Saved benchmark CSV : {csv_path}")


if __name__ == "__main__":
    main()
