"""Test runner that executes all unit/security tests and saves evidence to results/."""

from __future__ import annotations

import json
import platform
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

import cryptography

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_security_and_functional import TestSecureFileSharing

CATEGORY_MAP = {
    "T01": "Normal Functionality",
    "T02": "Normal Functionality",
    "T03": "Normal Functionality",
    "T04": "Normal Functionality",
    "T05": "Wrong Key / Credentials",
    "T06": "Wrong Key / Credentials",
    "T07": "Wrong Key / Credentials",
    "T08": "Wrong Key / Credentials",
    "T09": "Data / Tag / Signature Tampering",
    "T10": "Data / Tag / Signature Tampering",
    "T11": "Data / Tag / Signature Tampering",
    "T12": "Data / Tag / Signature Tampering",
    "T13": "Data / Tag / Signature Tampering",
    "T14": "Data / Tag / Signature Tampering",
    "T15": "Application-Specific Threats",
    "T16": "Application-Specific Threats",
    "T17": "Application-Specific Threats",
    "T18": "Application-Specific Threats",
    "T19": "Application-Specific Threats",
    "T20": "Application-Specific Threats",
}


class RecordingTestResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, object]] = []
        self._start_time = 0.0

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self._start_time = time.perf_counter()

    def _record(self, test: unittest.TestCase, status: str, detail: str = "") -> None:
        elapsed_ms = (time.perf_counter() - self._start_time) * 1000.0
        method_name = test._testMethodName
        test_id = method_name.split("_")[1] if "_" in method_name else method_name
        doc = (test.shortDescription() or "").strip()
        self.records.append(
            {
                "id": test_id,
                "category": CATEGORY_MAP.get(test_id, "Other"),
                "name": method_name,
                "description": doc,
                "status": status,
                "duration_ms": round(elapsed_ms, 2),
                "detail": detail,
            }
        )

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._record(test, "PASS", "Observed behavior matched expected cryptographic specification.")

    def addFailure(self, test: unittest.TestCase, err) -> None:
        super().addFailure(test, err)
        self._record(test, "FAIL", self._exc_info_to_string(err, test))

    def addError(self, test: unittest.TestCase, err) -> None:
        super().addError(test, err)
        self._record(test, "ERROR", self._exc_info_to_string(err, test))


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestSecureFileSharing)
    result = RecordingTestResult()
    t0 = time.perf_counter()
    suite.run(result)
    total_s = time.perf_counter() - t0

    passed = sum(1 for r in result.records if r["status"] == "PASS")
    failed = len(result.records) - passed

    payload = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "processor": platform.processor(),
            "python_version": platform.python_version(),
            "cryptography_version": cryptography.__version__,
        },
        "summary": {
            "total": len(result.records),
            "passed": passed,
            "failed": failed,
            "total_duration_seconds": round(total_s, 3),
        },
        "tests": result.records,
    }

    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "test_results.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Also write a clean Markdown report
    lines = [
        "# Functional & Security Test Evidence Report",
        "",
        f"- **Executed (UTC):** `{payload['executed_at_utc']}`",
        f"- **Environment:** `{payload['environment']['os']}` | Python `{payload['environment']['python_version']}` | `cryptography` `{payload['environment']['cryptography_version']}`",
        f"- **Summary:** **{passed}/{len(result.records)} PASSED** (Total runtime: `{payload['summary']['total_duration_seconds']} s`)",
        "",
        "## Reproduction Command",
        "",
        "```bash",
        "python -m unittest discover -s tests -v",
        "python tests/run_all_tests.py",
        "```",
        "",
        "## Test Results Matrix",
        "",
        "| ID | Category | Scenario & Expected Result | Status | Time (ms) |",
        "|---|---|---|---|---:|",
    ]
    for r in result.records:
        lines.append(
            f"| `{r['id']}` | {r['category']} | {r['description']} | **{r['status']}** | {r['duration_ms']:.2f} |"
        )
    lines.append("")

    md_path = results_dir / "test_report.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")

    print(f"Executed {len(result.records)} tests: {passed} PASSED, {failed} FAILED in {total_s:.2f}s")
    print(f"Saved JSON report : {json_path}")
    print(f"Saved MD report   : {md_path}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
