"""Build and validate machine-readable compliance evidence reports."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import validate


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "rules" / "evidence.schema.json"


def canonical_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_evidence_report(
    snapshot: dict[str, Any],
    assessments: list[dict[str, Any]],
) -> dict[str, Any]:
    statuses = [assessment["status"] for assessment in assessments]
    passed = statuses.count("PASS")
    failed = statuses.count("FAIL")
    not_assessed = statuses.count("NOT_ASSESSED")
    assessed = passed + failed
    score = round((passed / assessed) * 100, 1) if assessed else None
    raw_payload = {key: value for key, value in snapshot.items() if key != "collection_errors"}

    report = {
        "schema_version": "1.0.0-cr26-pilot",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "collector": {
            "tool": "meraki-nist-evidence-collector",
            "source_platform": "Cisco Meraki Dashboard API v1",
            "target_scope": "Meraki organization (identifier redacted)",
        },
        "summary": {
            "total_controls_evaluated": len(assessments),
            "controls_assessed": assessed,
            "passed": passed,
            "failed": failed,
            "not_assessed": not_assessed,
            "compliance_score_pct": score,
        },
        "raw_snapshot_sha256": canonical_sha256(raw_payload),
        "collection_errors": snapshot.get("collection_errors", []),
        "control_assessments": assessments,
    }
    validate(instance=report, schema=json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
    return report
