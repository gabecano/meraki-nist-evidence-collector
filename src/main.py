"""Command-line entry point for live and mock evidence collection."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv

from .collector import MerakiFetcher, collect_snapshot
from .evaluator import evaluate_snapshot
from .schema_builder import build_evidence_report


EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load_mock_data() -> dict[str, Any]:
    """Load sanitized, API-shaped fixture data without making requests."""
    network_data = json.loads((EXAMPLES / "mock_networks.json").read_text(encoding="utf-8"))
    security_by_network = json.loads((EXAMPLES / "mock_network_security.json").read_text(encoding="utf-8"))
    return {
        "admins": json.loads((EXAMPLES / "mock_admins.json").read_text(encoding="utf-8")),
        "login_security": json.loads((EXAMPLES / "mock_login_security.json").read_text(encoding="utf-8")),
        "networks": [
            {
                "network": network,
                "firewall_rules": security_by_network[network["id"]]["firewall_rules"],
                "site_to_site_vpn": security_by_network[network["id"]]["site_to_site_vpn"],
                "syslog_servers": security_by_network[network["id"]]["syslog_servers"],
            }
            for network in network_data
        ],
        "config_templates": json.loads((EXAMPLES / "mock_config_templates.json").read_text(encoding="utf-8")),
        "devices": json.loads((EXAMPLES / "mock_devices.json").read_text(encoding="utf-8")),
        "collection_errors": [],
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and evaluate Meraki compliance evidence.")
    parser.add_argument(
        "--mock-mode",
        action="store_true",
        help="evaluate sanitized fixtures without credentials or network access",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write the evidence JSON to this path instead of stdout",
    )
    args = parser.parse_args(argv)

    if args.mock_mode:
        snapshot = load_mock_data()
    else:
        load_dotenv()
        api_key = os.getenv("MERAKI_API_KEY")
        org_id = os.getenv("MERAKI_ORG_ID")
        if not api_key or not org_id:
            parser.error("set MERAKI_API_KEY and MERAKI_ORG_ID in .env or the environment")
        with MerakiFetcher(api_key) as fetcher:
            snapshot = collect_snapshot(fetcher, org_id)

    assessments = evaluate_snapshot(snapshot)
    report = build_evidence_report(snapshot, assessments)
    output = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Wrote evidence report to {args.output}", file=sys.stderr)
    else:
        print(output)

    return 2 if snapshot.get("collection_errors") else 0
