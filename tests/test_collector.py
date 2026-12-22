import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

from src.collector import MerakiAPIError, MerakiFetcher, collect_snapshot
from src.evaluator import evaluate_snapshot
from src.main import load_mock_data, main
from src.schema_builder import build_evidence_report


class Response:
    def __init__(self, status_code=200, payload=None, headers=None, content=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content if content is not None else (b"{}" if payload is not None else b"")
        self._payload = payload

    def json(self):
        return self._payload


class FakeFetcher:
    def __init__(self, fail_on=None):
        self.fail_on = fail_on
        self.requests = []

    def get(self, path):
        self.requests.append(path)
        if path == self.fail_on:
            raise MerakiAPIError("Meraki API returned HTTP 403.", status_code=403)
        if path.endswith("/loginSecurity"):
            return {"enforceTwoFactorAuth": True}
        if path.endswith("/syslogServers"):
            return {"servers": [{"roles": ["Security events"]}]}
        if path.endswith("/l3FirewallRules"):
            return {"rules": [{"policy": "allow", "srcCidr": "10.0.0.0/8",
                               "destCidr": "203.0.113.0/24", "syslogEnabled": True}]}
        if path.endswith("/siteToSiteVpn"):
            return {"mode": "hub"}
        if path == "/organizations/org-1":
            return {"id": "org-1", "name": "Test organization"}
        return []

    def fetch_all(self, path):
        self.requests.append(path)
        if path.endswith("/networks"):
            return [{
                "id": "N_1",
                "productTypes": ["appliance"],
                "isBoundToConfigTemplate": True,
            }]
        if path.endswith("/configTemplates"):
            return [{"id": "T_1"}]
        if path.endswith("/admins"):
            return [{"id": "A_1"}]
        if path.endswith("/inventory/devices"):
            return []
        return []


class MerakiFetcherTests(unittest.TestCase):
    def test_mock_mode_emits_schema_valid_evidence_without_api_requests(self):
        output = StringIO()
        with patch("src.main.MerakiFetcher") as fetcher, redirect_stdout(output):
            self.assertEqual(main(["--mock-mode"]), 0)

        fetcher.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertEqual(report["summary"]["total_controls_evaluated"], 6)
        self.assertEqual(report["summary"]["passed"], 6)
        self.assertEqual(report["summary"]["compliance_score_pct"], 100.0)
        self.assertNotIn("admin@example.invalid", output.getvalue())
        self.assertNotIn("N_123456789012345678", output.getvalue())
        self.assertEqual(len(report["raw_snapshot_sha256"]), 64)

    def test_authorization_header_and_get(self):
        session = Mock()
        session.headers = {}
        session.request.return_value = Response(payload={"id": "123"})

        fetcher = MerakiFetcher("secret", session=session)

        self.assertEqual(fetcher.get("/organizations/123"), {"id": "123"})
        self.assertEqual(session.headers["Authorization"], "Bearer secret")
        session.request.assert_called_once()

    @patch("src.collector.time.sleep")
    def test_retries_429_using_retry_after(self, sleep):
        session = Mock()
        session.headers = {}
        session.request.side_effect = [
            Response(status_code=429, headers={"Retry-After": "2"}),
            Response(payload=[{"id": "N"}]),
        ]

        fetcher = MerakiFetcher("secret", session=session)

        self.assertEqual(fetcher.get("/organizations"), [{"id": "N"}])
        sleep.assert_called_once_with(2)

    def test_fetch_all_follows_next_link(self):
        session = Mock()
        session.headers = {}
        session.request.side_effect = [
            Response(
                payload=[{"id": "1"}],
                headers={"Link": '<https://api.meraki.com/api/v1/networks/2>; rel="next"'},
            ),
            Response(payload=[{"id": "2"}]),
        ]

        fetcher = MerakiFetcher("secret", session=session)

        self.assertEqual(fetcher.fetch_all("/networks"), [{"id": "1"}, {"id": "2"}])

    def test_collect_snapshot_pulls_org_and_per_network_configuration(self):
        fetcher = FakeFetcher()

        snapshot = collect_snapshot(fetcher, "org-1")

        self.assertEqual(snapshot["admins"], [{"id": "A_1"}])
        self.assertEqual(len(snapshot["networks"]), 1)
        self.assertEqual(
            snapshot["networks"][0]["firewall_rules"]["rules"][0]["policy"],
            "allow",
        )
        self.assertEqual(snapshot["collection_errors"], [])
        self.assertIn("/networks/N_1/appliance/vpn/siteToSiteVpn", fetcher.requests)

    def test_endpoint_failure_is_reported_in_partial_snapshot(self):
        failed_path = "/networks/N_1/syslogServers"
        snapshot = collect_snapshot(FakeFetcher(fail_on=failed_path), "org-1")

        self.assertEqual(snapshot["collection_errors"][0]["status_code"], 403)
        self.assertEqual(
            snapshot["collection_errors"][0]["endpoint"],
            "/networks/{networkId}/syslogServers",
        )

    def test_unavailable_fields_are_not_assessed(self):
        snapshot = load_mock_data()
        del snapshot["login_security"]["idleTimeoutMinutes"]

        results = {tuple(result["control_ids"]): result for result in evaluate_snapshot(snapshot)}

        self.assertEqual(results[("AC-11", "AC-3")]["status"], "NOT_ASSESSED")
        report = build_evidence_report(snapshot, list(results.values()))
        self.assertEqual(report["summary"]["not_assessed"], 1)
        self.assertEqual(report["summary"]["controls_assessed"], 5)

    def test_admin_without_mfa_fails_organization_mfa_assessment(self):
        snapshot = load_mock_data()
        snapshot["admins"][0]["twoFactorAuthEnabled"] = False

        mfa_result = evaluate_snapshot(snapshot)[0]

        self.assertEqual(mfa_result["status"], "FAIL")

    def test_broad_allow_rule_fails_firewall_check(self):
        snapshot = load_mock_data()
        snapshot["networks"][0]["firewall_rules"]["rules"][0].update(
            {
                "policy": "allow",
                "srcCidr": "Any",
                "destCidr": "0.0.0.0/0",
                "syslogEnabled": False,
            }
        )

        results = evaluate_snapshot(snapshot)

        firewall_result = next(result for result in results if result["control_ids"] == ["SC-7", "AC-4"])
        self.assertEqual(firewall_result["status"], "FAIL")

    def test_account_lockout_disabled_fails_ac7(self):
        snapshot = load_mock_data()
        snapshot["login_security"]["enforceAccountLockout"] = False

        results = evaluate_snapshot(snapshot)
        lockout_result = next(result for result in results if result["control_ids"] == ["AC-7"])

        self.assertEqual(lockout_result["status"], "FAIL")

    def test_evidence_report_hash_is_stable_for_same_snapshot(self):
        snapshot = load_mock_data()
        assessments = evaluate_snapshot(snapshot)
        first = build_evidence_report(snapshot, assessments)
        second = build_evidence_report(snapshot, assessments)

        self.assertEqual(first["raw_snapshot_sha256"], second["raw_snapshot_sha256"])
        self.assertEqual(first["control_assessments"], second["control_assessments"])


if __name__ == "__main__":
    unittest.main()
