"""Deterministic NIST control checks over collected Meraki configuration."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable


RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "nist_800_53_checks.json"


def _sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _assessment(
    rule: dict[str, Any],
    *,
    status: str,
    finding: str,
    remediation: str,
    object_count: int,
    evidence: Any,
) -> dict[str, Any]:
    return {
        "control_ids": rule["control_ids"],
        "control_family": rule["control_family"],
        "control_title": rule["control_title"],
        "status": status,
        "severity": rule["severity"],
        "finding_summary": finding,
        "evidence_artifact": {
            "endpoints": rule["endpoints"],
            "evaluated_object_count": object_count,
            "raw_payload_sha256": _sha256(evidence),
        },
        "remediation_guidance": remediation,
    }


def _mfa_enforcement(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    admins = snapshot.get("admins")
    login_security = snapshot.get("login_security")
    evidence = {"admins": admins, "login_security": login_security}
    admin_count = len(admins) if isinstance(admins, list) else 0
    failures: list[str] = []
    missing: list[str] = []

    if not isinstance(admins, list) or not admins:
        missing.append("administrator inventory")
    else:
        for admin in admins:
            if not isinstance(admin, dict) or type(admin.get("twoFactorAuthEnabled")) is not bool:
                missing.append("administrator MFA state")
            elif admin["twoFactorAuthEnabled"] is False:
                failures.append("one or more administrators have MFA disabled")

    if not isinstance(login_security, dict) or type(login_security.get("enforceTwoFactorAuth")) is not bool:
        missing.append("organization MFA enforcement state")
    elif login_security["enforceTwoFactorAuth"] is False:
        failures.append("organization-wide MFA enforcement is disabled")

    if failures:
        status = "FAIL"
        finding = "; ".join(failures) + "."
    elif missing:
        status = "NOT_ASSESSED"
        finding = "MFA assessment was incomplete because " + ", ".join(sorted(set(missing))) + " were unavailable."
    else:
        status = "PASS"
        finding = (
            "Organization-wide MFA enforcement is enabled and all "
            f"{admin_count} returned administrator account(s) report MFA enabled."
        )

    remediation = (
        "No remediation required."
        if status == "PASS"
        else "Enable organization-wide two-factor authentication and enroll every Dashboard administrator in MFA."
    )
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=admin_count,
        evidence=evidence,
    )


def _login_hardening(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    settings = snapshot.get("login_security")
    evidence = settings
    failures: list[str] = []
    missing: list[str] = []
    if not isinstance(settings, dict):
        missing.append("login security settings")
    else:
        idle_enforced = settings.get("enforceIdleTimeout")
        idle_minutes = settings.get("idleTimeoutMinutes")
        ranges_enforced = settings.get("enforceLoginIpRanges")
        ranges = settings.get("loginIpRanges")

        if idle_enforced is False:
            failures.append("idle timeout enforcement is disabled")
        elif idle_enforced is not True:
            missing.append("idle timeout enforcement")

        if type(idle_minutes) is not int:
            missing.append("idle timeout duration")
        elif idle_minutes < 1:
            failures.append("idle timeout is not a positive duration")
        elif idle_minutes > rule["parameters"]["max_idle_timeout_minutes"]:
            failures.append("idle timeout exceeds the configured maximum")

        if ranges_enforced is False:
            failures.append("login IP-range enforcement is disabled")
        elif ranges_enforced is not True:
            missing.append("login IP-range enforcement")

        if isinstance(ranges, list):
            if not any(isinstance(value, str) and value.strip() for value in ranges):
                failures.append("login IP-range enforcement has no configured ranges")
        else:
            missing.append("login IP ranges")

    if failures:
        status = "FAIL"
        finding = "Login hardening requirements are unmet: " + "; ".join(failures) + "."
    elif missing:
        status = "NOT_ASSESSED"
        finding = "Required login hardening fields were unavailable: " + ", ".join(missing) + "."
    else:
        status = "PASS"
        finding = (
            "Idle timeout is enforced within the configured maximum and login IP-range "
            "enforcement has at least one range."
        )

    remediation = (
        "No remediation required."
        if status == "PASS"
        else "Enforce idle timeout at 15 minutes or less and enable login IP-range enforcement with approved ranges."
    )
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=1 if isinstance(settings, dict) else 0,
        evidence=evidence,
    )


def _account_lockout(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    settings = snapshot.get("login_security")
    evidence = settings
    if not isinstance(settings, dict):
        status = "NOT_ASSESSED"
        finding = "Organization login security settings were unavailable."
    else:
        enforced = settings.get("enforceAccountLockout")
        attempts = settings.get("accountLockoutAttempts")
        if enforced is False:
            status = "FAIL"
            finding = "Account lockout after consecutive failed logins is disabled."
        elif enforced is not True or type(attempts) is not int:
            status = "NOT_ASSESSED"
            finding = "Account lockout enforcement or its attempt threshold was unavailable."
        elif attempts < 1:
            status = "FAIL"
            finding = "The account lockout threshold is not a positive attempt limit."
        else:
            status = "PASS"
            finding = f"Account lockout is enforced after {attempts} consecutive failed login attempt(s)."

    remediation = (
        "No remediation required."
        if status == "PASS"
        else "Enable account lockout and configure an organization-approved positive failed-login threshold."
    )
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=1 if isinstance(settings, dict) else 0,
        evidence=evidence,
    )


def _is_any_cidr(value: Any) -> bool:
    return isinstance(value, str) and value.strip().casefold() in {
        "any",
        "0.0.0.0/0",
        "::/0",
    }


def _firewall_posture(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    networks = snapshot.get("networks")
    appliance_networks: list[dict[str, Any]] = []
    missing: list[str] = []
    broad_allow_count = 0
    unlogged_allow_count = 0
    rule_count = 0

    if not isinstance(networks, list):
        missing.append("network inventory")
    else:
        for item in networks:
            network = item.get("network") if isinstance(item, dict) else None
            product_types = network.get("productTypes") if isinstance(network, dict) else None
            if not isinstance(product_types, list):
                missing.append("network product types")
                continue
            if "appliance" not in product_types:
                continue

            appliance_networks.append(item)
            firewall = item.get("firewall_rules")
            rules = firewall.get("rules") if isinstance(firewall, dict) else None
            if not isinstance(rules, list):
                missing.append("L3 firewall rules")
                continue

            for entry in rules:
                if not isinstance(entry, dict):
                    missing.append("a valid L3 firewall rule")
                    continue
                rule_count += 1
                is_allow = str(entry.get("policy", "")).casefold() == "allow"
                if is_allow and _is_any_cidr(entry.get("srcCidr")) and _is_any_cidr(entry.get("destCidr")):
                    broad_allow_count += 1
                if is_allow:
                    if entry.get("syslogEnabled") is False:
                        unlogged_allow_count += 1
                    elif entry.get("syslogEnabled") is not True:
                        missing.append("allow-rule syslog setting")

    evidence = [
        {
            "network": item.get("network"),
            "firewall_rules": item.get("firewall_rules"),
        }
        for item in appliance_networks
    ]
    failures = []
    if broad_allow_count:
        failures.append(f"{broad_allow_count} allow rule(s) have unrestricted source and destination CIDRs")
    if unlogged_allow_count:
        failures.append(f"{unlogged_allow_count} allow rule(s) do not enable syslog")

    if failures:
        status = "FAIL"
        finding = "; ".join(failures) + "."
    elif not appliance_networks:
        status = "NOT_ASSESSED"
        finding = "No appliance network firewall configuration was available to assess."
    elif missing:
        status = "NOT_ASSESSED"
        finding = "Firewall assessment was incomplete because " + ", ".join(sorted(set(missing))) + " were unavailable."
    else:
        status = "PASS"
        finding = (
            f"No unrestricted allow rules were found across {len(appliance_networks)} "
            f"appliance network(s); {rule_count} rule(s) were evaluated for logging."
        )

    remediation = (
        "No remediation required."
        if status == "PASS"
        else "Restrict broad allow rules to approved CIDRs and enable syslog on security-relevant allow rules."
    )
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=rule_count,
        evidence=evidence,
    )


def _syslog_telemetry(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    networks = snapshot.get("networks")
    missing: list[str] = []
    unconfigured = 0
    eligible_networks = 0
    required_roles = {role.casefold() for role in rule["parameters"]["required_roles"]}

    if not isinstance(networks, list) or not networks:
        missing.append("network inventory")
    else:
        for item in networks:
            if not isinstance(item, dict):
                missing.append("network data")
                continue
            eligible_networks += 1
            server_payload = item.get("syslog_servers")
            if isinstance(server_payload, dict):
                servers = server_payload.get("servers")
            else:
                servers = server_payload
            if not isinstance(servers, list):
                missing.append("syslog server configuration")
                continue
            if not servers:
                unconfigured += 1
                continue

            known_roles = False
            has_required_role = False
            for server in servers:
                roles = server.get("roles") if isinstance(server, dict) else None
                if not isinstance(roles, list):
                    continue
                known_roles = True
                matches_role = any(
                    isinstance(role_name, str) and role_name.casefold() in required_roles
                    for role_name in roles
                )
                if matches_role:
                    host = server.get("host")
                    port = server.get("port")
                    if not isinstance(host, str) or not host.strip() or type(port) is not int or port < 1:
                        missing.append("syslog server host or port")
                        continue
                    has_required_role = True
                    break

            if not has_required_role:
                if known_roles:
                    unconfigured += 1
                else:
                    missing.append("syslog server event roles")

    evidence = [
        {
            "network": item.get("network") if isinstance(item, dict) else None,
            "syslog_servers": item.get("syslog_servers") if isinstance(item, dict) else None,
        }
        for item in (networks if isinstance(networks, list) else [])
    ]
    if unconfigured:
        status = "FAIL"
        finding = (
            f"{unconfigured} of {eligible_networks} network(s) lack a syslog server "
            "with a required security or appliance-event role."
        )
    elif missing:
        status = "NOT_ASSESSED"
        finding = "Syslog role assessment was incomplete because " + ", ".join(sorted(set(missing))) + " were unavailable."
    else:
        status = "PASS"
        finding = (
            f"Every one of {eligible_networks} network(s) has a syslog server configured "
            "for security or appliance events."
        )

    remediation = (
        "No remediation required."
        if status == "PASS"
        else "Configure a syslog destination and enable Security events or Appliance event log roles for each network."
    )
    server_count = 0
    for item in networks if isinstance(networks, list) else []:
        if not isinstance(item, dict):
            continue
        server_payload = item.get("syslog_servers")
        servers = server_payload.get("servers") if isinstance(server_payload, dict) else server_payload
        if isinstance(servers, list):
            server_count += len(servers)
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=server_count,
        evidence=evidence,
    )


def _template_binding(snapshot: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    networks = snapshot.get("networks")
    templates = snapshot.get("config_templates")
    missing: list[str] = []
    failures: list[str] = []

    if not isinstance(networks, list) or not networks:
        missing.append("network inventory")
    else:
        for item in networks:
            network = item.get("network") if isinstance(item, dict) else None
            if not isinstance(network, dict):
                missing.append("network metadata")
                continue
            bound = network.get("isBoundToConfigTemplate")
            if bound is False:
                failures.append("one or more networks are explicitly unbound from a configuration template")
                continue
            if bound is not True:
                missing.append("template binding state")

    if not isinstance(templates, list):
        missing.append("organization configuration templates")
    elif not templates:
        missing.append("at least one organization configuration template")

    evidence = {
        "networks": [item.get("network") for item in networks if isinstance(item, dict)]
        if isinstance(networks, list)
        else networks,
        "config_templates": templates,
    }
    if failures:
        status = "FAIL"
        finding = "; ".join(failures) + "."
    elif missing:
        status = "NOT_ASSESSED"
        finding = "Template binding assessment was incomplete because " + ", ".join(sorted(set(missing))) + " were unavailable."
    else:
        status = "PASS"
        finding = (
            f"All {len(networks)} network(s) report a template binding and the organization has "
            "configuration templates. The API response does not associate each network with a "
            "specific template ID; approval and configuration drift are not assessed."
        )

    remediation = (
        "No remediation required for binding presence."
        if status == "PASS"
        else "Bind applicable networks to approved configuration templates and independently verify template approval and drift."
    )
    return _assessment(
        rule,
        status=status,
        finding=finding,
        remediation=remediation,
        object_count=len(networks) if isinstance(networks, list) else 0,
        evidence=evidence,
    )


_CHECKS: dict[str, Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]] = {
    "organization_mfa_enforced": _mfa_enforcement,
    "login_hardening": _login_hardening,
    "account_lockout": _account_lockout,
    "firewall_posture": _firewall_posture,
    "centralized_syslog": _syslog_telemetry,
    "template_binding": _template_binding,
}


def evaluate_snapshot(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Evaluate every configured control rule against a collected snapshot."""
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))["controls"]
    return [_CHECKS[rule["check"]](snapshot, rule) for rule in rules]
