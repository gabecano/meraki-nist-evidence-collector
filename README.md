# Meraki NIST Evidence Collector

A read-only Meraki Dashboard API v1 collector and NIST SP 800-53 Rev. 5
assessment prototype. It produces a JSON evidence report intended for a
FedRAMP CR26-aligned pilot; it is not an authorization or compliance
attestation.

## Run locally

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run a complete offline collection, evaluation, and schema-validated report.
It requires no API key and makes no network requests:

```powershell
python -m src --mock-mode
```

To save a report:

```powershell
python -m src --mock-mode --output examples/sample_evidence_output.json
```

The sanitized API-shaped inputs are in `examples/`. Reserved documentation
domains and IP ranges are used in place of real organization data.

## Live collection

Copy `.env.example` to `.env` and set `MERAKI_API_KEY` and `MERAKI_ORG_ID`.
The `.env` file and `raw_exports/` are excluded from Git.

```powershell
python -m src
```

The collector makes GET requests only. It collects organization-level admins
and login security, networks, configuration templates, and inventory devices.
For each network it collects syslog settings; appliance networks also include
L3 firewall rules and site-to-site VPN settings. Pagination and Meraki
`Retry-After` backoff are handled by the fetcher.

By default, the report is written to stdout. Use `--output PATH` to write it to
a file. If one or more endpoints cannot be collected, the report includes
sanitized collection errors and `NOT_ASSESSED` results where appropriate; the
command exits with status 2 to signal partial collection.

## Pilot control checks

Checks are defined in `rules/nist_800_53_checks.json`; deterministic evaluation
logic is in `src/evaluator.py`.

| Checks | Evidence evaluated |
| --- | --- |
| IA-2(1), AC-2 | `twoFactorAuthEnabled` for each returned administrator and organization-wide `enforceTwoFactorAuth` |
| AC-11, AC-3 | Enforced idle timeout of 15 minutes or less; login IP-range enforcement with configured ranges |
| AC-7 | Account lockout is enabled with a positive failed-login attempt limit |
| SC-7, AC-4 | L3 rules with unrestricted allow CIDRs; syslog enabled on allow rules |
| AU-2, AU-3 | Every network has a syslog server with Security events or Appliance event log enabled |
| CM-2, CM-6 | Every network reports `isBoundToConfigTemplate`; organization template inventory is collected |

Unavailable or incomplete evidence is reported as `NOT_ASSESSED`, never as a
pass. The compliance percentage is calculated over assessed controls only;
not-assessed controls are excluded from its denominator.

The API currently returns per-admin MFA state and organization-wide enforcement,
both of which are checked. Template checks verify binding presence only: the
network list response does not identify which template each network uses, so
template approval and configuration drift are not established. These are
narrow assertions about listed settings, not complete assessments of the mapped
controls. VPN settings are collected, but SC-8 is not assessed until an expected
topology and cryptographic policy are defined. Risk Assessment controls are
also out of scope: configuration data alone is not vulnerability-assessment
evidence. The syslog check verifies configured roles, not successful delivery,
retention, or audit-record content. These are explicit pilot limitations, not
assertions that those controls are satisfied.

## Evidence and sanitization

Reports contain control IDs, status, summaries, endpoint templates, evaluated
object counts, collection errors, and SHA-256 hashes of canonicalized
configuration payloads. Raw API payloads, administrator email addresses,
organization names, and network IDs are not copied into the report. The SHA-256
hash supports integrity comparison; it is **not** a digital signature.

Before publishing a report or fixture, review it for organization names,
administrator addresses, public IPs, API keys, and other identifying details.
Raw exports should remain local under the ignored `raw_exports/` directory.
