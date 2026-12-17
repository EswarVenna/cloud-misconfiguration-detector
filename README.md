# Cloud Misconfiguration Detector (Azure CSPM-lite)

A small, dependency-free Python tool that scans an Azure configuration
export for common cloud misconfigurations, maps every finding to the
**CIS Microsoft Azure Foundations Benchmark** and **NIST SP 800-53**
controls, scores the overall security posture, and produces
ticket-ready remediation guidance.

Built by **Eswar Venna** as a portfolio project. It runs entirely on the
Python standard library — no `pip install`, no cloud credentials — so
anyone can clone it and demo it in under a minute.

## Why this exists

Most cloud breaches are not zero-days; they are misconfigurations:
storage accounts open to the internet, SSH/RDP exposed to the world,
accounts without MFA, encryption switched off, logging never enabled.
Cloud Security Posture Management (CSPM) tools exist to catch exactly
this class of problem continuously. This project implements the core
CSPM loop — **collect → check → score → report** — in readable,
testable Python.

## Architecture

```
                ┌────────────────────┐
  Azure config  │    collector.py    │  Loads + normalizes a JSON export.
  (JSON file)──▶│                    │  Extension point for a live Azure
                └─────────┬──────────┘  SDK / Resource Graph collector.
                          │ normalized config dict
                ┌─────────▼──────────┐
                │     checks.py      │  8 checks, one function each.
                │                    │  Every finding carries evidence,
                └─────────┬──────────┘  CIS + NIST mapping, remediation.
                          │ list[Finding]
                ┌─────────▼──────────┐
                │     scoring.py     │  Per-finding risk score (0-100) and
                │                    │  overall posture score (0-100).
                └─────────┬──────────┘
                          │
          ┌───────────────┼────────────────┐
          ▼               ▼                ▼
     CLI report      JSON / HTML     Web dashboard
     (report.py)     (report.py)     (dashboard.py)
```

| File | Purpose |
|---|---|
| `src/collector.py` | Loads and normalizes Azure config JSON; documents the schema and where a real Azure SDK collector would plug in |
| `src/checks.py` | The checks engine — one function per check, findings with evidence, CIS/NIST mapping, remediation |
| `src/scoring.py` | Per-finding risk scores and the overall posture score |
| `src/report.py` | Terminal report, JSON report, HTML report, ticket-ready summary |
| `src/main.py` | CLI entry point |
| `src/dashboard.py` | Stdlib `http.server` web dashboard — upload a config or scan the sample |
| `sample_data/azure_sample.json` | Intentionally misconfigured sample (13 findings, posture 9/100) |
| `sample_data/azure_clean.json` | Hardened sample for contrast (0 findings, posture 100/100) |
| `tests/test_checks.py` | Unit tests: every check fires on bad config, none fire on clean config |

## Checks

| Check ID | Misconfiguration | Severity | CIS Azure | NIST 800-53 |
|---|---|---|---|---|
| AZ-STORAGE-001 | Storage account public access enabled | High | 3.7 | AC-3, SC-7 |
| AZ-NETWORK-001 | NSG allows SSH/RDP from the internet (0.0.0.0/0 or `*`) | Critical | 6.1 / 6.2 | SC-7, AC-4 |
| AZ-IAM-001 | MFA not enforced / conditional-access gap | High | 1.1 / 1.2 | IA-2(1), IA-2(2) |
| AZ-ENCRYPTION-001 | Storage or VM disk encryption disabled | High | 3.2 / 7.2 | SC-28 |
| AZ-LOGGING-001 | Microsoft Defender / diagnostic logging not enabled | Medium | 2.1 / 5.1 | SI-4, AU-2 |
| AZ-NETWORK-002 | VM exposed with a public IP | Medium | 6.3 | SC-7 |
| AZ-KEYVAULT-001 | Key Vault soft-delete / purge protection off | Medium | 8.4 / 8.5 | SC-12, CP-9 |
| AZ-IAM-002 | Owner role at subscription scope assigned to a user | High | 1.23 | AC-6 |

## Scoring

- **Per-finding risk score (0–100):** Critical 95, High 75, Medium 50, Low 25.
- **Posture score (0–100, higher is better):**
  `round(100 * exp(-total_weight / 60))`, where each finding adds a
  severity weight (Critical 20, High 12, Medium 6, Low 3). The first
  serious findings hurt the most — like a real posture score — while a
  long tail of mediums still drags it down. Clean config = 100; the
  bundled sample = 9.

## How to run

Requires Python 3.10+. No dependencies to install.

```bash
# Scan the intentionally misconfigured sample
python3 src/main.py sample_data/azure_sample.json

# Scan the hardened sample (posture 100/100)
python3 src/main.py sample_data/azure_clean.json

# Also write JSON + HTML reports and print a ticket-ready summary
python3 src/main.py sample_data/azure_sample.json --json --html --ticket

# Web dashboard: upload a config JSON or scan the sample in the browser
python3 src/dashboard.py            # then open http://localhost:8000

# Tests
python3 -m unittest discover -s tests -v
```

## Sample output

```
========================================================================
  CLOUD MISCONFIGURATION DETECTOR - Azure CSPM Scan
========================================================================
  Source            : azure_sample.json
  Resources scanned : 18
  Findings          : 13 (2 Critical, 6 High, 5 Medium)
  Posture score     : 9/100 (Critical)
========================================================================

1. [CRITICAL] NSG allows RDP (port 3389) from the internet  (risk 95/100)
   Check      : AZ-NETWORK-001
   Resource   : NSG 'nsg-web' / rule 'allow-rdp-from-anywhere'
   Evidence   : Inbound Allow rule 'allow-rdp-from-anywhere' permits source
                '*' to destination port '3389', exposing RDP to
                brute-force attacks from any internet host.
   CIS        : CIS Azure 6.1/6.2 - Restrict RDP/SSH access from the internet
   NIST       : NIST 800-53 SC-7 (Boundary Protection), AC-4 (Information
                Flow Enforcement)
   Remediation: Restrict the source to known admin IP ranges or a jump
                host / Azure Bastion, and remove the internet-wide rule.
                Prefer just-in-time VM access for management ports.

... 12 more findings, worst first ...

------------------------------------------------------------------------
  Posture score: 9/100 (Critical) - 13 finding(s): 2 Critical, 6 High, 5 Medium
------------------------------------------------------------------------
```

## Demo walkthrough (2 minutes)

1. **The problem** — `python3 src/main.py sample_data/azure_sample.json`
   13 findings, posture **9/100**. Walk the two Criticals first: SSH and
   RDP open to the whole internet. Point out that every finding has
   evidence, a CIS + NIST mapping, and concrete remediation — not just
   a red flag.
2. **The contrast** — `python3 src/main.py sample_data/azure_clean.json`
   Same checks, hardened config: **0 findings, posture 100/100**. This
   is the "after remediation" story.
3. **The dashboard** — `python3 src/dashboard.py`, open
   `http://localhost:8000`, click **Scan sample data**. Same engine,
   browser UI: posture score, severity cards, findings table, and a
   ticket-ready remediation summary you can paste into Jira/ServiceNow.
   Then upload `azure_clean.json` to show the upload path.
4. **Under the hood** — `src/checks.py`: one function per check, each
   returning structured findings. Adding a check is one function plus
   one line in the registry. `tests/test_checks.py` proves every check
   fires on bad config and stays silent on clean config.

## Design decisions

- **Sample-data driven, on purpose.** The collector consumes a JSON
  export shaped like an Azure Resource Graph result, so the project
  demos offline with no tenant or credentials. `collector.py` documents
  exactly where a live Azure SDK collector would slot in — the checks
  engine would not change.
- **Standard library only.** No `pip install` step means no broken demo.
  Even the dashboard's multipart upload parsing is hand-rolled (the
  stdlib `cgi` module was removed in Python 3.13).
- **Findings are evidence, not vibes.** Every finding states what was
  observed, which benchmark/control it violates, and how to fix it —
  the same shape a SOC analyst would want in a ticket.
- **Honest scope.** This is CSPM-*lite*: 8 high-value checks, not a
  replacement for Microsoft Defender for Cloud. The value is the loop —
  collect, check, score, report — implemented cleanly.

## Possible next steps

- Live collector via Azure Resource Graph / `azure-mgmt-*` SDKs
- More checks: TLS versions, SQL firewall rules, AKS settings, backup coverage
- Trend tracking: posture score over time across scans
- AWS/GCP collectors behind the same checks interface
