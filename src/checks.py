"""Checks engine for the Cloud Misconfiguration Detector.

Each check is a small, self-contained function that takes the normalized
configuration dictionary (see ``collector.py``) and returns a list of
``Finding`` objects. Adding a new check means writing one function and
registering it in ``ALL_CHECKS`` -- nothing else changes.

Every finding carries:
    check_id     stable identifier, e.g. "AZ-NETWORK-001"
    title        short human-readable name of the misconfiguration
    severity     Critical / High / Medium / Low
    resource     the Azure resource the finding applies to
    evidence     what was actually observed in the configuration
    cis_mapping  CIS Microsoft Azure Foundations Benchmark reference
    nist_mapping NIST SP 800-53 control reference
    remediation  concrete steps to fix it
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Callable

SEVERITIES = ("Critical", "High", "Medium", "Low")

# Ports that should never be reachable from the whole internet:
# SSH (22) and RDP (3389) are the classic brute-force / ransomware entry
# points. A rule open on a *range* that includes one of these also fires.
SENSITIVE_PORTS = {22, 3389}

INTERNET_SOURCES = {"0.0.0.0/0", "*", "internet", "any"}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    resource: str
    evidence: str
    cis_mapping: str
    nist_mapping: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Check 1: Storage account public access
# ---------------------------------------------------------------------------
def check_storage_public_access(config: dict[str, Any]) -> list[Finding]:
    """Flag storage accounts that allow public (anonymous) blob access."""
    findings = []
    for account in config.get("storage_accounts", []):
        if account.get("public_access_enabled"):
            findings.append(Finding(
                check_id="AZ-STORAGE-001",
                title="Storage account allows public access",
                severity="High",
                resource=f"Storage account '{account.get('name')}'",
                evidence=(
                    f"allowBlobPublicAccess=true on '{account.get('name')}' "
                    f"(resource group {account.get('resource_group')}); "
                    "containers can be exposed to anonymous internet reads."
                ),
                cis_mapping="CIS Azure 3.7 - Ensure 'Public access level' is set to Private",
                nist_mapping="NIST 800-53 AC-3 (Access Enforcement), SC-7 (Boundary Protection)",
                remediation=(
                    "Set 'Allow Blob public access' to Disabled on the storage "
                    "account, review containers for public access levels, and "
                    "use SAS tokens or Azure AD auth for legitimate sharing."
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 2: NSG rule open to the internet on sensitive ports
# ---------------------------------------------------------------------------
def _port_range_covers_sensitive_port(destination_port: str) -> int | None:
    """Return the sensitive port covered by a port spec, or None.

    Handles single ports ("22"), ranges ("0-65535"), lists ("80,443")
    and the wildcard ("*").
    """
    spec = str(destination_port).strip()
    if spec == "*":
        return min(SENSITIVE_PORTS)
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, _, end = part.partition("-")
            try:
                low, high = int(start), int(end)
            except ValueError:
                continue
            for port in SENSITIVE_PORTS:
                if low <= port <= high:
                    return port
        else:
            try:
                port = int(part)
            except ValueError:
                continue
            if port in SENSITIVE_PORTS:
                return port
    return None


def check_nsg_internet_sensitive_ports(config: dict[str, Any]) -> list[Finding]:
    """Flag inbound NSG rules exposing SSH/RDP to the entire internet."""
    findings = []
    for nsg in config.get("network_security_groups", []):
        for rule in nsg.get("rules", []):
            if str(rule.get("direction", "")).lower() != "inbound":
                continue
            if str(rule.get("access", "")).lower() != "allow":
                continue
            source = str(rule.get("source", "")).strip().lower()
            if source not in INTERNET_SOURCES:
                continue
            port = _port_range_covers_sensitive_port(rule.get("destination_port", ""))
            if port is None:
                continue
            service = "SSH" if port == 22 else "RDP"
            findings.append(Finding(
                check_id="AZ-NETWORK-001",
                title=f"NSG allows {service} (port {port}) from the internet",
                severity="Critical",
                resource=f"NSG '{nsg.get('name')}' / rule '{rule.get('name')}'",
                evidence=(
                    f"Inbound Allow rule '{rule.get('name')}' permits source "
                    f"'{rule.get('source')}' to destination port "
                    f"'{rule.get('destination_port')}', exposing {service} "
                    "to brute-force attacks from any internet host."
                ),
                cis_mapping="CIS Azure 6.1/6.2 - Restrict RDP/SSH access from the internet",
                nist_mapping="NIST 800-53 SC-7 (Boundary Protection), AC-4 (Information Flow Enforcement)",
                remediation=(
                    "Restrict the source to known admin IP ranges or a jump "
                    "host / Azure Bastion, and remove the internet-wide rule. "
                    "Prefer just-in-time VM access for management ports."
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 3: MFA not enforced
# ---------------------------------------------------------------------------
def check_mfa_not_enforced(config: dict[str, Any]) -> list[Finding]:
    """Flag users without MFA enforcement or conditional-access coverage."""
    findings = []
    for user in config.get("users", []):
        if user.get("mfa_enforced") and user.get("conditional_access_covered"):
            continue
        gaps = []
        if not user.get("mfa_enforced"):
            gaps.append("MFA is not enforced")
        if not user.get("conditional_access_covered"):
            gaps.append("not covered by a conditional access policy")
        findings.append(Finding(
            check_id="AZ-IAM-001",
            title="User account without MFA enforcement",
            severity="High",
            resource=f"User '{user.get('user_principal_name')}'",
            evidence=(
                f"'{user.get('user_principal_name')}': " + "; ".join(gaps) +
                ". A phished or reused password alone is enough to sign in."
            ),
            cis_mapping="CIS Azure 1.1/1.2 - Ensure MFA is enabled for all users",
            nist_mapping="NIST 800-53 IA-2(1)/IA-2(2) (Multi-Factor Authentication)",
            remediation=(
                "Enforce MFA via a conditional access policy requiring MFA "
                "for all users (or at minimum all privileged roles), and "
                "register users for Microsoft Authenticator / FIDO2."
            ),
        ))
    return findings


# ---------------------------------------------------------------------------
# Check 4: Encryption disabled (storage accounts and VM disks)
# ---------------------------------------------------------------------------
def check_encryption_disabled(config: dict[str, Any]) -> list[Finding]:
    """Flag storage accounts and VM disks without encryption at rest."""
    findings = []
    for account in config.get("storage_accounts", []):
        if not account.get("encryption_enabled", True):
            findings.append(Finding(
                check_id="AZ-ENCRYPTION-001",
                title="Storage account encryption disabled",
                severity="High",
                resource=f"Storage account '{account.get('name')}'",
                evidence=(
                    f"Encryption at rest is disabled on '{account.get('name')}'; "
                    "data is stored in plaintext on the underlying media."
                ),
                cis_mapping="CIS Azure 3.2 - Ensure storage service encryption is enabled",
                nist_mapping="NIST 800-53 SC-28 (Protection of Information at Rest)",
                remediation=(
                    "Enable Microsoft-managed (or customer-managed) key "
                    "encryption for the storage account and verify all "
                    "services (Blob, File, Queue, Table) are covered."
                ),
            ))
    for vm in config.get("virtual_machines", []):
        if not vm.get("disk_encryption_enabled", True):
            findings.append(Finding(
                check_id="AZ-ENCRYPTION-001",
                title="VM disk encryption disabled",
                severity="High",
                resource=f"Virtual machine '{vm.get('name')}'",
                evidence=(
                    f"Azure Disk Encryption is not enabled on '{vm.get('name')}'; "
                    "OS/data disks are readable if snapshots or disks leak."
                ),
                cis_mapping="CIS Azure 7.2 - Ensure VM disks are encrypted",
                nist_mapping="NIST 800-53 SC-28 (Protection of Information at Rest)",
                remediation=(
                    "Enable Azure Disk Encryption (BitLocker / dm-crypt) or "
                    "encryption at host, with keys stored in Key Vault."
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 5: Diagnostic logging / Microsoft Defender not enabled
# ---------------------------------------------------------------------------
def check_logging_and_defender(config: dict[str, Any]) -> list[Finding]:
    """Flag subscriptions without Defender coverage or diagnostic logging."""
    findings = []
    subscription = config.get("subscription", {})
    name = subscription.get("name", "subscription")
    if not subscription.get("defender_enabled", True):
        findings.append(Finding(
            check_id="AZ-LOGGING-001",
            title="Microsoft Defender for Cloud not enabled",
            severity="Medium",
            resource=f"Subscription '{name}'",
            evidence=(
                "Microsoft Defender plans are not enabled on the "
                "subscription, so workload threat protection and security "
                "recommendations are missing."
            ),
            cis_mapping="CIS Azure 2.1 - Ensure Microsoft Defender is enabled",
            nist_mapping="NIST 800-53 SI-4 (System Monitoring), CA-7 (Continuous Monitoring)",
            remediation=(
                "Enable Microsoft Defender for Cloud plans (Servers, "
                "Storage, Key Vault, etc.) on the subscription and route "
                "alerts to the SOC / SIEM."
            ),
        ))
    if not subscription.get("diagnostic_logging_enabled", True):
        findings.append(Finding(
            check_id="AZ-LOGGING-001",
            title="Diagnostic logging not enabled",
            severity="Medium",
            resource=f"Subscription '{name}'",
            evidence=(
                "Diagnostic settings / activity-log export are not "
                "configured, so control-plane activity is not retained "
                "for investigation or SIEM correlation."
            ),
            cis_mapping="CIS Azure 5.1 - Ensure diagnostic settings are configured",
            nist_mapping="NIST 800-53 AU-2 (Event Logging), AU-6 (Audit Record Review)",
            remediation=(
                "Create diagnostic settings sending Activity Log and "
                "resource logs to a Log Analytics workspace / storage "
                "account with a defined retention policy."
            ),
        ))
    return findings


# ---------------------------------------------------------------------------
# Check 6: VM with a public IP
# ---------------------------------------------------------------------------
def check_vm_public_ip(config: dict[str, Any]) -> list[Finding]:
    """Flag virtual machines directly exposed with a public IP address."""
    findings = []
    for vm in config.get("virtual_machines", []):
        if vm.get("public_ip"):
            findings.append(Finding(
                check_id="AZ-NETWORK-002",
                title="Virtual machine exposed with a public IP",
                severity="Medium",
                resource=f"Virtual machine '{vm.get('name')}'",
                evidence=(
                    f"'{vm.get('name')}' has public IP {vm.get('public_ip')} "
                    "attached directly, bypassing load-balancer / firewall "
                    "inspection in front of the workload."
                ),
                cis_mapping="CIS Azure 6.3 - Avoid direct public IP exposure of VMs",
                nist_mapping="NIST 800-53 SC-7 (Boundary Protection)",
                remediation=(
                    "Remove the public IP; publish the workload through an "
                    "Application Gateway / Load Balancer / Azure Firewall "
                    "and manage the VM via Bastion or a jump host."
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 7: Key Vault soft-delete / purge protection
# ---------------------------------------------------------------------------
def check_key_vault_protection(config: dict[str, Any]) -> list[Finding]:
    """Flag Key Vaults missing soft-delete or purge protection."""
    findings = []
    for vault in config.get("key_vaults", []):
        gaps = []
        if not vault.get("soft_delete_enabled"):
            gaps.append("soft-delete is disabled")
        if not vault.get("purge_protection_enabled"):
            gaps.append("purge protection is disabled")
        if not gaps:
            continue
        findings.append(Finding(
            check_id="AZ-KEYVAULT-001",
            title="Key Vault deletion protection incomplete",
            severity="Medium",
            resource=f"Key Vault '{vault.get('name')}'",
            evidence=(
                f"'{vault.get('name')}': " + "; ".join(gaps) +
                ". Secrets/keys can be permanently destroyed, accidentally "
                "or by an attacker covering their tracks."
            ),
            cis_mapping="CIS Azure 8.4/8.5 - Enable soft-delete and purge protection",
            nist_mapping="NIST 800-53 SC-12 (Cryptographic Key Management), CP-9 (System Backup)",
            remediation=(
                "Enable soft-delete with a 90-day retention and turn on "
                "purge protection on the vault (note: purge protection "
                "cannot be disabled once enabled)."
            ),
        ))
    return findings


# ---------------------------------------------------------------------------
# Check 8: Overly permissive RBAC (Owner at subscription scope for a user)
# ---------------------------------------------------------------------------
def check_rbac_owner_at_subscription(config: dict[str, Any]) -> list[Finding]:
    """Flag individual users holding Owner at subscription scope."""
    findings = []
    for assignment in config.get("role_assignments", []):
        role = str(assignment.get("role", "")).strip().lower()
        principal_type = str(assignment.get("principal_type", "")).strip().lower()
        scope = str(assignment.get("scope", "")).strip().lower()
        is_subscription_scope = scope.startswith("/subscriptions/") and scope.count("/") <= 2
        if role == "owner" and principal_type == "user" and is_subscription_scope:
            findings.append(Finding(
                check_id="AZ-IAM-002",
                title="User holds Owner role at subscription scope",
                severity="High",
                resource=f"Role assignment for '{assignment.get('principal')}'",
                evidence=(
                    f"User '{assignment.get('principal')}' is assigned the "
                    f"Owner role at scope '{assignment.get('scope')}', giving "
                    "full control including the ability to grant access to "
                    "anyone -- far beyond day-to-day job needs."
                ),
                cis_mapping="CIS Azure 1.23 - Ensure only a limited number of users hold Owner",
                nist_mapping="NIST 800-53 AC-6 (Least Privilege)",
                remediation=(
                    "Replace standing Owner access with a scoped role "
                    "(Contributor on specific resource groups) and use "
                    "Privileged Identity Management (PIM) for just-in-time "
                    "elevation with approval."
                ),
            ))
    return findings


# Registry of all checks, in report order. The engine runs each function
# over the same normalized config and concatenates the findings.
ALL_CHECKS: list[Callable[[dict[str, Any]], list[Finding]]] = [
    check_storage_public_access,
    check_nsg_internet_sensitive_ports,
    check_mfa_not_enforced,
    check_encryption_disabled,
    check_logging_and_defender,
    check_vm_public_ip,
    check_key_vault_protection,
    check_rbac_owner_at_subscription,
]

# Human-readable catalog used by the README / dashboard "checks" view.
CHECK_CATALOG = [
    ("AZ-STORAGE-001", "Storage account public access enabled", "High"),
    ("AZ-NETWORK-001", "NSG allows SSH/RDP from the internet", "Critical"),
    ("AZ-IAM-001", "MFA not enforced / conditional access gap", "High"),
    ("AZ-ENCRYPTION-001", "Storage or disk encryption disabled", "High"),
    ("AZ-LOGGING-001", "Defender / diagnostic logging not enabled", "Medium"),
    ("AZ-NETWORK-002", "VM exposed with a public IP", "Medium"),
    ("AZ-KEYVAULT-001", "Key Vault soft-delete / purge protection off", "Medium"),
    ("AZ-IAM-002", "Owner role at subscription scope assigned to a user", "High"),
]


def run_all_checks(config: dict[str, Any]) -> list[Finding]:
    """Run every registered check and return findings, worst first."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(config))
    severity_rank = {name: index for index, name in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 99), f.check_id, f.resource))
    return findings
