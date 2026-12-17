"""Configuration collector for the Cloud Misconfiguration Detector.

The collector is responsible for turning a raw Azure configuration export
into the normalized dictionary the checks engine understands.

Two collection modes are supported by design:

1. **Sample-data mode (implemented)** -- load a JSON file that mimics the
   shape of an Azure Resource Graph / ARM export. This is what the demo
   uses, so the whole project runs offline with no cloud credentials.

2. **Live Azure mode (extension point)** -- a future ``AzureSDKCollector``
   could use ``azure-mgmt-*`` SDKs (or Azure Resource Graph queries) to
   pull the same fields from a real subscription and return the identical
   normalized structure. The checks engine would not need to change.

Normalized configuration schema
--------------------------------
{
    "subscription": {
        "id": str, "name": str,
        "defender_enabled": bool,
        "diagnostic_logging_enabled": bool
    },
    "storage_accounts": [
        {"name": str, "resource_group": str,
         "public_access_enabled": bool, "encryption_enabled": bool}
    ],
    "network_security_groups": [
        {"name": str, "resource_group": str,
         "rules": [{"name": str, "direction": str, "access": str,
                    "source": str, "destination_port": str}]}
    ],
    "users": [
        {"user_principal_name": str, "mfa_enforced": bool,
         "conditional_access_covered": bool}
    ],
    "virtual_machines": [
        {"name": str, "resource_group": str,
         "public_ip": str | None, "disk_encryption_enabled": bool}
    ],
    "key_vaults": [
        {"name": str, "resource_group": str,
         "soft_delete_enabled": bool, "purge_protection_enabled": bool}
    ],
    "role_assignments": [
        {"principal": str, "principal_type": str,
         "role": str, "scope": str}
    ]
}
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# Top-level sections the checks engine knows how to read. Missing sections
# are treated as "no resources of that type" rather than an error, so a
# partial export still scans cleanly.
KNOWN_SECTIONS = (
    "subscription",
    "storage_accounts",
    "network_security_groups",
    "users",
    "virtual_machines",
    "key_vaults",
    "role_assignments",
)


class ConfigError(ValueError):
    """Raised when a configuration file cannot be loaded or is malformed."""


def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Fill in defaults so every known section exists in the result."""
    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a JSON object.")

    config: dict[str, Any] = {}
    config["subscription"] = raw.get("subscription") or {}
    for section in KNOWN_SECTIONS[1:]:
        value = raw.get(section) or []
        if not isinstance(value, list):
            raise ConfigError(f"Section '{section}' must be a JSON array.")
        config[section] = value
    return config


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and normalize an Azure configuration from a JSON file."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: {exc}") from exc
    return normalize(raw)


def load_config_from_text(text: str) -> dict[str, Any]:
    """Load and normalize an Azure configuration from a JSON string.

    Used by the web dashboard, where the config arrives as an upload
    rather than a file on disk.
    """
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Uploaded file is not valid JSON: {exc}") from exc
    return normalize(raw)


def count_resources(config: dict[str, Any]) -> int:
    """Total number of individual resources present in the config."""
    total = 1 if config.get("subscription") else 0
    for section in KNOWN_SECTIONS[1:]:
        total += len(config.get(section, []))
    return total
