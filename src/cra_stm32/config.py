"""Project configuration schema and YAML loader for cra-stm32.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_CRA_CLASSES = ("default", "class-i", "class-ii", "critical")
VALID_VEX_STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
VALID_OPENVEX_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)


@dataclass
class ProjectConfig:
    product_name: str = "stm32-firmware"
    product_version: str = "0.1.0"
    # Never auto-inherited from linked OSS libraries.
    product_license: str = "LicenseRef-Proprietary"
    product_purl_namespace: str = "unknown-vendor"

    manufacturer_name: str = "Unknown Manufacturer"
    manufacturer_email: str = ""
    manufacturer_url: str = ""

    sbom_author_name: str = "Unknown Author"
    sbom_author_email: str = ""
    sbom_author_url: str = ""

    cra_class: str = "default"
    support_period_months: int = 60
    security_contact: str = ""
    has_cvd_policy: bool = False
    has_factory_reset: bool = False
    expected_lifetime_notes: str = ""

    # OpenVEX reachability policy & human-reviewed overrides
    vex_auto_not_affected: bool = True
    vex_overrides: dict[str, dict[str, str]] = field(default_factory=dict)

    def has_author_contact(self) -> bool:
        return bool(
            self.sbom_author_email.strip()
            or self.sbom_author_url.strip()
            or self.manufacturer_email.strip()
            or self.manufacturer_url.strip()
        )

    def resolved_author_email(self) -> str:
        return (self.sbom_author_email or self.manufacturer_email).strip()

    def resolved_author_url(self) -> str:
        return (self.sbom_author_url or self.manufacturer_url).strip()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_vex_overrides(raw_overrides: Any) -> dict[str, dict[str, str]]:
    if raw_overrides is None:
        return {}
    if not isinstance(raw_overrides, dict):
        raise ValueError("vex_overrides must be a YAML mapping keyed by CVE ID.")
    normalized: dict[str, dict[str, str]] = {}
    for raw_cve, entry in raw_overrides.items():
        cve = str(raw_cve).strip().upper()
        if not cve:
            raise ValueError("vex_overrides contains an empty CVE ID key.")
        if not isinstance(entry, dict):
            raise ValueError(f"vex_overrides[{cve!r}] must be a YAML mapping.")
        status = str(entry.get("status", "")).strip()
        if status not in VALID_VEX_STATUSES:
            raise ValueError(
                f"vex_overrides[{cve!r}].status={status!r} invalid; expected one of {VALID_VEX_STATUSES}"
            )
        justification = str(entry.get("justification", "")).strip()
        if status == "not_affected":
            if justification not in VALID_OPENVEX_JUSTIFICATIONS:
                raise ValueError(
                    f"vex_overrides[{cve!r}] with status='not_affected' requires justification in {VALID_OPENVEX_JUSTIFICATIONS}, got {justification!r}"
                )
        elif justification and justification not in VALID_OPENVEX_JUSTIFICATIONS:
            raise ValueError(
                f"vex_overrides[{cve!r}].justification={justification!r} invalid; expected one of {VALID_OPENVEX_JUSTIFICATIONS}"
            )
        impact_statement = str(entry.get("impact_statement", "")).strip()
        if not impact_statement:
            raise ValueError(
                f"vex_overrides[{cve!r}] requires a non-empty impact_statement."
            )
        clean_entry: dict[str, str] = {
            "status": status,
            "impact_statement": impact_statement,
        }
        if justification:
            clean_entry["justification"] = justification
        if entry.get("reviewed_by"):
            clean_entry["reviewed_by"] = str(entry["reviewed_by"]).strip()
        if entry.get("reviewed_at"):
            clean_entry["reviewed_at"] = str(entry["reviewed_at"]).strip()
        normalized[cve] = clean_entry
    return normalized


def load_config(path: Path | None) -> ProjectConfig:
    """Load ProjectConfig from YAML, returning safe defaults when path is None."""
    if path is None:
        return ProjectConfig()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Config file {path} must contain a YAML mapping.")
    allowed = set(ProjectConfig.__dataclass_fields__.keys())
    kwargs = {k: v for k, v in raw.items() if k in allowed and v is not None}
    if "vex_overrides" in kwargs:
        kwargs["vex_overrides"] = _validate_vex_overrides(kwargs["vex_overrides"])
    cfg = ProjectConfig(**kwargs)
    if cfg.cra_class not in VALID_CRA_CLASSES:
        raise ValueError(
            f"Invalid cra_class={cfg.cra_class!r}; expected one of {VALID_CRA_CLASSES}"
        )
    return cfg


def render_default_config_yaml() -> str:
    return """\
# cra-stm32 project manifest
# Engineering readiness tool — not legal advice.

product_name: my-stm32-device-fw
product_version: 1.0.0
# Declared distribution license of YOUR firmware binary (never auto-inherited from OSS libs).
product_license: LicenseRef-Proprietary
product_purl_namespace: my-company

manufacturer_name: Example Industrial GmbH
manufacturer_email: compliance@example.com
manufacturer_url: https://example.com

sbom_author_name: Firmware Release Engineering
sbom_author_email: security@example.com
sbom_author_url: https://example.com/security

# CRA product classification: default | class-i | class-ii | critical
cra_class: default

# Article 13(8) & Communication C/2026/6013 Point 126:
# 60 months (5 years) is a minimum FLOOR, not a default for 10-15 yr industrial hardware.
support_period_months: 60
expected_lifetime_notes: "Document expected operational lifetime rationale here."

# Annex I Part II(5)/(6) vulnerability handling
security_contact: security@example.com
has_cvd_policy: false
has_factory_reset: false

# OpenVEX reachability policy (conservative by default):
# Automatic `not_affected` only fires with positive proof (disabled config macro,
# absent compiled TU via DWARF/compile_commands.json, or non-inline symbol discarded
# by linker --gc-sections). Bare symbol-table absence remains `under_investigation`.
vex_auto_not_affected: true

# Human-reviewed OpenVEX overrides (always take precedence over automated triage):
vex_overrides: {}
#   CVE-2020-22284:
#     status: not_affected
#     justification: vulnerable_code_not_present
#     impact_statement: "Verified LWIP_IPV6=0 and zepif.c excluded in release build."
#     reviewed_by: "sec-eng@example.com"
#     reviewed_at: "2026-12-29"
"""
