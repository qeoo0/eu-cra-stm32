"""Validator for CycloneDX SBOMs against BSI TR-03183-2 v2.1.0 & CISA 2026.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUSPICIOUS_CPE_TOKENS = ("debian_package", "ubuntu", "fedoraproject", "redhat")


@dataclass
class CheckItem:
    id: str
    standard: str
    required: bool
    passed: bool
    detail: str


@dataclass
class ValidationReport:
    path: str
    bom_format: str
    spec_version: str
    total_components: int
    checks: list[CheckItem] = field(default_factory=list)
    advisories: list[str] = field(default_factory=list)

    @property
    def required_failures(self) -> list[CheckItem]:
        return [c for c in self.checks if c.required and not c.passed]

    @property
    def passed_required(self) -> bool:
        return len(self.required_failures) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "disclaimer": "Engineering readiness tool — not legal advice.",
            "path": self.path,
            "bom_format": self.bom_format,
            "spec_version": self.spec_version,
            "total_components": self.total_components,
            "passed_required": self.passed_required,
            "required_failed_count": len(self.required_failures),
            "required_total_count": sum(1 for c in self.checks if c.required),
            "checks": [
                {
                    "id": c.id,
                    "standard": c.standard,
                    "required": c.required,
                    "passed": c.passed,
                    "detail": c.detail,
                }
                for c in self.checks
            ],
            "advisories": self.advisories,
        }


def _parse_ver_tuple(raw: str) -> tuple[int, ...]:
    out = []
    for piece in str(raw).split("."):
        try:
            out.append(int(piece))
        except ValueError:
            break
    return tuple(out)


def _has_contact(obj: dict[str, Any] | None) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("email") or obj.get("url"):
        return True
    if isinstance(obj.get("urls"), list) and len(obj["urls"]) > 0:
        return True
    contacts = obj.get("contact")
    if isinstance(contacts, list) and any(
        isinstance(c, dict) and (c.get("email") or c.get("phone")) for c in contacts
    ):
        return True
    return False


def _has_sha512(comp: dict[str, Any]) -> bool:
    return any(
        isinstance(h, dict) and str(h.get("alg", "")).upper() == "SHA-512"
        for h in (comp.get("hashes") or [])
    )


def _prop_map(comp: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in comp.get("properties") or []:
        if isinstance(p, dict) and "name" in p:
            out[str(p["name"])] = str(p.get("value", ""))
    return out


def validate_sbom(
    sbom_path: Path,
    require_signature: bool = False,
    public_key_path: Path | None = None,
) -> ValidationReport:
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    bom_format = str(data.get("bomFormat", "unknown"))
    spec_version = str(data.get("specVersion", "unknown"))
    metadata = data.get("metadata") or {}
    root = metadata.get("component") or {}
    components: list[dict[str, Any]] = data.get("components") or []
    dependencies: list[dict[str, Any]] = data.get("dependencies") or []
    vulns = data.get("vulnerabilities") or []
    compositions = data.get("compositions") or []
    lifecycles = metadata.get("lifecycles") or []

    total = len(components)
    checks: list[CheckItem] = []
    advisories: list[str] = []

    # 1. CycloneDX >= 1.6
    ver_ok = bom_format == "CycloneDX" and _parse_ver_tuple(spec_version) >= (1, 6)
    checks.append(
        CheckItem(
            "bsi_spec_version_ge_1_6",
            "BSI TR-03183-2 / CISA 2026",
            True,
            ver_ok,
            f"format={bom_format}, specVersion={spec_version} (require CycloneDX >= 1.6)",
        )
    )

    # 2. Author/manufacturer contact
    authors = metadata.get("authors") or []
    author_ok = any(_has_contact(a) for a in authors) or _has_contact(metadata.get("manufacturer"))
    checks.append(
        CheckItem(
            "bsi_author_contact_present",
            "BSI TR-03183-2",
            True,
            author_ok,
            "Author or manufacturer email/URL present" if author_ok else "Missing author/manufacturer email or URL",
        )
    )

    # 3. Root deployable artifact SHA-512
    root_sha512 = _has_sha512(root)
    checks.append(
        CheckItem(
            "bsi_root_sha512_present",
            "BSI TR-03183-2 / CISA 2026",
            True,
            root_sha512,
            "SHA-512 hash present on metadata.component" if root_sha512 else "Missing SHA-512 hash on root deployable artifact",
        )
    )

    # 4. Component supplier contact
    supp_with_contact = sum(1 for c in components if _has_contact(c.get("supplier")))
    supp_ok = total > 0 and supp_with_contact == total
    checks.append(
        CheckItem(
            "bsi_components_supplier_contact",
            "BSI TR-03183-2",
            True,
            supp_ok,
            f"{supp_with_contact}/{total} components have supplier email/URL",
        )
    )

    # 5. Component SPDX licenses
    spdx_count = sum(
        1
        for c in components
        if any(
            isinstance(lic, dict)
            and (
                (isinstance(lic.get("license"), dict) and lic["license"].get("id"))
                or lic.get("expression")
            )
            for lic in (c.get("licenses") or [])
        )
    )
    lic_ok = total > 0 and spdx_count == total
    checks.append(
        CheckItem(
            "bsi_components_spdx_licenses",
            "BSI TR-03183-2 / CISA 2026",
            True,
            lic_ok,
            f"{spdx_count}/{total} components carry SPDX license ID or expression",
        )
    )

    # 6. BSI file properties (executable, archive, structured)
    root_props = _prop_map(root)
    root_bsi_ok = all(
        k in root_props
        for k in (
            "bsi:component:filename",
            "bsi:component:executable",
            "bsi:component:archive",
            "bsi:component:structured",
        )
    )
    comp_bsi_ok = total > 0 and all(
        all(
            k in _prop_map(c)
            for k in (
                "bsi:component:executable",
                "bsi:component:archive",
                "bsi:component:structured",
            )
        )
        for c in components
    )
    checks.append(
        CheckItem(
            "bsi_file_properties_present",
            "BSI TR-03183-2",
            True,
            root_bsi_ok and comp_bsi_ok,
            f"root_props_ok={root_bsi_ok}, all_components_props_ok={comp_bsi_ok}",
        )
    )

    # 7. Dependency graph reference coverage
    expected_refs = {c.get("bom-ref") for c in components if c.get("bom-ref")}
    if root.get("bom-ref"):
        expected_refs.add(root["bom-ref"])
    covered_refs = {d.get("ref") for d in dependencies if d.get("ref")}
    dep_ok = len(expected_refs) > 0 and expected_refs.issubset(covered_refs)
    checks.append(
        CheckItem(
            "bsi_dependency_graph_complete_refs",
            "BSI TR-03183-2 / CISA 2026",
            True,
            dep_ok,
            f"{len(expected_refs & covered_refs)}/{len(expected_refs)} component refs covered in dependencies[]",
        )
    )

    # 8. Compositions completeness statement
    comp_ok = len(compositions) > 0
    checks.append(
        CheckItem(
            "bsi_compositions_declared",
            "BSI TR-03183-2 / CISA 2026",
            True,
            comp_ok,
            f"{len(compositions)} composition entry(ies)",
        )
    )

    # 9. No embedded vulnerabilities inside SBOM
    no_vulns = len(vulns) == 0
    checks.append(
        CheckItem(
            "bsi_no_embedded_vulnerabilities",
            "BSI TR-03183-2",
            True,
            no_vulns,
            f"embedded vulnerabilities[] count={len(vulns)} (must be 0; use separate OpenVEX)",
        )
    )

    # 10. CISA 2026 Generation Context
    lc_ok = len(lifecycles) > 0
    checks.append(
        CheckItem(
            "cisa_generation_context_present",
            "CISA 2026",
            True,
            lc_ok,
            f"metadata.lifecycles={lifecycles}" if lc_ok else "Missing metadata.lifecycles (e.g. post-build)",
        )
    )

    # 11. Quality check: no Linux distro CPEs on embedded firmware
    bad_cpes = [
        f"{c.get('name')}={c.get('cpe')}"
        for c in components
        if c.get("cpe")
        and any(tok in str(c["cpe"]).lower() for tok in SUSPICIOUS_CPE_TOKENS)
    ]
    checks.append(
        CheckItem(
            "quality_no_suspicious_distro_cpes",
            "Embedded Data Quality",
            True,
            len(bad_cpes) == 0,
            "No OS-distro CPEs found"
            if not bad_cpes
            else f"Suspicious distro CPE(s): {', '.join(bad_cpes[:5])}",
        )
    )

    # 12. Author signature (advisory when unsigned unless --strict; invalid signatures always FAIL)
    sig_obj = data.get("signature")
    if not sig_obj:
        checks.append(
            CheckItem(
                "cisa_author_signature_present",
                "CISA 2026",
                require_signature,
                False,
                "Unsigned (optional in local dev; recommended for release delivery)",
            )
        )
    else:
        from .signing import verify_sbom_dict

        sig_valid, sig_detail = verify_sbom_dict(data, public_key_path=public_key_path)
        checks.append(
            CheckItem(
                "cisa_author_signature_present",
                "CISA 2026",
                require_signature if sig_valid else True,
                sig_valid,
                sig_detail,
            )
        )

    # Advisory for statically linked C libraries without separate deployable SHA-512
    static_no_hash = [
        c.get("name", "?")
        for c in components
        if not _has_sha512(c)
        and _prop_map(c).get("cra:deploymentForm") == "statically-linked-into-firmware"
    ]
    if static_no_hash:
        advisories.append(
            f"{len(static_no_hash)} statically linked source library(ies) have no standalone deployable SHA-512 "
            f"(expected for monolithic MCU firmware; confirm BSI TR-03183-2 reading with customer/MSA)."
        )

    return ValidationReport(
        path=str(sbom_path),
        bom_format=bom_format,
        spec_version=spec_version,
        total_components=total,
        checks=checks,
        advisories=advisories,
    )
