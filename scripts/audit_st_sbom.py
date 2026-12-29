#!/usr/bin/env python3
"""Programmatic compliance-gap audit of ST official STM32Cube CycloneDX SBOMs.

Evaluates reference CycloneDX JSON files in testbed/reference/ against key
BSI TR-03183-2 v2.1.0 and CISA 2026 Minimum Elements requirements.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
REF_DIR = REPO_ROOT / "testbed" / "reference"
OUT_PATH = REF_DIR / "st_sbom_audit.json"

MIDDLEWARE_KEYWORDS = ("freertos", "lwip", "mbedtls", "fatfs", "libjpeg", "openamp")
SUSPICIOUS_CPE_TOKENS = ("debian_package", "ubuntu", "fedoraproject", "redhat")


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    parts = []
    for piece in str(version_str).split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            break
    return tuple(parts)


def has_contact(obj: dict[str, Any] | None) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("email") or obj.get("url"):
        return True
    contacts = obj.get("contact")
    if isinstance(contacts, list) and any(
        isinstance(c, dict) and (c.get("email") or c.get("phone")) for c in contacts
    ):
        return True
    if isinstance(obj.get("urls"), list) and len(obj["urls"]) > 0:
        return True
    return False


def audit_file(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    spec_version = str(data.get("specVersion", "unknown"))
    bom_format = str(data.get("bomFormat", "unknown"))
    metadata = data.get("metadata") or {}
    root_comp = metadata.get("component") or {}
    components: list[dict[str, Any]] = data.get("components") or []
    dependencies: list[dict[str, Any]] = data.get("dependencies") or []
    vulnerabilities: list[dict[str, Any]] = data.get("vulnerabilities") or []
    compositions: list[dict[str, Any]] = data.get("compositions") or []
    lifecycles: list[dict[str, Any]] = metadata.get("lifecycles") or []

    authors = metadata.get("authors") or []
    author_has_contact = any(has_contact(a) for a in authors) or has_contact(
        metadata.get("manufacturer")
    )

    total = len(components)
    with_version = sum(1 for c in components if c.get("version"))
    with_purl = sum(1 for c in components if c.get("purl"))
    with_cpe = sum(1 for c in components if c.get("cpe"))
    with_license = sum(1 for c in components if c.get("licenses"))
    with_spdx_id = sum(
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
    with_any_hash = sum(1 for c in components if c.get("hashes"))
    with_sha512 = sum(
        1
        for c in components
        if any(
            isinstance(h, dict) and str(h.get("alg", "")).upper() == "SHA-512"
            for h in (c.get("hashes") or [])
        )
    )
    with_supplier = sum(1 for c in components if c.get("supplier"))
    with_supplier_contact = sum(
        1 for c in components if has_contact(c.get("supplier"))
    )
    with_bsi_props = sum(
        1
        for c in components
        if any(
            str(p.get("name", "")).startswith("bsi:component:")
            for p in (c.get("properties") or [])
            if isinstance(p, dict)
        )
    )

    root_has_sha512 = any(
        isinstance(h, dict) and str(h.get("alg", "")).upper() == "SHA-512"
        for h in (root_comp.get("hashes") or [])
    )

    # Dependency graph coverage (by unique bom-ref / ref)
    comp_refs = {c.get("bom-ref") for c in components if c.get("bom-ref")}
    if root_comp.get("bom-ref"):
        comp_refs.add(root_comp["bom-ref"])
    dep_refs = {d.get("ref") for d in dependencies if d.get("ref")}
    dep_coverage = len(comp_refs & dep_refs)

    # Duplicate component names (case-insensitive)
    name_counts: dict[str, int] = {}
    for c in components:
        nm = str(c.get("name", "")).strip().lower()
        if nm:
            name_counts[nm] = name_counts.get(nm, 0) + 1
    duplicate_names = sorted(k for k, v in name_counts.items() if v > 1)

    # Middleware hits & missing CPE/PURL + suspicious CPEs
    middleware_hits: dict[str, list[dict[str, Any]]] = {}
    suspicious_cpes: list[dict[str, str]] = []
    for c in components:
        nm = str(c.get("name", ""))
        nm_l = nm.lower()
        cpe = str(c.get("cpe", ""))
        if cpe and any(tok in cpe.lower() for tok in SUSPICIOUS_CPE_TOKENS):
            suspicious_cpes.append(
                {
                    "name": nm,
                    "version": str(c.get("version", "")),
                    "cpe": cpe,
                }
            )
        for kw in MIDDLEWARE_KEYWORDS:
            if kw in nm_l:
                middleware_hits.setdefault(kw, []).append(
                    {
                        "name": nm,
                        "version": c.get("version"),
                        "purl": c.get("purl"),
                        "cpe": c.get("cpe"),
                        "has_hashes": bool(c.get("hashes")),
                    }
                )

    mbedtls_missing_id = [
        item
        for item in middleware_hits.get("mbedtls", [])
        if not item.get("cpe") and not item.get("purl")
    ]

    checks = {
        "bsi_spec_version_ge_1_6": parse_version_tuple(spec_version) >= (1, 6),
        "bsi_author_contact_present": author_has_contact,
        "bsi_root_sha512_present": root_has_sha512,
        "bsi_all_components_sha512": total > 0 and with_sha512 == total,
        "bsi_all_components_supplier_contact": total > 0
        and with_supplier_contact == total,
        "bsi_file_properties_present": with_bsi_props > 0,
        "bsi_compositions_completeness_declared": len(compositions) > 0,
        "bsi_no_embedded_vulnerabilities": len(vulnerabilities) == 0,
        "cisa_author_signature_present": bool(data.get("signature")),
        "cisa_generation_context_present": len(lifecycles) > 0,
    }

    return {
        "file": path.name,
        "bom_format": bom_format,
        "spec_version": spec_version,
        "timestamp": metadata.get("timestamp"),
        "package_name": root_comp.get("name"),
        "package_version": root_comp.get("version"),
        "package_license": (root_comp.get("licenses") or [{}])[0]
        .get("license", {})
        .get("name"),
        "tools": metadata.get("tools"),
        "authors": authors,
        "total_components": total,
        "metrics": {
            "with_version": with_version,
            "with_purl": with_purl,
            "with_cpe": with_cpe,
            "with_license": with_license,
            "with_spdx_id_or_expression": with_spdx_id,
            "with_any_hash": with_any_hash,
            "with_sha512": with_sha512,
            "with_supplier": with_supplier,
            "with_supplier_contact": with_supplier_contact,
            "with_bsi_file_properties": with_bsi_props,
            "dependency_entries": len(dependencies),
            "dependency_ref_coverage": dep_coverage,
            "total_refs": len(comp_refs),
            "embedded_vulnerabilities": len(vulnerabilities),
            "compositions_count": len(compositions),
            "lifecycles_count": len(lifecycles),
        },
        "duplicate_component_names_count": len(duplicate_names),
        "duplicate_component_names_sample": duplicate_names[:15],
        "middleware_counts": {k: len(v) for k, v in sorted(middleware_hits.items())},
        "middleware_hits": middleware_hits,
        "suspicious_cpes": suspicious_cpes,
        "mbedtls_missing_cpe_and_purl_count": len(mbedtls_missing_id),
        "checks": checks,
    }


def main() -> int:
    sbom_files = sorted(REF_DIR.glob("*_sbom_cdx.json"))
    if not sbom_files:
        print(f"No *_sbom_cdx.json files found in {REF_DIR}", file=sys.stderr)
        return 1

    results = [audit_file(p) for p in sbom_files]
    payload = {
        "disclaimer": "Engineering readiness tool — not legal advice.",
        "standards": [
            "BSI TR-03183-2 v2.1.0 (2025-08-20)",
            "CISA 2026 Minimum Elements for a Software Bill of Materials (2026-07-29)",
        ],
        "audits": results,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== ST Official STM32Cube SBOM Compliance Gap Audit ===")
    print("Engineering readiness tool — not legal advice.\n")
    for r in results:
        m = r["metrics"]
        print(f"File: {r['file']} ({r['package_name']} v{r['package_version']}, {r['timestamp']})")
        print(f"  Format / SpecVersion: {r['bom_format']} {r['spec_version']}")
        print(f"  Total components:     {r['total_components']} (duplicate names: {r['duplicate_component_names_count']})")
        print(f"  With version:         {m['with_version']}/{r['total_components']}")
        print(f"  With PURL / CPE:      {m['with_purl']} / {m['with_cpe']}")
        print(f"  With license (SPDX):  {m['with_license']} ({m['with_spdx_id_or_expression']})")
        print(f"  With hash / SHA-512:  {m['with_any_hash']} / {m['with_sha512']}")
        print(f"  With supplier/contact:{m['with_supplier']} / {m['with_supplier_contact']}")
        print(f"  With BSI file props:  {m['with_bsi_file_properties']}")
        print(f"  Dependency entries:   {m['dependency_entries']} (covered refs: {m['dependency_ref_coverage']}/{m['total_refs']})")
        print(f"  Compositions / Lifecycles / Signature: {m['compositions_count']} / {m['lifecycles_count']} / {r['checks']['cisa_author_signature_present']}")
        print(f"  Embedded vulns:       {m['embedded_vulnerabilities']}")
        print(f"  Middleware hits:      {r['middleware_counts']}")
        print(f"  MbedTLS missing IDs:  {r['mbedtls_missing_cpe_and_purl_count']}")
        print(f"  Suspicious CPEs:      {len(r['suspicious_cpes'])}")
        for sc in r["suspicious_cpes"]:
            print(f"    - {sc['name']} {sc['version']}: {sc['cpe']}")
        failed = [k for k, ok in r["checks"].items() if not ok]
        print(f"  Failed checks ({len(failed)}/{len(r['checks'])}): {', '.join(failed)}\n")

    print(f"Wrote audit JSON to {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
