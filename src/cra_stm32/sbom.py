"""CycloneDX 1.6 SBOM generator aligned with BSI TR-03183-2 v2.1.0 & CISA 2026.

Hard rules enforced:
  - specVersion == "1.6"
  - Zero embedded `vulnerabilities` key (emit VEX separately in OpenVEX)
  - Root firmware carries ONLY the manufacturer's declared distribution license
  - SHA-512 hash on primary and secondary deployable firmware images
  - Explicit `post-build` lifecycle context and `compositions[]` completeness
  - 100% dependency reference coverage

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from . import DISCLAIMER, TOOL_NAME, __version__
from .analyzer import ScanResult


def _license_entry(spdx_expr: str) -> dict[str, Any]:
    """Emit CycloneDX 1.6 schema-compliant SPDX license entry."""
    expr = spdx_expr.strip()
    if expr.startswith("LicenseRef-") or any(
        op in expr for op in (" OR ", " AND ", " WITH ", "(", ")")
    ):
        return {"expression": expr, "acknowledgement": "declared"}
    return {"license": {"id": expr, "acknowledgement": "declared"}}


def generate_cyclonedx_16(scan: ScanResult) -> dict[str, Any]:
    cfg = scan.config
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Primary deployable artifact: prefer first binary image (.bin), else .elf
    if scan.binaries:
        primary_bin = scan.binaries[0]
        root_filename = primary_bin.name
        root_sha512 = primary_bin.sha512
        root_sha256 = primary_bin.sha256
    else:
        root_filename = scan.elf.path.name
        root_sha512 = scan.elf.sha512
        root_sha256 = scan.elf.sha256

    root_ref = f"firmware:{cfg.product_purl_namespace}/{cfg.product_name}@{cfg.product_version}"
    root_purl = f"pkg:generic/{cfg.product_purl_namespace}/{cfg.product_name}@{cfg.product_version}"

    author_entry: dict[str, Any] = {"name": cfg.sbom_author_name}
    if cfg.resolved_author_email():
        author_entry["email"] = cfg.resolved_author_email()

    mfr_entry: dict[str, Any] = {"name": cfg.manufacturer_name}
    if cfg.manufacturer_url:
        mfr_entry["url"] = [cfg.manufacturer_url]
    elif cfg.resolved_author_url():
        mfr_entry["url"] = [cfg.resolved_author_url()]
    if cfg.manufacturer_email:
        mfr_entry["contact"] = [{"email": cfg.manufacturer_email}]
    elif cfg.resolved_author_email():
        mfr_entry["contact"] = [{"email": cfg.resolved_author_email()}]

    root_component: dict[str, Any] = {
        "type": "firmware",
        "bom-ref": root_ref,
        "name": cfg.product_name,
        "version": cfg.product_version,
        "purl": root_purl,
        "licenses": [_license_entry(cfg.product_license)],
        "hashes": [
            {"alg": "SHA-512", "content": root_sha512},
            {"alg": "SHA-256", "content": root_sha256},
        ],
        "supplier": {
            "name": cfg.manufacturer_name,
            **({"url": [cfg.manufacturer_url]} if cfg.manufacturer_url else {}),
            **(
                {"contact": [{"email": cfg.manufacturer_email}]}
                if cfg.manufacturer_email
                else {}
            ),
        },
        "properties": [
            {"name": "bsi:component:filename", "value": root_filename},
            {"name": "bsi:component:executable", "value": "true"},
            {"name": "bsi:component:archive", "value": "false"},
            {"name": "bsi:component:structured", "value": "false"},
            {"name": "cisa:generationContext", "value": "after-build"},
            {"name": "cra:disclaimer", "value": DISCLAIMER},
        ],
    }

    components: list[dict[str, Any]] = []
    dep_refs: list[str] = []

    # Additional deployable artifacts (e.g., *-signed.bin, *-encrypted-padded.bin, .elf)
    extra_artifacts: list[tuple[str, str, str, str]] = []
    if scan.binaries:
        for b in scan.binaries[1:]:
            extra_artifacts.append((b.name, b.sha512, b.sha256, "binary-artifact"))
        extra_artifacts.append(
            (scan.elf.path.name, scan.elf.sha512, scan.elf.sha256, "linked-elf")
        )

    for fname, h512, h256, role in extra_artifacts:
        aref = f"artifact:{fname}"
        dep_refs.append(aref)
        components.append(
            {
                "type": "firmware",
                "bom-ref": aref,
                "name": fname,
                "version": cfg.product_version,
                "supplier": {
                    "name": cfg.manufacturer_name,
                    **({"url": [cfg.manufacturer_url]} if cfg.manufacturer_url else {}),
                    **(
                        {"contact": [{"email": cfg.manufacturer_email}]}
                        if cfg.manufacturer_email
                        else {}
                    ),
                },
                "licenses": [_license_entry(cfg.product_license)],
                "hashes": [
                    {"alg": "SHA-512", "content": h512},
                    {"alg": "SHA-256", "content": h256},
                ],
                "properties": [
                    {"name": "bsi:component:filename", "value": fname},
                    {"name": "bsi:component:executable", "value": "true"},
                    {"name": "bsi:component:archive", "value": "false"},
                    {"name": "bsi:component:structured", "value": "false"},
                    {"name": "cra:artifactRole", "value": role},
                ],
            }
        )

    # Linked third-party / SDK libraries
    has_unknown_ver = False
    for c in scan.components:
        if c.version == "unknown":
            has_unknown_ver = True
        cref = f"lib:{c.id}@{c.version}"
        dep_refs.append(cref)
        props = [
            {"name": "bsi:component:executable", "value": "false"},
            {"name": "bsi:component:archive", "value": "false"},
            {"name": "bsi:component:structured", "value": "false"},
            {"name": "cra:deploymentForm", "value": c.deployment_form},
            {"name": "cra:versionProvenance", "value": c.provenance},
            {"name": "cra:evidence", "value": c.evidence},
            {
                "name": "cra:linkedSymbols",
                "value": ", ".join(c.linked_symbols[:8]),
            },
        ]
        if c.legacy_cpe:
            props.append({"name": "cra:legacyCpe", "value": c.legacy_cpe})
        if c.conflict_note:
            props.append({"name": "cra:versionConflict", "value": c.conflict_note})
        if c.discarded_map_sections:
            props.append(
                {
                    "name": "cra:mapDiscardedSections",
                    "value": str(c.discarded_map_sections),
                }
            )
        if c.notes:
            props.append({"name": "cra:notes", "value": c.notes})
        props.append({"name": "cra:rulebookTier", "value": c.rulebook_tier})

        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": cref,
            "name": c.name,
            "version": c.version,
            "supplier": {
                "name": c.supplier_name,
                "url": [c.supplier_url],
            },
            "licenses": [_license_entry(c.license_spdx)],
            "properties": props,
        }
        if c.purl:
            entry["purl"] = c.purl
        if c.cpe:
            entry["cpe"] = c.cpe
        components.append(entry)

    dependencies: list[dict[str, Any]] = [
        {"ref": root_ref, "dependsOn": dep_refs}
    ]
    for r in dep_refs:
        dependencies.append({"ref": r, "dependsOn": []})

    if scan.degraded_stripped:
        aggregate = "incomplete"
    elif has_unknown_ver:
        aggregate = "unknown"
    else:
        aggregate = "incomplete_first_party_only"

    meta_props = [
        {
            "name": "cra:completenessNote",
            "value": (
                "Post-build inventory derived from linked ELF symbols, linker map, "
                "CubeMX .ioc, and compile_commands.json/DWARF CU header evidence. Transitive "
                "external host/cloud dependencies outside this firmware image are not included."
            ),
        }
    ]
    if scan.map_info:
        meta_props.append({"name": "cra:mapToolchain", "value": scan.map_info.toolchain})
    if scan.degraded_stripped:
        meta_props.append({"name": "cra:degradedStripped", "value": "true"})

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "lifecycles": [{"phase": "post-build"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": __version__,
                        "supplier": {
                            "name": "eu-cra-stm32 open-source project",
                            "url": ["https://github.com/mcutrust/eu-cra-stm32"],
                        },
                    }
                ]
            },
            "authors": [author_entry],
            "manufacturer": mfr_entry,
            "component": root_component,
            "properties": meta_props,
        },
        "components": components,
        "dependencies": dependencies,
        "compositions": [
            {
                "aggregate": aggregate,
                "assemblies": [root_ref] + dep_refs,
            }
        ],
    }
    # Explicitly assert zero embedded vulnerabilities (BSI TR-03183-2 requirement).
    assert "vulnerabilities" not in sbom
    return sbom
