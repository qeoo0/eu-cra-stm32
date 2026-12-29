"""Tests for BSI TR-03183-2 v2.1.0 & CISA 2026 SBOM validation and generation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cra_stm32.analyzer import run_scan
from cra_stm32.config import ProjectConfig
from cra_stm32.sbom import generate_cyclonedx_16
from cra_stm32.validator import validate_sbom

REPO_ROOT = Path(__file__).resolve().parent.parent
REF_DIR = REPO_ROOT / "testbed" / "reference"
ARTIFACTS = REPO_ROOT / "testbed" / "artifacts"


def test_st_official_cubef4_sbom_fails_bsi_cisa() -> None:
    report = validate_sbom(REF_DIR / "stm32cubef4_sbom_cdx.json")
    assert report.passed_required is False
    failed = {c.id for c in report.required_failures}
    assert "bsi_spec_version_ge_1_6" in failed
    assert "bsi_author_contact_present" in failed
    assert "bsi_root_sha512_present" in failed
    assert "bsi_components_supplier_contact" in failed
    assert "bsi_file_properties_present" in failed
    assert "bsi_compositions_declared" in failed
    assert "cisa_generation_context_present" in failed
    assert "quality_no_suspicious_distro_cpes" in failed


def test_st_official_cubeh7_sbom_fails_bsi_cisa() -> None:
    report = validate_sbom(REF_DIR / "stm32cubeh7_sbom_cdx.json")
    assert report.passed_required is False
    failed = {c.id for c in report.required_failures}
    assert "bsi_spec_version_ge_1_6" in failed
    assert "bsi_root_sha512_present" in failed
    assert "quality_no_suspicious_distro_cpes" in failed


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32f4-mongoose-minimal" / "firmware.elf").exists(),
    reason="local compiled testbed artifact not present",
)
def test_generated_sbom_passes_all_required_and_preserves_license(tmp_path: Path) -> None:
    cfg = ProjectConfig(
        product_name="acme-ctrl",
        product_version="1.2.3",
        product_license="LicenseRef-Proprietary",
        product_purl_namespace="acme",
        manufacturer_name="Acme Industrial GmbH",
        manufacturer_email="cra@acme.example",
        manufacturer_url="https://acme.example",
        sbom_author_name="Release Bot",
        sbom_author_email="sec@acme.example",
    )
    art = ARTIFACTS / "stm32f4-mongoose-minimal"
    scan = run_scan(
        elf_path=art / "firmware.elf",
        bin_paths=[art / "firmware.bin"],
        map_path=art / "firmware.map",
        config=cfg,
    )
    sbom = generate_cyclonedx_16(scan)
    assert sbom["specVersion"] == "1.6"
    assert "vulnerabilities" not in sbom
    # Proprietary product license MUST NOT be overwritten by Mongoose's GPL-2.0-only
    # and must use SPDX `expression` per official CycloneDX 1.6 schema.
    root_lic = sbom["metadata"]["component"]["licenses"][0]
    assert root_lic["expression"] == "LicenseRef-Proprietary"
    assert root_lic["acknowledgement"] == "declared"
    # Standard SPDX IDs (e.g. Mongoose GPL-2.0-only) use license.id + license.acknowledgement
    lib_lics = [c["licenses"][0] for c in sbom["components"] if c["type"] == "library"]
    assert any(
        "license" in entry and entry["license"].get("acknowledgement") == "declared"
        for entry in lib_lics
    )

    out_file = tmp_path / "sbom.cdx.json"
    out_file.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    report = validate_sbom(out_file)
    assert report.passed_required is True, [c for c in report.required_failures]
    assert report.required_failures == []
