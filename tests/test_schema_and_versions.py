"""Offline CycloneDX 1.6 official JSON Schema and version-extractor unit tests."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from cra_stm32.advisories import normalize_version, normalize_version_string
from cra_stm32.analyzer import (
    BinaryArtifact,
    CheckResult,
    DetectedComponent,
    ScanResult,
    VexFinding,
)
from cra_stm32.config import ProjectConfig
from cra_stm32.parsers.elf_parser import ElfInfo
from cra_stm32.parsers.source_scanner import ConfigSecurityFindings, scan_headers_for_versions
from cra_stm32.sbom import generate_cyclonedx_16
from cra_stm32.validator import validate_sbom

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas" / "cyclonedx-1.6"


def _load_cdx_16_validator() -> Draft7Validator:
    resources = []
    for p in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res = Resource.from_contents(doc)
        resources.append((p.name, res))
        if "$id" in doc:
            resources.append((doc["$id"], res))
        resources.append((f"https://cyclonedx.org/schema/{p.name}", res))
    registry = Registry().with_resources(resources)
    bom_schema = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    return Draft7Validator(bom_schema, registry=registry)


def make_synthetic_scan(tmp_path: Path) -> ScanResult:
    cfg = ProjectConfig(
        product_name="demo-sensor-fw",
        product_version="2.1.0",
        product_license="LicenseRef-Proprietary",
        product_purl_namespace="acme-iot",
        manufacturer_name="Acme Industrial GmbH",
        manufacturer_email="compliance@acme.example",
        manufacturer_url="https://acme.example",
        sbom_author_name="Firmware CI",
        sbom_author_email="sec@acme.example",
        cra_class="class-i",
        support_period_months=120,
        security_contact="sec@acme.example",
        has_cvd_policy=True,
        has_factory_reset=True,
        expected_lifetime_notes="10-year industrial gateway lifecycle.",
    )
    elf = ElfInfo(
        path=tmp_path / "firmware.elf",
        size_bytes=123456,
        sha256="a" * 64,
        sha512="b" * 128,
        defined_symbols={"lwip_init": ("08001000", "T"), "mg_http_listen": ("08002000", "T")},
        compiler_comments=["GCC: (GNU Arm Embedded) 13.2.1 20231009"],
        has_debug_info=True,
        has_debug_macro=True,
        dwarf_versions={"lwip": "2.1.2"},
        detected_hal_family="STM32H7",
    )
    bins = [
        BinaryArtifact(
            path=tmp_path / "firmware-signed.bin",
            name="firmware-signed.bin",
            size_bytes=65536,
            sha256="c" * 64,
            sha512="d" * 128,
            is_signed=True,
            is_encrypted=False,
        )
    ]
    comps = [
        DetectedComponent(
            id="lwip",
            name="lwIP",
            version="2.1.2",
            version_raw="2.1.2",
            provenance="dwarf-macro",
            evidence="firmware.elf (.debug_macro)",
            supplier_name="lwIP Project",
            supplier_url="https://savannah.nongnu.org/projects/lwip/",
            license_spdx="BSD-3-Clause",
            purl="pkg:github/lwip-tcpip/lwip@2.1.2",
            cpe="cpe:2.3:a:lwip_project:lwip:2.1.2:*:*:*:*:*:*:*",
            linked_symbols=["lwip_init"],
        ),
        DetectedComponent(
            id="mbedtls",
            name="Mbed TLS",
            version="3.6.5",
            version_raw="3.6.5",
            provenance="dwarf-macro",
            evidence="firmware.elf (.debug_macro)",
            supplier_name="Trusted Firmware (Mbed TLS)",
            supplier_url="https://www.trustedfirmware.org/projects/mbed-tls/",
            license_spdx="Apache-2.0 OR GPL-2.0-or-later",
            purl="pkg:github/Mbed-TLS/mbedtls@3.6.5",
            cpe="cpe:2.3:a:trustedfirmware:mbed_tls:3.6.5:*:*:*:*:*:*:*",
            legacy_cpe="cpe:2.3:a:arm:mbed_tls:3.6.5:*:*:*:*:*:*:*",
            linked_symbols=["mbedtls_aes_init"],
        ),
    ]
    checks = [
        CheckResult(
            part="Part I",
            ref="Annex I, Part I(2)(a)",
            title="No known exploitable vulnerabilities",
            status="PASS",
            evidence="Synthetic check",
            recommendation="Verify before release.",
        ),
        CheckResult(
            part="Part II",
            ref="Annex I, Part II(1)",
            title="Identify & document components (SBOM)",
            status="PASS",
            evidence="CycloneDX 1.6 generated",
            recommendation="Archive in Annex VII.",
        ),
    ]
    vex = [
        VexFinding(
            cve_id="CVE-2020-22284",
            component_id="lwip",
            component_name="lwIP",
            component_version="2.1.2",
            severity="MEDIUM",
            cvss=5.3,
            module="zepif",
            summary="Synthetic test advisory",
            fixed_version="2.1.3",
            status="not_affected",
            justification="vulnerable_code_not_present",
            impact_statement="zepif_init discarded by --gc-sections",
        )
    ]
    return ScanResult(
        config=cfg,
        elf=elf,
        binaries=bins,
        map_info=None,
        ioc_info=None,
        compile_db=None,
        security_configs=ConfigSecurityFindings(mbedtls_weak_defines=["MBEDTLS_SHA1_C (mbedtls_config.h)"]),
        components=comps,
        checks=checks,
        vex_findings=vex,
    )


def test_synthetic_sbom_validates_against_official_cyclonedx_16_schema(tmp_path: Path) -> None:
    scan = make_synthetic_scan(tmp_path)
    sbom = generate_cyclonedx_16(scan)

    validator = _load_cdx_16_validator()
    errors = sorted(validator.iter_errors(sbom), key=lambda e: list(e.path))
    assert errors == [], [(list(e.path), e.message) for e in errors]

    assert sbom["metadata"]["component"]["licenses"] == [
        {"expression": "LicenseRef-Proprietary", "acknowledgement": "declared"}
    ]
    by_name = {c["name"]: c for c in sbom["components"]}
    assert by_name["lwIP"]["licenses"] == [
        {"license": {"id": "BSD-3-Clause", "acknowledgement": "declared"}}
    ]
    assert by_name["Mbed TLS"]["licenses"] == [
        {"expression": "Apache-2.0 OR GPL-2.0-or-later", "acknowledgement": "declared"}
    ]
    assert sbom["compositions"][0]["aggregate"] == "incomplete_first_party_only"

    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    report = validate_sbom(sbom_path)
    assert report.passed_required is True
    assert report.required_failures == []


def test_normalize_version_string_edge_cases() -> None:
    assert normalize_version_string("R0.15a") == "0.15a"
    assert normalize_version("0.15a") == (0, 15, 0)
    assert normalize_version_string("2.4.0-dev") == "2.4.0"
    assert normalize_version_string("v2.1.2_20260921") == "2.1.2"
    assert normalize_version_string("V11.1.0+") == "11.1.0+"
    assert normalize_version_string("V10.6.2") == "10.6.2"
    assert normalize_version_string("7.24") == "7.24"
    assert normalize_version_string("mbed-tls-v2.16.2") == "2.16.2"


def test_new_header_and_manifest_extractors_with_shadow_tree_isolation(tmp_path: Path) -> None:
    # Active Tier-2 include directories
    cmsis_inc = tmp_path / "active" / "CMSIS" / "RTOS2" / "Include"
    cmsis_inc.mkdir(parents=True)
    (cmsis_inc / "cmsis_os2.h").write_text(" * $Revision:    V2.1.3\n", encoding="utf-8")

    corejson_inc = tmp_path / "active" / "coreJSON" / "source" / "include"
    corejson_inc.mkdir(parents=True)
    (corejson_inc / "core_json.h").write_text("/*\n * coreJSON v3.3.0\n */\n", encoding="utf-8")

    fatfs_inc = tmp_path / "active" / "ff15a" / "source"
    fatfs_inc.mkdir(parents=True)
    (fatfs_inc / "ff.h").write_text(
        "/  FatFs - Generic FAT Filesystem module  R0.15a   /\n", encoding="utf-8"
    )

    lwrb_inc = tmp_path / "active" / "lwrb" / "src" / "include"
    (lwrb_inc / "lwrb").mkdir(parents=True)
    (lwrb_inc / "lwrb" / "lwrb.h").write_text(
        " * Version:         v3.4.1\n", encoding="utf-8"
    )

    zp_inc = tmp_path / "active" / "zenoh-pico" / "include"
    zp_inc.mkdir(parents=True)
    (zp_inc.parent / "version.txt").write_text("1.3.3\n", encoding="utf-8")

    mcuboot_root = tmp_path / "active" / "mcuboot"
    mcuboot_inc = mcuboot_root / "boot" / "bootutil" / "include"
    mcuboot_inc.mkdir(parents=True)
    zephyr_ver = mcuboot_root / "boot" / "zephyr" / "VERSION"
    zephyr_ver.parent.mkdir(parents=True)
    zephyr_ver.write_text(
        "VERSION_MAJOR = 2\nVERSION_MINOR = 4\nPATCHLEVEL = 0\nEXTRAVERSION = dev\n",
        encoding="utf-8",
    )

    # Shadow / decoy files that MUST NOT leak into Tier-2 hits
    tinycrypt_ver = mcuboot_root / "ext" / "tinycrypt" / "VERSION"
    tinycrypt_ver.parent.mkdir(parents=True)
    tinycrypt_ver.write_text(
        "VERSION_MAJOR = 0\nVERSION_MINOR = 2\nPATCHLEVEL = 8\n", encoding="utf-8"
    )
    shadow_zp = tmp_path / "shadow" / "zenoh-pico"
    shadow_zp.mkdir(parents=True)
    (shadow_zp / "version.txt").write_text("0.9.0\n", encoding="utf-8")

    other_ver = tmp_path / "other" / "version.txt"
    other_ver.parent.mkdir(parents=True)
    other_ver.write_text("9.9.9\n", encoding="utf-8")

    compile_hits, fallback_hits = scan_headers_for_versions(
        include_dirs=[cmsis_inc, corejson_inc, fatfs_inc, lwrb_inc, zp_inc, mcuboot_inc],
        fallback_source_dir=tmp_path,
    )

    assert [h.version for h in compile_hits["cmsis_rtos2"]] == ["2.1.3"]
    assert [h.version for h in compile_hits["corejson"]] == ["3.3.0"]
    assert [h.version for h in compile_hits["fatfs"]] == ["0.15a"]
    assert [h.version for h in compile_hits["lwrb"]] == ["3.4.1"]
    assert [h.version for h in compile_hits["zenoh_pico"]] == ["1.3.3"]
    assert [h.version for h in compile_hits["mcuboot"]] == ["2.4.0-dev"]
    assert all(h.provenance == "compile-db-header" for hs in compile_hits.values() for h in hs)
    # Shadow zenoh-pico appears only in Tier-4 fallback, never in Tier-2.
    assert sorted(h.version for h in fallback_hits["zenoh_pico"]) == ["0.9.0", "1.3.3"]
