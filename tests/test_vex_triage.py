"""Tests for Article 14 symbol reachability triage and conservative OpenVEX generation."""

from __future__ import annotations

from pathlib import Path

import pytest

from cra_stm32.analyzer import run_scan
from cra_stm32.config import ProjectConfig
from cra_stm32.parsers import parse_elf, parse_map
from cra_stm32.vex import generate_openvex, triage_symbol

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = REPO_ROOT / "testbed" / "artifacts"
REPOS = REPO_ROOT / "testbed" / "repos"

pytestmark = pytest.mark.skipif(
    not (ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_boot.elf").exists(),
    reason="local compiled testbed artifact not present",
)


def test_triage_symbol_on_can_sniffer_boot() -> None:
    art = ARTIFACTS / "stm32h7-can-sniffer"
    elf = parse_elf(art / "SPI_FullDuplex_ComDMA_CM7_boot.elf")
    map_info = parse_map(art / "SPI_FullDuplex_ComDMA_CM7_boot.map")

    linked = triage_symbol(elf, map_info, "mbedtls_aes_init")
    assert linked["status"] == "LINKED"
    assert linked["address"].startswith("0x")

    discarded = triage_symbol(elf, map_info, "mbedtls_aes_xts_init")
    assert discarded["status"] == "DISCARDED_BY_GC_SECTIONS"
    assert discarded["line_number"] > 0
    assert "mbedtls" in discarded["object"].lower()

    absent = triage_symbol(elf, map_info, "mbedtls_x509_crt_parse")
    assert absent["status"] == "NOT_COMPILED"


def test_openvex_can_sniffer_boot_positive_proofs_and_conservative_inline_hold() -> None:
    art = ARTIFACTS / "stm32h7-can-sniffer"
    repo = REPOS / "stm32h7-can-sniffer"
    cfg = ProjectConfig(
        product_name="can-sniffer-boot",
        product_version="1.0.0",
        manufacturer_name="Test GmbH",
        manufacturer_email="sec@test.example",
    )
    scan = run_scan(
        elf_path=art / "SPI_FullDuplex_ComDMA_CM7_boot.elf",
        bin_paths=[art / "SPI_FullDuplex_ComDMA_CM7_boot.bin"],
        map_path=art / "SPI_FullDuplex_ComDMA_CM7_boot.map",
        compile_db_path=repo / "build" / "bootloader" / "compile_commands.json",
        source_dir=repo,
        config=cfg,
    )
    by_id = {v.cve_id: v for v in scan.vex_findings}
    # Mbed TLS 3.6.5 CVEs excluded via positive tu_not_compiled proof (x509_crt.c / ssl_tls.c / psa_crypto_ffdh.c absent)
    for cve in ("CVE-2026-25833", "CVE-2026-25834", "CVE-2026-34875", "CVE-2026-34877"):
        assert cve in by_id, f"Expected {cve} matched on Mbed TLS 3.6.5"
        assert by_id[cve].status == "not_affected"
        assert by_id[cve].justification == "vulnerable_code_not_present"
        assert by_id[cve].proof_kind == "tu_not_compiled"

    # MCUboot 2.4.0 inline header CVE (CVE-2026-16670) MUST stay under_investigation!
    assert "CVE-2026-16670" in by_id
    assert by_id["CVE-2026-16670"].status == "under_investigation"
    assert by_id["CVE-2026-16670"].proof_kind == "unverified_symbol_absence"

    # MCUboot 2.4.0 linked symbol CVEs (tlv.c / loader.c) stay under_investigation
    assert by_id["CVE-2026-127915"].status == "under_investigation"
    assert by_id["CVE-2026-127915"].proof_kind == "symbol_linked"
    assert by_id["CVE-2026-128092"].status == "under_investigation"
    assert by_id["CVE-2026-128092"].proof_kind == "symbol_linked"

    # CVE-2026-16663 (boot_serial_encryption.c) excluded because MCUBOOT_SERIAL_RECOVERY is off / TU absent
    assert by_id["CVE-2026-16663"].status == "not_affected"
    assert by_id["CVE-2026-16663"].proof_kind in ("config_macro_disabled", "tu_not_compiled")

    vex = generate_openvex(scan)
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == len(scan.vex_findings)


def test_openvex_can_sniffer_app_triages_lwip_via_config_guard() -> None:
    art = ARTIFACTS / "stm32h7-can-sniffer"
    repo = REPOS / "stm32h7-can-sniffer"
    cfg = ProjectConfig(
        product_name="can-sniffer-app",
        product_version="1.0.0",
        manufacturer_name="Test GmbH",
        manufacturer_email="sec@test.example",
    )
    scan = run_scan(
        elf_path=art / "SPI_FullDuplex_ComDMA_CM7_app.elf",
        bin_paths=[art / "SPI_FullDuplex_ComDMA_CM7_app-signed.bin"],
        map_path=art / "SPI_FullDuplex_ComDMA_CM7_app.map",
        compile_db_path=art / "compile_commands.json",
        source_dir=repo,
        config=cfg,
    )
    by_id = {v.cve_id: v for v in scan.vex_findings}
    assert "CVE-2020-22284" in by_id
    assert by_id["CVE-2020-22284"].status == "not_affected"
    assert by_id["CVE-2020-22284"].justification == "vulnerable_code_not_present"
    assert by_id["CVE-2020-22284"].proof_kind == "config_macro_disabled"
