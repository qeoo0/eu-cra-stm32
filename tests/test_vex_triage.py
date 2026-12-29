"""Tests for Article 14 symbol reachability triage and OpenVEX generation."""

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


def test_openvex_can_sniffer_boot_marks_mbedtls_cves_not_affected() -> None:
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
    for cve in ("CVE-2026-49300", "CVE-2026-50580", "CVE-2026-34877"):
        assert cve in by_id, f"Expected {cve} matched on Mbed TLS 3.6.5"
        assert by_id[cve].status == "not_affected"
        assert by_id[cve].justification == "vulnerable_code_not_present"

    vex = generate_openvex(scan)
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == len(scan.vex_findings)


def test_openvex_can_sniffer_app_triages_lwip_zepif_not_affected() -> None:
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
