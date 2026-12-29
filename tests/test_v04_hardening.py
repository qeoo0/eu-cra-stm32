"""v0.4.0 hardening tests: stripped ELF guard, -g2 DWARF CU resolution,
conservative VEX policy, vex_overrides, Keil/IAR map parsers, and rulebook v2.0.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from cra_stm32.advisories import Advisory, load_advisories
from cra_stm32.analyzer import DetectedComponent, _evaluate_advisories_internal, run_scan
from cra_stm32.config import ProjectConfig, load_config
from cra_stm32.parsers import ElfInfo, parse_elf, parse_map
from cra_stm32.sbom import generate_cyclonedx_16

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = REPO_ROOT / "testbed" / "artifacts"
REPOS = REPO_ROOT / "testbed" / "repos"


def test_rulebook_v2_integrity_and_no_removed_ids() -> None:
    raw_path = REPO_ROOT / "src" / "cra_stm32" / "data" / "stm32_cves.json"
    raw_text = raw_path.read_text(encoding="utf-8")
    assert "CVE-2026-49300" not in raw_text
    assert "CVE-2026-50580" not in raw_text

    doc = json.loads(raw_text)
    assert doc["schema_version"] == "2.0"
    advs = load_advisories()
    assert len(advs) >= 35
    comps = {a.component for a in advs}
    assert comps == {"freertos", "lwip", "mbedtls", "mcuboot"}
    ids = [a.id for a in advs]
    assert len(ids) == len(set(ids)), "Duplicate CVE IDs detected"
    for a in advs:
        assert a.cvss is not None and 0.0 < a.cvss <= 10.0
        assert len(a.references) >= 1


def test_parse_keil_armlink_map_armcc5_and_armclang6(tmp_path: Path) -> None:
    map_file = tmp_path / "keil_fw.map"
    map_file.write_text(
        "\n".join(
            [
                "ARM Linker, 5.06 update 7 (build 960)",
                "Removing Unused input sections from the image.",
                "    Removing icmp6.o(i.icmp6_send_response_with_addrs_and_netif), (44 bytes).",
                "    Removing mbedtls_x509.o(.text.mbedtls_x509_crt_parse.isra.0), (128 bytes).",
                "    Removing app.o(.text.unused_helper), (16 bytes).",
                "3 unused section(s) (total 188 bytes) removed from the image.",
                "",
                "Image Symbol Table",
                "    Global Symbols",
                "    Symbol Name              Value     Ov Type        Size  Object(Section)",
                "    HAL_Init                 0x08000101   Thumb Code    40  stm32h7xx_hal.o(i.HAL_Init)",
                "    vTaskStartScheduler      0x08001201   Thumb Code    96  freertos.a(tasks.o)",
                "    lwip_init                0x08002301   Thumb Code    64  init.o(.text.lwip_init)",
                "",
                "Memory Map of the image",
                "    0x08000100   0x08000100   0x00000028   Code   RO   12   i.HAL_Init   stm32h7xx_hal.o",
                "Image component sizes",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    info = parse_map(map_file)
    assert info.toolchain == "keil-armlink"
    assert info.discarded_total == 3
    assert info.discarded_text_count == 3
    assert "icmp6_send_response_with_addrs_and_netif" in info.discarded_symbols
    assert info.discarded_symbols["icmp6_send_response_with_addrs_and_netif"].size_bytes == 44
    assert "mbedtls_x509_crt_parse" in info.discarded_symbols
    assert info.discarded_symbols["mbedtls_x509_crt_parse"].size_bytes == 128
    assert info.global_symbols["HAL_Init"] == "0x08000101"
    assert info.global_symbols["vTaskStartScheduler"] == "0x08001201"
    assert info.global_symbols["lwip_init"] == "0x08002301"
    assert info.archive_members == {"freertos.a": 1}


def test_parse_iar_ilinkarm_map_with_quote_addresses(tmp_path: Path) -> None:
    map_file = tmp_path / "iar_fw.map"
    map_file.write_text(
        "\n".join(
            [
                "IAR ELF Linker V9.50.1.380/W64 for ARM",
                "",
                "*** MODULE SUMMARY",
                "    main.o                  120",
                "    lwip.a: [2]",
                "    tcp.o                   450",
                "    init.o                  100",
                "stm32h7xx_hal.o             300",
                "",
                "*** ENTRY LIST",
                "HAL_Init                 0x0800'0241   0x24  Code  Gb  stm32h7xx_hal.o [1]",
                "lwip_init                0x0800'1001   0x40  Code  Gb  init.o [2]",
                "vTaskStartScheduler      0x0800'2001   0x60  Code  Gb  tasks.o [3]",
                "*** END",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    info = parse_map(map_file)
    assert info.toolchain == "iar-ilinkarm"
    assert info.discarded_total == 0
    assert info.global_symbols["HAL_Init"] == "0x08000241"
    assert info.global_symbols["lwip_init"] == "0x08001001"
    assert info.global_symbols["vTaskStartScheduler"] == "0x08002001"
    assert info.archive_members["lwip.a"] == 2
    assert "stm32h7xx_hal.o" in info.linked_object_paths


def test_conservative_vex_bare_absence_and_human_override(tmp_path: Path) -> None:
    elf = ElfInfo(
        path=tmp_path / "synth.elf",
        size_bytes=1024,
        sha256="a" * 64,
        sha512="b" * 128,
        has_symtab=True,
        is_stripped=False,
        has_debug_info=False,
        has_debug_macro=False,
        has_lto=False,
        defined_symbols={"lwip_init": ("08000100", "T")},
    )
    comp = DetectedComponent(
        id="lwip",
        name="lwIP",
        version="2.1.2",
        version_raw="2.1.2",
        provenance="source-fallback",
        evidence="init.h",
        supplier_name="lwIP Project",
        supplier_url="https://savannah.nongnu.org/projects/lwip/",
        license_spdx="BSD-3-Clause",
    )
    adv_bare = Advisory(
        id="CVE-2099-0001",
        component="lwip",
        affected_range="<= 2.1.2",
        fixed_version="2.1.3",
        severity="HIGH",
        cvss=7.5,
        module="test",
        summary="Synthetic CVE without map discard, config guard, or CU list.",
        symbols=("some_missing_fn",),
        references=("https://example.invalid/cve",),
        source_files=("missing.c",),
        config_guards=(),
        may_inline=False,
    )
    adv_inline = Advisory(
        id="CVE-2099-0002",
        component="lwip",
        affected_range="<= 2.1.2",
        fixed_version="2.1.3",
        severity="MEDIUM",
        cvss=5.0,
        module="inline.h",
        summary="Synthetic inline header CVE.",
        symbols=("inline_helper",),
        references=("https://example.invalid/inline",),
        source_files=(),
        config_guards=(),
        may_inline=True,
    )

    # Without positive proof, bare symbol absence MUST stay under_investigation!
    findings = _evaluate_advisories_internal([comp], elf, None, advisories=[adv_bare, adv_inline])
    by_id = {f.cve_id: f for f in findings}
    assert by_id["CVE-2099-0001"].status == "under_investigation"
    assert by_id["CVE-2099-0001"].justification is None
    assert by_id["CVE-2099-0001"].proof_kind == "unverified_symbol_absence"
    assert by_id["CVE-2099-0002"].status == "under_investigation"

    # Human override in config MUST take precedence
    cfg_path = tmp_path / "cra.yaml"
    cfg_path.write_text(
        """\
product_name: test-fw
product_version: 1.0.0
vex_overrides:
  cve-2099-0001:
    status: not_affected
    justification: vulnerable_code_not_present
    impact_statement: "Confirmed excluded in release build."
    reviewed_by: "alice@example.com"
    reviewed_at: "2026-12-29"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    ov_findings = _evaluate_advisories_internal(
        [comp], elf, None, advisories=[adv_bare, adv_inline], config=cfg
    )
    ov_by = {f.cve_id: f for f in ov_findings}
    assert ov_by["CVE-2099-0001"].status == "not_affected"
    assert ov_by["CVE-2099-0001"].proof_kind == "human_override"
    assert "alice@example.com" in ov_by["CVE-2099-0001"].impact_statement
    assert ov_by["CVE-2099-0002"].status == "under_investigation"


def test_vex_overrides_validation_rejects_missing_justification(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text(
        """\
vex_overrides:
  CVE-2020-22284:
    status: not_affected
    impact_statement: "Missing justification field."
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="requires justification"):
        load_config(bad_cfg)


def test_de_fluffed_annex_i_checks(tmp_path: Path) -> None:
    elf = ElfInfo(
        path=tmp_path / "fw.elf",
        size_bytes=1024,
        sha256="a" * 64,
        sha512="b" * 128,
        has_symtab=True,
        is_stripped=False,
        defined_symbols={},
    )
    from cra_stm32.analyzer import _evaluate_checks
    from cra_stm32.parsers.source_scanner import ConfigSecurityFindings

    cfg = ProjectConfig(has_factory_reset=True, has_cvd_policy=True)
    checks = _evaluate_checks(cfg, elf, [], None, None, None, ConfigSecurityFindings(), [], [], source_dir=tmp_path)
    by_ref = {c.ref: c for c in checks}
    # YAML booleans alone must NOT emit PASS!
    assert by_ref["Annex I, Part I(2)(b)"].status == "MANUAL"
    assert by_ref["Annex I, Part II(5)"].status == "MANUAL"

    # Once SECURITY.md exists on disk, Part II(5) becomes PASS
    (tmp_path / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    checks2 = _evaluate_checks(cfg, elf, [], None, None, None, ConfigSecurityFindings(), [], [], source_dir=tmp_path)
    by_ref2 = {c.ref: c for c in checks2}
    assert by_ref2["Annex I, Part II(5)"].status == "PASS"


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.elf").exists(),
    reason="local compiled testbed artifact not present",
)
def test_stripped_elf_rejected_and_allow_stripped_degrades(tmp_path: Path) -> None:
    src_elf = ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.elf"
    stripped_elf = tmp_path / "stripped.elf"
    subprocess.run(
        ["arm-none-eabi-strip", "--strip-all", str(src_elf), "-o", str(stripped_elf)],
        check=True,
    )
    parsed = parse_elf(stripped_elf)
    assert parsed.is_stripped is True

    # Default run_scan MUST refuse stripped ELF
    with pytest.raises(ValueError, match="stripped"):
        run_scan(elf_path=stripped_elf)

    # CLI exits non-zero cleanly
    cli_fail = subprocess.run(
        ["cra-stm32", "scan", "--elf", str(stripped_elf), "--out-dir", str(tmp_path / "out1")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert cli_fail.returncode != 0
    assert "stripped" in (cli_fail.stdout + cli_fail.stderr).lower()

    # --allow-stripped degrades honestly: aggregate=incomplete, zero auto not_affected
    scan = run_scan(
        elf_path=stripped_elf,
        map_path=ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.map",
        source_dir=REPOS / "stm32h7-can-sniffer",
        config=ProjectConfig(product_name="stripped-test", product_version="1.0.0", manufacturer_email="a@b.example"),
        allow_stripped=True,
    )
    assert scan.degraded_stripped is True
    assert all(v.status != "not_affected" for v in scan.vex_findings)
    sbom = generate_cyclonedx_16(scan)
    assert sbom["compositions"][0]["aggregate"] == "incomplete"


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.elf").exists(),
    reason="local compiled testbed artifact not present",
)
def test_g2_elf_without_debug_macro_or_compile_db_resolves_via_dwarf_cu(tmp_path: Path) -> None:
    src_elf = ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.elf"
    g2_elf = tmp_path / "app_g2.elf"
    subprocess.run(
        ["arm-none-eabi-objcopy", "--remove-section=.debug_macro", str(src_elf), str(g2_elf)],
        check=True,
    )
    parsed = parse_elf(g2_elf)
    assert parsed.has_debug_info is True
    assert parsed.has_debug_macro is False
    assert len(parsed.dwarf_compile_units) > 50

    scan = run_scan(
        elf_path=g2_elf,
        bin_paths=[ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.bin"],
        map_path=ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_app.map",
        source_dir=REPOS / "stm32h7-can-sniffer",
        config=ProjectConfig(product_name="g2-test", product_version="1.0.0", manufacturer_email="a@b.example"),
    )
    vers = {c.id: c.version for c in scan.components}
    provs = {c.id: c.provenance for c in scan.components}
    # lwIP core CUs carry -g2 .debug_info, resolving accurately without -g3 or compile_commands.json
    assert vers["lwip"] == "2.1.2"
    assert provs["lwip"] == "dwarf-cu-header"
    # Note: FreeRTOS static lib in this testbed repo was built with -O3 -DNDEBUG (no -g),
    # so without compile_commands.json its TU list is incomplete in DWARF.
    assert provs["freertos"] == "source-fallback"

    # Without -g3, tu_not_compiled via .debug_info DW_TAG_compile_unit proves CVE-2026-87121 (lwIP mqtt.c) not_affected
    by_id = {v.cve_id: v for v in scan.vex_findings}
    assert by_id["CVE-2026-87121"].status == "not_affected"
    assert by_id["CVE-2026-87121"].proof_kind == "tu_not_compiled"

    # --no-auto-not-affected forces all CVEs to under_investigation
    scan_no_auto = run_scan(
        elf_path=g2_elf,
        source_dir=REPOS / "stm32h7-can-sniffer",
        no_auto_not_affected=True,
    )
    assert all(v.status == "under_investigation" for v in scan_no_auto.vex_findings)
