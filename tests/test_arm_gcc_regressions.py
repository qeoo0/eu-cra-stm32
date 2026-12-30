"""Self-contained real ARM Cortex-M GCC regression tests (runs in CI with zero external testbed).

Directly reproduces and locks down all 4 real-world bugs discovered in v0.4.0:
  - Bug A: Same-family HAL 12x false positive when HAL_Init/HAL_InitTick/HAL_Delay are linked
  - Bug B: Missed lwIP component & silent disappearance of CVSS 9.8 CVE-2026-87121 / CVE-2026-8836
  - Bug C: Aggressive standalone-header heuristic and partial -g3 .debug_macro absence false exclusions
  - Bug D: Default RFC 7638 Ed25519 keyId thumbprint + real compiled -g2 / --gc-sections / stripped ELF tests
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from cra_stm32.advisories import Advisory
from cra_stm32.analyzer import (
    DetectedComponent,
    _evaluate_advisories_internal,
    run_scan,
)
from cra_stm32.config import ProjectConfig
from cra_stm32.parsers import parse_compile_db, parse_elf, parse_map
from cra_stm32.parsers.source_scanner import ConfigSecurityFindings
from cra_stm32.sbom import generate_cyclonedx_16
from cra_stm32.signing import (
    compute_jwk_thumbprint,
    generate_ed25519_keypair,
    sign_sbom_dict,
    verify_sbom_dict,
)

HAS_ARM_GCC = shutil.which("arm-none-eabi-gcc") is not None


def _compile_arm_elf(
    tmp_path: Path,
    sources: dict[str, str],
    extra_cflags: list[str] | None = None,
    name: str = "fw",
) -> tuple[Path, Path, Path]:
    """Compile tiny freestanding ARM Cortex-M4 C sources into (.elf, .bin, .map)."""
    src_paths: list[Path] = []
    for rel, code in sources.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code, encoding="utf-8")
        src_paths.append(p)

    elf_path = tmp_path / f"{name}.elf"
    bin_path = tmp_path / f"{name}.bin"
    map_path = tmp_path / f"{name}.map"
    ld_path = tmp_path / f"{name}.ld"
    ld_path.write_text(
        """\
ENTRY(Reset_Handler)
MEMORY {
  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K
  RAM   (rw) : ORIGIN = 0x20000000, LENGTH = 64K
}
SECTIONS {
  .text : { *(.text*) *(.rodata*) } > FLASH
  .data : { *(.data*) } > RAM
  .bss  : { *(.bss*) *(COMMON) } > RAM
}
""",
        encoding="utf-8",
    )

    obj_paths: list[Path] = []
    for sp in src_paths:
        obj = sp.with_suffix(".o")
        cmd = [
            "arm-none-eabi-gcc",
            "-mcpu=cortex-m4",
            "-mthumb",
            "-ffreestanding",
            "-nostdlib",
            "-ffunction-sections",
            "-fdata-sections",
            *(extra_cflags or []),
            "-c",
            str(sp),
            "-o",
            str(obj),
        ]
        subprocess.run(cmd, check=True)
        obj_paths.append(obj)

    link_cmd = [
        "arm-none-eabi-gcc",
        "-mcpu=cortex-m4",
        "-mthumb",
        "-nostdlib",
        "-Wl,--gc-sections",
        f"-Wl,-Map={map_path}",
        f"-T{ld_path}",
        *[str(o) for o in obj_paths],
        "-o",
        str(elf_path),
    ]
    subprocess.run(link_cmd, check=True)
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", str(elf_path), str(bin_path)],
        check=True,
    )
    return elf_path, bin_path, map_path


@pytest.mark.skipif(not HAS_ARM_GCC, reason="arm-none-eabi-gcc not installed")
def test_bug_a_hal_family_never_fans_out_to_12_families(tmp_path: Path) -> None:
    """When only HAL_Init/HAL_InitTick/HAL_Delay exist with NO family hint, emit AT MOST 1 generic HAL."""
    elf, bins, _ = _compile_arm_elf(
        tmp_path,
        {
            "main.c": """\
int HAL_Init(void) { return 0; }
int HAL_InitTick(int p) { return p; }
void HAL_Delay(unsigned int ms) { (void)ms; }
void Reset_Handler(void) { HAL_Init(); HAL_InitTick(1); HAL_Delay(10); for(;;){} }
""",
        },
        extra_cflags=["-g0"],
        name="generic_hal",
    )
    # Intentionally omit --map, --ioc, --compile-db, and -g3!
    scan = run_scan(elf_path=elf, bin_paths=[bins])
    hal_ids = [c.id for c in scan.components if c.id.startswith("stm32_hal_")]
    assert hal_ids == ["stm32_hal_generic"], f"Expected single stm32_hal_generic, got {hal_ids}"

    # Now compile with stm32f4xx_hal.c object path in .map (still no -g3 / no .ioc / no compile_db)
    sub = tmp_path / "f4"
    elf2, bin2, map2 = _compile_arm_elf(
        sub,
        {
            "Drivers/STM32F4xx_HAL_Driver/Src/stm32f4xx_hal.c": """\
int HAL_Init(void) { return 0; }
int HAL_InitTick(int p) { return p; }
void HAL_Delay(unsigned int ms) { (void)ms; }
""",
            "Core/Src/main.c": """\
extern int HAL_Init(void);
void Reset_Handler(void) { HAL_Init(); for(;;){} }
""",
        },
        extra_cflags=["-g2"],
        name="f4_hal",
    )
    scan2 = run_scan(elf_path=elf2, bin_paths=[bin2], map_path=map2)
    hal_ids2 = [c.id for c in scan2.components if c.id.startswith("stm32_hal_")]
    assert hal_ids2 == ["stm32_hal_f4"], f"Expected strictly stm32_hal_f4, got {hal_ids2}"


@pytest.mark.skipif(not HAS_ARM_GCC, reason="arm-none-eabi-gcc not installed")
def test_bug_b_lwip_mqtt_snmp_without_lwip_init_detects_component_and_cves(tmp_path: Path) -> None:
    """Linking mqtt_parse_incoming / snmp_parse_inbound_frame WITHOUT lwip_init must still surface lwIP & CVEs."""
    elf, bins, mp = _compile_arm_elf(
        tmp_path,
        {
            "main.c": """\
int mqtt_parse_incoming(int x) { return x + 1; }
int mqtt_client_connect(int x) { return x + 2; }
int snmp_parse_inbound_frame(int x) { return x + 3; }
void Reset_Handler(void) {
  volatile int r = mqtt_parse_incoming(1) + mqtt_client_connect(2) + snmp_parse_inbound_frame(3);
  (void)r;
  for(;;){}
}
""",
        },
        extra_cflags=["-g0"],
        name="lwip_mqtt_snmp",
    )
    scan = run_scan(elf_path=elf, bin_paths=[bins], map_path=mp)
    comp_ids = {c.id for c in scan.components}
    assert "lwip" in comp_ids, "lwIP must be detected from MQTT/SNMP symbols even without lwip_init"

    by_id = {v.cve_id: v for v in scan.vex_findings}
    assert "CVE-2026-87121" in by_id, "CVSS 9.8 MQTT CVE-2026-87121 must NOT silently disappear"
    assert "CVE-2026-8836" in by_id, "CVSS 9.3 SNMP CVE-2026-8836 must NOT silently disappear"
    assert by_id["CVE-2026-87121"].status == "under_investigation"
    assert by_id["CVE-2026-8836"].status == "under_investigation"
    assert by_id["CVE-2026-87121"].proof_kind == "unknown_version_symbol_linked"


def test_bug_b_orphan_symbol_sweep_even_if_component_omitted(tmp_path: Path) -> None:
    """Even if components=[] is passed directly, linked vulnerable symbols must fire under_investigation."""
    from cra_stm32.parsers import ElfInfo

    elf = ElfInfo(
        path=tmp_path / "orphan.elf",
        size_bytes=512,
        sha256="0" * 64,
        sha512="1" * 128,
        has_symtab=True,
        is_stripped=False,
        defined_symbols={"mqtt_parse_incoming": ("08000100", "T")},
    )
    findings = _evaluate_advisories_internal(components=[], elf=elf, map_info=None)
    by_id = {f.cve_id: f for f in findings}
    assert "CVE-2026-87121" in by_id
    assert by_id["CVE-2026-87121"].status == "under_investigation"
    assert by_id["CVE-2026-87121"].proof_kind == "orphan_symbol_linked"


def test_bug_c_no_standalone_header_heuristic_and_cmd_define_override(tmp_path: Path) -> None:
    """Missing macro in standalone header or -g3 only on main.c must NOT yield false not_affected."""
    from cra_stm32.parsers import ElfInfo

    # Case 1: standalone lwipopts.h omits LWIP_DNS, no explicit #define LWIP_DNS 0
    sec = ConfigSecurityFindings(
        active_defines={"lwip": {"NO_SYS": "1"}},
        explicit_undefs={},
        standalone_headers={"lwip"},  # intentionally set to verify it is IGNORED
    )
    # Case 2: main.c was compiled -g3 (has_debug_macro=True), but lwip has NO entry in dwarf_versions
    elf = ElfInfo(
        path=tmp_path / "partial_g3.elf",
        size_bytes=1024,
        sha256="a" * 64,
        sha512="b" * 128,
        has_symtab=True,
        is_stripped=False,
        has_debug_macro=True,
        dwarf_versions={"stm32_hal_f4": "1.28.0"},  # NOT lwip!
        defined_symbols={"lwip_init": ("08000100", "T")},
    )
    comp = DetectedComponent(
        id="lwip",
        name="lwIP",
        version="2.1.2",
        version_raw="2.1.2",
        provenance="compile-db-header",
        evidence="lwip/init.h",
        supplier_name="lwIP Project",
        supplier_url="https://savannah.nongnu.org/projects/lwip/",
        license_spdx="BSD-3-Clause",
    )
    adv_dns = Advisory(
        id="CVE-2026-133944",
        component="lwip",
        affected_range="<= 2.2.1",
        fixed_version="2.2.2-dev",
        severity="MEDIUM",
        cvss=6.5,
        module="DNS",
        summary="DNS OOB read",
        symbols=("dns_compare_name", "dns_recv"),
        references=("https://www.cve.org/CVERecord?id=CVE-2026-133944",),
        source_files=("dns.c",),
        config_guards=({"header": "lwipopts.h", "macro": "LWIP_DNS", "disabled_when": "undefined_or_zero"},),
        may_inline=False,
    )
    findings = _evaluate_advisories_internal([comp], elf, None, advisories=[adv_dns], sec=sec)
    assert findings[0].status == "under_investigation", "Standalone header + partial -g3 must NOT auto-exclude!"

    # Case 3: explicit #define LWIP_DNS 0 in header, BUT compiler passes -DLWIP_DNS=1 -> MUST stay under_investigation
    sec_zero = ConfigSecurityFindings(active_defines={"lwip": {"LWIP_DNS": "0"}})
    cdb_path = tmp_path / "compile_commands.json"
    cdb_path.write_text(
        json.dumps([{"directory": str(tmp_path), "command": "gcc -DLWIP_DNS=1 -c dns.c", "file": "dns.c"}]),
        encoding="utf-8",
    )
    cdb = parse_compile_db(cdb_path)
    findings2 = _evaluate_advisories_internal([comp], elf, None, advisories=[adv_dns], sec=sec_zero, compile_db=cdb)
    assert findings2[0].status == "under_investigation", "Compiler -DLWIP_DNS=1 must override header #define LWIP_DNS 0!"


@pytest.mark.skipif(not HAS_ARM_GCC, reason="arm-none-eabi-gcc not installed")
def test_bug_d_real_arm_gc_sections_and_stripped_elf_and_auto_keyid(tmp_path: Path) -> None:
    """Real ARM GCC build verifying --gc-sections discard proof, stripped ELF guard, and RFC 7638 keyId."""
    elf, bins, mp = _compile_arm_elf(
        tmp_path,
        {
            "lwip/src/core/ipv6/icmp6.c": """\
int icmp6_send_response_with_addrs_and_netif(int x) { return x * 2; }
""",
            "lwip/src/core/init.c": """\
int lwip_init(void) { return 42; }
""",
            "main.c": """\
extern int lwip_init(void);
void Reset_Handler(void) { lwip_init(); for(;;){} }
""",
        },
        extra_cflags=["-g2"],
        name="real_gc",
    )
    # 1. Verify linker actually discarded icmp6_send_response_with_addrs_and_netif
    map_info = parse_map(mp)
    assert "icmp6_send_response_with_addrs_and_netif" in map_info.discarded_symbols

    # 2. Scan with stripped ELF must refuse by default, and degrade cleanly with --allow-stripped
    stripped = tmp_path / "real_gc_stripped.elf"
    subprocess.run(["arm-none-eabi-strip", "--strip-all", str(elf), "-o", str(stripped)], check=True)
    assert parse_elf(stripped).is_stripped is True
    with pytest.raises(ValueError, match="stripped"):
        run_scan(elf_path=stripped)

    degraded = run_scan(elf_path=stripped, bin_paths=[bins], map_path=mp, allow_stripped=True)
    assert degraded.degraded_stripped is True
    assert all(v.status != "not_affected" for v in degraded.vex_findings)
    assert generate_cyclonedx_16(degraded)["compositions"][0]["aggregate"] == "incomplete"

    # 3. Auto-generated RFC 7638 Ed25519 keyId (never "unspecified")
    priv = tmp_path / "k.priv.pem"
    pub = tmp_path / "k.pub.pem"
    generate_ed25519_keypair(priv, pub)
    sbom = generate_cyclonedx_16(degraded)
    signed = sign_sbom_dict(sbom, priv)  # NO explicit key_id passed!
    assert signed["signature"]["keyId"].startswith("ed25519:")
    ok, detail = verify_sbom_dict(signed, public_key_path=pub)
    assert ok is True
    assert "unspecified" not in detail
    assert "ed25519:" in detail
