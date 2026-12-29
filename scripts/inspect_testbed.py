#!/usr/bin/env python3
"""Automated ground-truth extractor for the EU CRA STM32 firmware testbed.

Inspects built firmware artifacts (.elf, .bin, .map, .ioc) under
testbed/artifacts/<target>/ alongside their source repositories under
testbed/repos/<repo>/ to extract:
  - SHA-512 (BSI TR-03183-2 required) and SHA-256 hashes + file sizes
  - Compiler version string from ELF .comment section
  - STM32CubeMX .ioc metadata (MCU DeviceId, FirmwarePackage, middlewares)
  - Upstream component version macros from C headers
  - Linked middleware symbol presence via arm-none-eabi-nm
  - GNU ld .map Discarded input sections counts (total & per middleware)
  - DWARF macro availability check (for -g3 builds)

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "testbed" / "artifacts"
REPOS_DIR = REPO_ROOT / "testbed" / "repos"
OUT_JSON = ARTIFACTS_DIR / "testbed_ground_truth.json"

TARGETS = [
    {
        "id": "stm32h5-zenoh-lwip",
        "repo_dir": "stm32h5-zenoh-lwip",
        "source_subpath": "firmware",
        "description": "STM32H563ZI — CubeMX .ioc + FreeRTOS + ST stm32-mw-lwip + Zenoh-Pico + jsmn",
    },
    {
        "id": "stm32h7-flexptp",
        "repo_dir": "stm32h7-flexptp",
        "source_subpath": ".",
        "description": "STM32H743ZI — STM32H7 HAL + FreeRTOS + CMSIS-RTOS2 + upstream lwIP + flexPTP",
    },
    {
        "id": "stm32f4-mongoose-minimal",
        "repo_dir": "mongoose",
        "source_subpath": "tutorials/stm32/nucleo-f429zi/minimal",
        "description": "STM32F429ZI — Makefile (-g3) + CMSIS_5 + cmsis_device_f4 + vendored Mongoose",
    },
    {
        "id": "stm32h7-can-sniffer",
        "repo_dir": "stm32h7-can-sniffer",
        "source_subpath": ".",
        "description": "STM32H745ZI — CubeH7 + FreeRTOS-LTS + lwIP + mbedTLS + coreJSON + MCUboot signed image",
    },
]

SYMBOL_PROBES = {
    "stm32_hal": ("HAL_Init", "HAL_InitTick", "HAL_Delay"),
    "freertos": ("vTaskStartScheduler", "xTaskCreate", "xTaskCreateStatic", "vTaskDelay"),
    "cmsis_rtos2": ("osKernelStart", "osKernelInitialize", "osThreadNew"),
    "lwip": ("lwip_init", "tcp_input", "netif_add", "tcpip_init", "dhcp_start"),
    "mbedtls": ("mbedtls_ssl_init", "mbedtls_ssl_handshake", "mbedtls_sha256_init", "mbedtls_aes_init", "mbedtls_pk_verify"),
    "mongoose": ("mg_mgr_init", "mg_mgr_poll", "mg_http_listen"),
    "mcuboot": ("boot_go", "bootutil_verify_image", "boot_open"),
    "zenoh_pico": ("z_open", "zp_start_read_task", "z_config_default"),
}

MAP_MIDDLEWARE_PATTERNS = {
    "freertos": re.compile(r"freertos|tasks\.c?\.o|queue\.c?\.o|list\.c?\.o|timers\.c?\.o|event_groups", re.I),
    "lwip": re.compile(r"lwip", re.I),
    "mbedtls": re.compile(r"mbedtls", re.I),
    "mongoose": re.compile(r"mongoose|\.mg_", re.I),
    "stm32_hal": re.compile(r"stm32[a-z0-9]+xx_hal|stm32_hal", re.I),
    "mcuboot": re.compile(r"mcuboot|bootutil", re.I),
    "zenoh_pico": re.compile(r"zenoh", re.I),
}


def run_cmd(args: list[str]) -> str:
    try:
        res = subprocess.run(args, check=False, capture_output=True, text=True, timeout=30)
        return res.stdout
    except Exception as exc:
        return f"<error: {exc}>"


def hash_file(path: Path) -> dict[str, Any]:
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h256.update(chunk)
            h512.update(chunk)
            size += len(chunk)
    return {
        "file": path.name,
        "size_bytes": size,
        "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(),
    }


def extract_git_commit(repo_path: Path) -> str | None:
    if not (repo_path / ".git").exists():
        return None
    out = run_cmd(["git", "-C", str(repo_path), "rev-parse", "--short=12", "HEAD"]).strip()
    return out if out and not out.startswith("<error") else None


def extract_compiler_comment(elf_path: Path) -> list[str]:
    out = run_cmd(["arm-none-eabi-readelf", "-p", ".comment", str(elf_path)])
    comments = []
    for line in out.splitlines():
        m = re.search(r"\]\s+(.+)$", line)
        if m:
            comments.append(m.group(1).strip())
    return comments


def extract_nm_probes(elf_path: Path) -> dict[str, Any]:
    out = run_cmd(["arm-none-eabi-nm", "--defined-only", str(elf_path)])
    defined_syms: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            defined_syms.add(parts[2])
    found: dict[str, list[str]] = {}
    for family, syms in SYMBOL_PROBES.items():
        hits = [s for s in syms if s in defined_syms]
        if family == "mbedtls" and not hits:
            hits = sorted(s for s in defined_syms if s.startswith("mbedtls_"))[:5]
        if hits:
            found[family] = hits
    return {
        "total_defined_symbols": len(defined_syms),
        "linked_families": found,
    }


def check_dwarf_macros(elf_path: Path) -> dict[str, Any]:
    sections = run_cmd(["arm-none-eabi-readelf", "-S", "-W", str(elf_path)])
    has_debug_macro = bool(re.search(r"\.debug_macro|\.debug_macinfo", sections))
    has_debug_str = ".debug_str" in sections
    return {
        "has_debug_macro_section": has_debug_macro,
        "has_debug_str_section": has_debug_str,
    }


def parse_map_file(map_path: Path) -> dict[str, Any]:
    text = map_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    # Archive members included
    archive_counts: dict[str, int] = {}
    in_archive = False
    for line in lines:
        if line.startswith("Archive member included"):
            in_archive = True
            continue
        if in_archive and (
            line.startswith("Allocating common")
            or line.startswith("Discarded input sections")
            or line.startswith("Memory Configuration")
        ):
            in_archive = False
            continue
        if in_archive:
            m = re.search(r"([A-Za-z0-9_.+-]+\.a)\(", line)
            if m:
                arch = m.group(1)
                archive_counts[arch] = archive_counts.get(arch, 0) + 1

    # Discarded input sections
    in_discarded = False
    discarded_total = 0
    discarded_text_funcs = 0
    discarded_by_mw: dict[str, int] = {}
    sample_discarded_funcs: list[dict[str, str]] = []
    pending_section: str | None = None

    for line in lines:
        if line.startswith("Discarded input sections"):
            in_discarded = True
            continue
        if in_discarded and (
            line.startswith("Memory Configuration") or line.startswith("Linker script and memory map")
        ):
            break
        if not in_discarded:
            continue

        s = line.strip()
        if not s:
            continue
        # GNU ld emits either single-line: " .text.foo 0x0 0x10 path/file.o"
        # or wrapped two-line: " .text.foo\n  0x0 0x10 path/file.o"
        m_single = re.match(r"^(\S+)\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+(.+)$", s)
        if m_single:
            sec, obj = m_single.group(1), m_single.group(2)
            pending_section = None
        elif re.match(r"^0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+(.+)$", s) and pending_section:
            obj = re.match(r"^0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+(.+)$", s).group(1)
            sec = pending_section
            pending_section = None
        elif s.startswith("."):
            pending_section = s
            continue
        else:
            continue

        discarded_total += 1
        is_text = sec.startswith(".text.")
        if is_text:
            discarded_text_funcs += 1
        for mw, pat in MAP_MIDDLEWARE_PATTERNS.items():
            if pat.search(obj) or pat.search(sec):
                discarded_by_mw[mw] = discarded_by_mw.get(mw, 0) + 1
        if is_text and len(sample_discarded_funcs) < 12:
            if any(pat.search(obj) for mw, pat in MAP_MIDDLEWARE_PATTERNS.items() if mw in ("freertos", "lwip", "mbedtls", "mongoose", "mcuboot")):
                sample_discarded_funcs.append({"section": sec, "object": obj})

    return {
        "file": map_path.name,
        "archive_members_included": dict(sorted(archive_counts.items())),
        "discarded_sections_total": discarded_total,
        "discarded_text_functions": discarded_text_funcs,
        "discarded_by_middleware": dict(sorted(discarded_by_mw.items())),
        "sample_discarded_middleware_functions": sample_discarded_funcs,
    }


def parse_ioc(ioc_path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"file": ioc_path.name}
    middlewares = set()
    for line in ioc_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in ("ProjectManager.DeviceId", "ProjectManager.FirmwarePackage", "Mcu.Family", "Mcu.CPN"):
            info[k] = v
        if k.startswith(("FREERTOS.", "LWIP.", "MBEDTLS.", "FATFS.", "X-CUBE-")):
            middlewares.add(k.split(".", 1)[0])
        if k.startswith("Mcu.IP") and v in ("FREERTOS", "LWIP", "MBEDTLS", "FATFS", "ETH", "FDCAN1", "USB_DEVICE"):
            middlewares.add(v)
    if middlewares:
        info["enabled_ips_or_middlewares"] = sorted(middlewares)
    return info


def scan_header_versions(src_dir: Path) -> dict[str, list[dict[str, str]]]:
    """Scan targeted header filenames for upstream embedded library version macros."""
    found: dict[str, list[dict[str, str]]] = {}

    def record(key: str, val: str, path: Path) -> None:
        rel = str(path.relative_to(REPO_ROOT))
        bucket = found.setdefault(key, [])
        if not any(x["value"] == val and x["source"] == rel for x in bucket):
            bucket.append({"value": val, "source": rel})

    header_targets = {
        "task.h",
        "init.h",
        "version.h",
        "build_info.h",
        "mongoose.h",
        "build_config.h",
        "stm32f4xx_hal.c",
        "stm32h5xx_hal.c",
        "stm32h7xx_hal.c",
        "core_json.h",
        "config.h",
        "mcuboot_config.h",
    }

    for p in src_dir.rglob("*"):
        if not p.is_file() or p.name not in header_targets:
            continue
        # Skip build dirs and test suites
        if any(part in ("build", "_deps", "tests", "test", "unit_tests") for part in p.parts):
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue

        if p.name == "task.h":
            m = re.search(r'#define\s+tskKERNEL_VERSION_NUMBER\s+"([^"]+)"', txt)
            if m:
                record("freertos", m.group(1), p)
        elif p.name == "init.h" and "lwip" in str(p).lower():
            maj = re.search(r"#define\s+LWIP_VERSION_MAJOR\s+(\d+)", txt)
            mnr = re.search(r"#define\s+LWIP_VERSION_MINOR\s+(\d+)", txt)
            rev = re.search(r"#define\s+LWIP_VERSION_REVISION\s+(\d+)", txt)
            if maj and mnr and rev:
                record("lwip", f"{maj.group(1)}.{mnr.group(1)}.{rev.group(1)}", p)
        elif p.name in ("version.h", "build_info.h") and "mbedtls" in str(p).lower():
            m = re.search(r'#define\s+MBEDTLS_VERSION_STRING\s+"([^"]+)"', txt)
            if m:
                record("mbedtls", m.group(1), p)
        elif p.name == "mongoose.h":
            m = re.search(r'#define\s+MG_VERSION\s+"([^"]+)"', txt)
            if m:
                record("mongoose", m.group(1), p)
        elif p.name.endswith("_hal.c"):
            m = re.search(r"#define\s+__STM32\w+_HAL_VERSION_MAIN\s+\(?(0x[0-9a-fA-F]+|\d+)", txt)
            s1 = re.search(r"#define\s+__STM32\w+_HAL_VERSION_SUB1\s+\(?(0x[0-9a-fA-F]+|\d+)", txt)
            s2 = re.search(r"#define\s+__STM32\w+_HAL_VERSION_SUB2\s+\(?(0x[0-9a-fA-F]+|\d+)", txt)
            if m and s1 and s2:
                vals = [int(x.group(1), 0) for x in (m, s1, s2)]
                record("stm32_hal", f"{vals[0]}.{vals[1]}.{vals[2]}", p)
        elif p.name == "core_json.h":
            m = re.search(r'#define\s+JSON_VERSION\s+"([^"]+)"', txt)
            if m:
                record("coreJSON", m.group(1), p)

    # Also check FetchContent _deps inside repo if present (e.g. FreeRTOS-LTS)
    deps_dir = src_dir / "build"
    if deps_dir.exists():
        for task_h in deps_dir.rglob("task.h"):
            try:
                txt = task_h.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            m = re.search(r'#define\s+tskKERNEL_VERSION_NUMBER\s+"([^"]+)"', txt)
            if m:
                record("freertos_fetched", m.group(1), task_h)

    return dict(sorted(found.items()))


def inspect_target(spec: dict[str, str]) -> dict[str, Any]:
    art_dir = ARTIFACTS_DIR / spec["id"]
    repo_dir = REPOS_DIR / spec["repo_dir"]
    src_dir = repo_dir / spec["source_subpath"]

    if not art_dir.exists():
        return {"id": spec["id"], "status": "missing_artifacts", "description": spec["description"]}

    elfs = sorted(art_dir.glob("*.elf"))
    bins = sorted(art_dir.glob("*.bin"))
    maps = sorted(art_dir.glob("*.map"))
    iocs = sorted(art_dir.glob("*.ioc"))

    elf_reports = []
    for elf in elfs:
        elf_reports.append(
            {
                **hash_file(elf),
                "compiler_comment": extract_compiler_comment(elf),
                "nm": extract_nm_probes(elf),
                "dwarf": check_dwarf_macros(elf),
            }
        )

    bin_reports = [hash_file(b) for b in bins]
    map_reports = [parse_map_file(m) for m in maps]
    ioc_reports = [parse_ioc(i) for i in iocs]
    header_versions = scan_header_versions(repo_dir if spec["source_subpath"] == "." else src_dir)

    return {
        "id": spec["id"],
        "description": spec["description"],
        "status": "built" if elfs else "no_elf",
        "git_commit": extract_git_commit(repo_dir),
        "has_compile_commands": (art_dir / "compile_commands.json").exists(),
        "ioc": ioc_reports,
        "header_versions": header_versions,
        "elf_artifacts": elf_reports,
        "bin_artifacts": bin_reports,
        "map_analysis": map_reports,
    }


def main() -> int:
    results = [inspect_target(t) for t in TARGETS]
    payload = {
        "disclaimer": "Engineering readiness tool — not legal advice.",
        "targets": results,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== STM32 Firmware Testbed Ground-Truth Summary ===")
    print("Engineering readiness tool — not legal advice.\n")
    built_count = 0
    for r in results:
        if r["status"] == "built":
            built_count += 1
        print(f"Target: {r['id']} [{r['status']}] (commit: {r.get('git_commit')})")
        if r.get("ioc"):
            for i in r["ioc"]:
                print(f"  .ioc: {i['file']} | Device={i.get('ProjectManager.DeviceId')} | Package={i.get('ProjectManager.FirmwarePackage')}")
        if r.get("header_versions"):
            hv = {k: sorted({x['value'] for x in v}) for k, v in r["header_versions"].items()}
            print(f"  Header versions: {hv}")
        for e in r.get("elf_artifacts", []):
            print(f"  ELF: {e['file']} ({e['size_bytes']} B) | SHA-512={e['sha512'][:20]}...")
            print(f"    Compiler: {e['compiler_comment'][:1]}")
            print(f"    Linked families: {list(e['nm']['linked_families'].keys())} (total defined syms: {e['nm']['total_defined_symbols']})")
            print(f"    DWARF macro/-g3: {e['dwarf']['has_debug_macro_section']}")
        for b in r.get("bin_artifacts", []):
            print(f"  BIN: {b['file']} ({b['size_bytes']} B) | SHA-512={b['sha512'][:20]}...")
        for mp in r.get("map_analysis", []):
            print(f"  MAP: {mp['file']} | Discarded total={mp['discarded_sections_total']} (.text={mp['discarded_text_functions']}) | By MW={mp['discarded_by_middleware']}")
        print()

    print(f"Built targets: {built_count}/{len(TARGETS)}")
    print(f"Wrote ground truth JSON to {OUT_JSON}")
    return 0 if built_count >= 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
