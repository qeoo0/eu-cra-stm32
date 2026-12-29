"""ELF binary parser using GNU arm-none-eabi binutils (readelf, nm).

Streaming-filters DWARF macro sections so large -g3 ELFs use minimal RAM.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

TARGET_MACRO_NAMES = (
    "tskKERNEL_VERSION_NUMBER",
    "LWIP_VERSION_MAJOR",
    "LWIP_VERSION_MINOR",
    "LWIP_VERSION_REVISION",
    "LWIP_VERSION_RC",
    "MBEDTLS_VERSION_STRING",
    "MG_VERSION",
    "JSON_VERSION",
    "THREADX_MAJOR_VERSION",
    "THREADX_MINOR_VERSION",
    "THREADX_PATCH_VERSION",
    "NETXDUO_MAJOR_VERSION",
    "NETXDUO_MINOR_VERSION",
    "NETXDUO_PATCH_VERSION",
    "LFS_VERSION",
    "LIBWOLFSSL_VERSION_STRING",
    # Security / hardening macros
    "configCHECK_FOR_STACK_OVERFLOW",
    "configENABLE_MPU",
    "configASSERT",
    "LWIP_IPV6",
    "LWIP_DNS",
    "LWIP_SNMP",
    "LWIP_HTTPD",
    "LWIP_TELNET",
    "MBEDTLS_MD5_C",
    "MBEDTLS_SHA1_C",
    "MBEDTLS_DES_C",
    "MBEDTLS_ARC4_C",
    "MBEDTLS_SSL_PROTO_TLS1",
    "MBEDTLS_SSL_PROTO_TLS1_1",
)

HAL_MACRO_RE = re.compile(
    r"^__(STM32([A-Z]\d|W[BL])XX?)_HAL_VERSION_(MAIN|SUB1|SUB2)$", re.I
)
MACRO_LINE_RE = re.compile(
    r"DW_MACRO_define(?:_strp|_strx|_sup)?\s*-\s*lineno\s*:\s*\d+\s+macro\s*:\s*(\S+)\s*(.*)"
)


@dataclass
class ElfInfo:
    path: Path
    size_bytes: int
    sha256: str
    sha512: str
    compiler_comments: list[str] = field(default_factory=list)
    has_debug_info: bool = False
    has_debug_macro: bool = False
    has_debug_str: bool = False
    defined_symbols: dict[str, tuple[str, str]] = field(default_factory=dict)
    dwarf_macros: dict[str, str] = field(default_factory=dict)
    dwarf_versions: dict[str, str] = field(default_factory=dict)
    detected_hal_family: str | None = None


def hash_file(path: Path) -> tuple[int, str, str]:
    """Return (size_bytes, sha256_hex, sha512_hex) for a file."""
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h256.update(chunk)
            h512.update(chunk)
            size += len(chunk)
    return size, h256.hexdigest(), h512.hexdigest()


def _resolve_tool(preferred: str, fallback: str | None = None) -> str:
    if shutil.which(preferred):
        return preferred
    if fallback and shutil.which(fallback):
        return fallback
    raise RuntimeError(
        f"Required tool {preferred!r} not found on PATH. Install binutils-arm-none-eabi."
    )


def _strip_macro_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def _parse_int_macro(val: str) -> int | None:
    s = val.strip().strip("()")
    s = re.sub(r"[uUlL]+$", "", s)
    try:
        return int(s, 0)
    except ValueError:
        return None


def _derive_versions_from_macros(
    macros: dict[str, str],
) -> tuple[dict[str, str], str | None]:
    versions: dict[str, str] = {}
    hal_family: str | None = None

    if "tskKERNEL_VERSION_NUMBER" in macros:
        versions["freertos"] = _strip_macro_quotes(macros["tskKERNEL_VERSION_NUMBER"])

    if all(
        k in macros
        for k in ("LWIP_VERSION_MAJOR", "LWIP_VERSION_MINOR", "LWIP_VERSION_REVISION")
    ):
        maj = _parse_int_macro(macros["LWIP_VERSION_MAJOR"])
        mnr = _parse_int_macro(macros["LWIP_VERSION_MINOR"])
        rev = _parse_int_macro(macros["LWIP_VERSION_REVISION"])
        if maj is not None and mnr is not None and rev is not None:
            versions["lwip"] = f"{maj}.{mnr}.{rev}"

    if all(
        k in macros
        for k in ("THREADX_MAJOR_VERSION", "THREADX_MINOR_VERSION", "THREADX_PATCH_VERSION")
    ):
        maj = _parse_int_macro(macros["THREADX_MAJOR_VERSION"])
        mnr = _parse_int_macro(macros["THREADX_MINOR_VERSION"])
        pat = _parse_int_macro(macros["THREADX_PATCH_VERSION"])
        if maj is not None and mnr is not None and pat is not None:
            versions["threadx"] = f"{maj}.{mnr}.{pat}"

    if all(
        k in macros
        for k in ("NETXDUO_MAJOR_VERSION", "NETXDUO_MINOR_VERSION", "NETXDUO_PATCH_VERSION")
    ):
        maj = _parse_int_macro(macros["NETXDUO_MAJOR_VERSION"])
        mnr = _parse_int_macro(macros["NETXDUO_MINOR_VERSION"])
        pat = _parse_int_macro(macros["NETXDUO_PATCH_VERSION"])
        if maj is not None and mnr is not None and pat is not None:
            versions["netxduo"] = f"{maj}.{mnr}.{pat}"

    if "LFS_VERSION" in macros:
        lfs_val = _parse_int_macro(macros["LFS_VERSION"])
        if lfs_val is not None:
            versions["littlefs"] = f"{lfs_val >> 16}.{lfs_val & 0xFFFF}"

    if "LIBWOLFSSL_VERSION_STRING" in macros:
        versions["wolfssl"] = _strip_macro_quotes(macros["LIBWOLFSSL_VERSION_STRING"])

    if "MBEDTLS_VERSION_STRING" in macros:
        versions["mbedtls"] = _strip_macro_quotes(macros["MBEDTLS_VERSION_STRING"])

    if "MG_VERSION" in macros:
        versions["mongoose"] = _strip_macro_quotes(macros["MG_VERSION"])

    if "JSON_VERSION" in macros:
        versions["corejson"] = _strip_macro_quotes(macros["JSON_VERSION"])

    # HAL version triplets per family (e.g. __STM32H7xx_HAL_VERSION_MAIN/SUB1/SUB2, __STM32WBxx_...)
    hal_parts: dict[str, dict[str, int]] = {}
    for name, raw_val in macros.items():
        m = HAL_MACRO_RE.match(name)
        if m:
            fam = m.group(2).upper()  # e.g. H7, H5, F4, WB, WL
            part = m.group(3).upper()
            parsed = _parse_int_macro(raw_val)
            if parsed is not None:
                hal_parts.setdefault(fam, {})[part] = parsed
    for fam, parts in sorted(hal_parts.items()):
        if all(p in parts for p in ("MAIN", "SUB1", "SUB2")):
            hal_family = f"STM32{fam}"
            versions[f"stm32_hal_{fam.lower()}"] = (
                f"{parts['MAIN']}.{parts['SUB1']}.{parts['SUB2']}"
            )
            break

    return versions, hal_family


def _extract_dwarf_macros_streaming(readelf: str, elf_path: Path, timeout_s: int = 20) -> dict[str, str]:
    macros: dict[str, str] = {}
    target_set = set(TARGET_MACRO_NAMES)
    proc = subprocess.Popen(
        [readelf, "--debug-dump=macro", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    )
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if "DW_MACRO_define" not in line:
                continue
            m = MACRO_LINE_RE.search(line)
            if not m:
                continue
            name, value = m.group(1), m.group(2).strip()
            if name in target_set or HAL_MACRO_RE.match(name):
                # Keep first non-empty definition if duplicate macro entries exist
                if name not in macros or (not macros[name] and value):
                    macros[name] = value
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    finally:
        if proc.stdout:
            proc.stdout.close()
    return macros


def parse_elf(elf_path: Path) -> ElfInfo:
    if not elf_path.exists():
        raise FileNotFoundError(f"ELF file not found: {elf_path}")

    size_bytes, sha256_hex, sha512_hex = hash_file(elf_path)
    readelf = _resolve_tool("arm-none-eabi-readelf", "readelf")
    nm = _resolve_tool("arm-none-eabi-nm", "nm")

    # .comment compiler provenance
    comment_out = subprocess.run(
        [readelf, "-p", ".comment", str(elf_path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout
    comments = []
    for line in comment_out.splitlines():
        m = re.search(r"\]\s+(.+)$", line)
        if m:
            comments.append(m.group(1).strip())

    # Section table (debug hygiene & macro presence)
    sec_out = subprocess.run(
        [readelf, "-S", "-W", str(elf_path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout
    has_debug_info = ".debug_info" in sec_out
    has_debug_macro = bool(re.search(r"\.debug_macro|\.debug_macinfo", sec_out))
    has_debug_str = ".debug_str" in sec_out

    # Defined symbols via nm
    nm_out = subprocess.run(
        [nm, "--defined-only", str(elf_path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    ).stdout
    defined_symbols: dict[str, tuple[str, str]] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            defined_symbols[parts[2]] = (parts[0], parts[1])

    dwarf_macros: dict[str, str] = {}
    dwarf_versions: dict[str, str] = {}
    hal_family: str | None = None
    if has_debug_macro:
        dwarf_macros = _extract_dwarf_macros_streaming(readelf, elf_path)
        dwarf_versions, hal_family = _derive_versions_from_macros(dwarf_macros)

    return ElfInfo(
        path=elf_path,
        size_bytes=size_bytes,
        sha256=sha256_hex,
        sha512=sha512_hex,
        compiler_comments=comments,
        has_debug_info=has_debug_info,
        has_debug_macro=has_debug_macro,
        has_debug_str=has_debug_str,
        defined_symbols=defined_symbols,
        dwarf_macros=dwarf_macros,
        dwarf_versions=dwarf_versions,
        detected_hal_family=hal_family,
    )
