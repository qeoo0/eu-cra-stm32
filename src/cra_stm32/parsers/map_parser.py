"""Multi-toolchain linker .map parser (GNU ld, Keil MDK armlink, IAR EWARM ilinkarm).

Extracts archive memberships, linked object paths, global symbols, and discarded
sections (GNU ld --gc-sections, Keil armlink Removing Unused input sections, and
optional IAR --log unused_fragments entries).

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..catalog import COMPONENT_CATALOG

SINGLE_LINE_RE = re.compile(r"^(\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.+)$")
WRAPPED_LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.+)$")
GNU_SYMBOL_LINE_RE = re.compile(r"^\s*(0x[0-9a-fA-F]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$")
ARCHIVE_RE = re.compile(r"([A-Za-z0-9_.+-]+\.a)\(([^)]*)\)")
OBJ_PATH_RE = re.compile(r"(\S+\.(?:c|cpp|cc|s|S)\.obj|\S+\.o)")

# Keil MDK armlink patterns (ARMCC v5 `i.fn` and ARMClang v6 `.text.fn`)
KEIL_REMOVED_RE = re.compile(
    r"^\s*Removing\s+([^\s(]+)\(([^)]+)\),\s*\((\d+)\s+bytes\)\.", re.I
)
KEIL_GLOBAL_SYM_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+(0x[0-9a-fA-F]+)\s+(?:Thumb|ARM)\s+Code\s+(\d+)\s+(.+)$"
)
KEIL_MEM_OBJ_RE = re.compile(
    r"0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+\S+\s+\S+\s+(?:CODE|DATA|PAD)\s+(?:\S+\s+)*([A-Za-z0-9_./\\-]+\.(?:o|a)(?:\([^)]+\))?)",
    re.I,
)

# IAR EWARM ilinkarm patterns
IAR_ENTRY_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+(0x[0-9a-fA-F']+)\s+(?:0x[0-9a-fA-F']+\s+)?(Code|Data)\s+Gb\s+(.+)$"
)
IAR_ARCHIVE_HDR_RE = re.compile(r"^\s*([A-Za-z0-9_.+-]+\.a):\s*\[\d+\]")
IAR_OBJ_RE = re.compile(r"^\s*([A-Za-z0-9_./\\-]+\.o)\b")
IAR_UNUSED_FRAG_RE = re.compile(
    r"^\s*Unused\s+(?:\.text|ro\s+code|Code)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:in|from)\s+(\S+\.o)",
    re.I,
)


@dataclass(frozen=True)
class DiscardedSection:
    section: str
    symbol: str | None
    size_bytes: int
    object_path: str
    line_number: int


@dataclass
class MapInfo:
    path: Path
    toolchain: str = "gnu-ld"  # "gnu-ld" | "keil-armlink" | "iar-ilinkarm"
    archive_members: dict[str, int] = field(default_factory=dict)
    archive_member_names: dict[str, list[str]] = field(default_factory=dict)
    discarded_sections: list[DiscardedSection] = field(default_factory=list)
    discarded_symbols: dict[str, DiscardedSection] = field(default_factory=dict)
    discarded_by_component: dict[str, int] = field(default_factory=dict)
    linked_object_paths: list[str] = field(default_factory=list)
    global_symbols: dict[str, str] = field(default_factory=dict)
    has_tmp_objects: bool = False

    @property
    def discarded_total(self) -> int:
        return len(self.discarded_sections)

    @property
    def discarded_text_count(self) -> int:
        return sum(
            1
            for d in self.discarded_sections
            if d.section.startswith(".text.") or d.section.startswith("i.")
        )


def _strip_clone_suffix(sym: str) -> str:
    for suffix in (".part.", ".isra.", ".constprop."):
        idx = sym.find(suffix)
        if idx != -1:
            sym = sym[:idx]
    return sym


def _extract_symbol_from_section(section: str) -> str | None:
    if section.startswith(".text."):
        return _strip_clone_suffix(section[len(".text.") :]) or None
    if section.startswith("i."):
        return _strip_clone_suffix(section[len("i.") :]) or None
    return None


def _compile_component_patterns() -> dict[str, re.Pattern[str]]:
    compiled: dict[str, re.Pattern[str]] = {}
    for cid, spec in COMPONENT_CATALOG.items():
        if spec.map_patterns:
            pat = "|".join(re.escape(p) for p in spec.map_patterns)
            compiled[cid] = re.compile(pat, re.I)
    return compiled


_COMPONENT_MAP_PATTERNS = _compile_component_patterns()


def _detect_toolchain(lines: list[str]) -> str:
    sample = "\n".join(lines[:200])
    full_head = "\n".join(lines[:1500])
    if any(
        tok in full_head
        for tok in (
            "Tool: armlink",
            "ARM Linker",
            "Removing Unused input sections from the image",
            "Image Symbol Table",
        )
    ):
        return "keil-armlink"
    if any(
        tok in full_head
        for tok in (
            "IAR ELF Linker",
            "*** MODULE SUMMARY",
            "*** ENTRY LIST",
        )
    ):
        return "iar-ilinkarm"
    if "Archive member included" in sample or "Discarded input sections" in full_head:
        return "gnu-ld"
    # Scan entire file quickly only if header didn't match
    joined = "\n".join(lines)
    if (
        "Tool: armlink" in joined
        or "Removing Unused input sections from the image" in joined
        or "Image Symbol Table" in joined
    ):
        return "keil-armlink"
    if "IAR ELF Linker" in joined or "*** ENTRY LIST" in joined or "*** MODULE SUMMARY" in joined:
        return "iar-ilinkarm"
    return "gnu-ld"


def _bump_discarded_component(info: MapInfo, haystack: str) -> None:
    for cid, pat in _COMPONENT_MAP_PATTERNS.items():
        if pat.search(haystack):
            info.discarded_by_component[cid] = (
                info.discarded_by_component.get(cid, 0) + 1
            )


def _record_archive(info: MapInfo, arch: str, member: str) -> None:
    info.archive_members[arch] = info.archive_members.get(arch, 0) + 1
    bucket = info.archive_member_names.setdefault(arch, [])
    if member and len(bucket) < 200:
        bucket.append(member)


def _parse_gnu_ld(info: MapInfo, lines: list[str]) -> None:
    state = "none"
    pending_section: str | None = None
    linked_objs_set: set[str] = set()
    in_text_section = False

    for lineno, line in enumerate(lines, start=1):
        if line.startswith("Archive member included"):
            state = "archive"
            pending_section = None
            continue
        if line.startswith("Allocating common"):
            state = "common"
            pending_section = None
            continue
        if line.startswith("Discarded input sections"):
            state = "discarded"
            pending_section = None
            continue
        if line.startswith("Memory Configuration"):
            state = "memory"
            pending_section = None
            continue
        if line.startswith("Linker script and memory map"):
            state = "linker"
            pending_section = None
            continue
        if line.startswith("Cross Reference Table"):
            state = "xref"
            pending_section = None
            continue

        if state == "archive":
            m = ARCHIVE_RE.search(line)
            if m:
                _record_archive(info, m.group(1), m.group(2))
            continue

        if state == "discarded":
            s = line.strip()
            if not s:
                continue
            sec: str | None = None
            size_hex: str | None = None
            obj: str | None = None

            m_single = SINGLE_LINE_RE.match(s)
            if m_single:
                sec, size_hex, obj = m_single.group(1), m_single.group(3), m_single.group(4)
                pending_section = None
            else:
                m_wrap = WRAPPED_LINE_RE.match(s)
                if m_wrap and pending_section:
                    sec = pending_section
                    size_hex, obj = m_wrap.group(2), m_wrap.group(3)
                    pending_section = None
                elif s.startswith("."):
                    pending_section = s.split()[0]
                    continue
                else:
                    continue

            if obj.startswith("/tmp/cc"):
                info.has_tmp_objects = True

            sym = _extract_symbol_from_section(sec)
            ds = DiscardedSection(
                section=sec,
                symbol=sym,
                size_bytes=int(size_hex, 16),
                object_path=obj,
                line_number=lineno,
            )
            info.discarded_sections.append(ds)
            if sym and sym not in info.discarded_symbols:
                info.discarded_symbols[sym] = ds
            _bump_discarded_component(info, f"{sec} {obj}")
            continue

        if state == "linker":
            s = line.strip()
            if s.startswith(".text"):
                in_text_section = True
            elif s.startswith(".") and not s.startswith(".text"):
                in_text_section = False
            if in_text_section:
                m_sym = GNU_SYMBOL_LINE_RE.match(line)
                if m_sym:
                    sym_name = m_sym.group(2)
                    if sym_name not in info.global_symbols:
                        info.global_symbols[sym_name] = m_sym.group(1)
            if s.startswith("0x") or ".text." in s or ".rodata." in s or ".data." in s or ".bss." in s:
                m_obj = OBJ_PATH_RE.search(s)
                if m_obj:
                    p = m_obj.group(1)
                    if p.startswith("/tmp/cc"):
                        info.has_tmp_objects = True
                    elif p not in linked_objs_set:
                        linked_objs_set.add(p)

    info.linked_object_paths = sorted(linked_objs_set)


def _parse_keil_armlink(info: MapInfo, lines: list[str]) -> None:
    state = "none"
    linked_objs_set: set[str] = set()

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if "Removing Unused input sections from the image" in line:
            state = "discarded"
            continue
        if stripped == "Image Symbol Table":
            state = "symbols"
            continue
        if stripped.startswith("Memory Map of the image"):
            state = "memory"
            continue
        if stripped.startswith("Image component sizes"):
            state = "sizes"
            continue

        if state == "discarded":
            m = KEIL_REMOVED_RE.match(line)
            if m:
                obj, sec, sz_dec = m.group(1), m.group(2), int(m.group(3))
                sym = _extract_symbol_from_section(sec)
                ds = DiscardedSection(
                    section=sec,
                    symbol=sym,
                    size_bytes=sz_dec,
                    object_path=obj,
                    line_number=lineno,
                )
                info.discarded_sections.append(ds)
                if sym and sym not in info.discarded_symbols:
                    info.discarded_symbols[sym] = ds
                _bump_discarded_component(info, f"{sec} {obj}")
            elif "bytes removed from the image" in stripped:
                state = "none"
            continue

        if state == "symbols":
            m_sym = KEIL_GLOBAL_SYM_RE.match(line)
            if m_sym:
                sym_name, addr_hex, obj_ref = m_sym.group(1), m_sym.group(2), m_sym.group(4).strip()
                info.global_symbols[sym_name] = addr_hex
                m_arch = ARCHIVE_RE.search(obj_ref)
                if m_arch:
                    _record_archive(info, m_arch.group(1), m_arch.group(2))
                    linked_objs_set.add(m_arch.group(0))
                else:
                    obj_name = obj_ref.split("(")[0].strip()
                    if obj_name and obj_name.endswith(".o"):
                        linked_objs_set.add(obj_name)
            continue

        if state == "memory":
            m_mem = KEIL_MEM_OBJ_RE.search(line)
            if m_mem:
                obj_ref = m_mem.group(1)
                m_arch = ARCHIVE_RE.search(obj_ref)
                if m_arch:
                    _record_archive(info, m_arch.group(1), m_arch.group(2))
                linked_objs_set.add(obj_ref)

    info.linked_object_paths = sorted(linked_objs_set)


def _parse_iar_ilinkarm(info: MapInfo, lines: list[str]) -> None:
    state = "none"
    linked_objs_set: set[str] = set()
    current_archive: str | None = None

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if "*** MODULE SUMMARY" in line:
            state = "modules"
            current_archive = None
            continue
        if "*** ENTRY LIST" in line:
            state = "entries"
            current_archive = None
            continue
        if stripped.startswith("*** ") and "MODULE SUMMARY" not in line and "ENTRY LIST" not in line:
            state = "none"
            current_archive = None
            continue

        # Optional --log unused_fragments lines (absent on default IAR maps)
        m_unused = IAR_UNUSED_FRAG_RE.match(line)
        if m_unused:
            sym_name = _strip_clone_suffix(m_unused.group(1))
            obj = m_unused.group(2)
            ds = DiscardedSection(
                section=f".text.{sym_name}",
                symbol=sym_name,
                size_bytes=0,
                object_path=obj,
                line_number=lineno,
            )
            info.discarded_sections.append(ds)
            if sym_name not in info.discarded_symbols:
                info.discarded_symbols[sym_name] = ds
            _bump_discarded_component(info, f"{ds.section} {obj}")
            continue

        if state == "modules":
            m_arch = IAR_ARCHIVE_HDR_RE.match(line)
            if m_arch:
                current_archive = m_arch.group(1)
                info.archive_members.setdefault(current_archive, 0)
                continue
            m_obj = IAR_OBJ_RE.match(line)
            if m_obj:
                obj_path = m_obj.group(1)
                linked_objs_set.add(obj_path)
                if current_archive and not line.startswith("    "):
                    current_archive = None
                elif current_archive:
                    _record_archive(info, current_archive, obj_path)
            continue

        if state == "entries":
            m_ent = IAR_ENTRY_RE.match(line)
            if m_ent:
                sym_name = m_ent.group(1)
                addr_hex = m_ent.group(2).replace("'", "")
                tail = m_ent.group(4).strip()
                obj_tok = tail.split()[0] if tail else ""
                info.global_symbols[sym_name] = addr_hex
                if obj_tok.endswith(".o"):
                    linked_objs_set.add(obj_tok)

    info.linked_object_paths = sorted(linked_objs_set)


def parse_map(map_path: Path) -> MapInfo:
    if not map_path.exists():
        raise FileNotFoundError(f"Linker map file not found: {map_path}")

    with map_path.open("r", encoding="utf-8", errors="replace") as fh:
        lines = [raw.rstrip("\n") for raw in fh]

    toolchain = _detect_toolchain(lines)
    info = MapInfo(path=map_path, toolchain=toolchain)

    if toolchain == "keil-armlink":
        _parse_keil_armlink(info, lines)
    elif toolchain == "iar-ilinkarm":
        _parse_iar_ilinkarm(info, lines)
    else:
        _parse_gnu_ld(info, lines)

    return info
