"""GNU ld linker .map parser for archive tracking and --gc-sections reachability.

Handles both single-line and wrapped two-line GNU ld section records and
supports section-name matching when single-shot GCC emits /tmp/cc*.o objects.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..catalog import COMPONENT_CATALOG

SINGLE_LINE_RE = re.compile(r"^(\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.+)$")
WRAPPED_LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.+)$")
ARCHIVE_RE = re.compile(r"([A-Za-z0-9_.+-]+\.a)\(([^)]*)\)")
OBJ_PATH_RE = re.compile(r"(\S+\.(?:c|cpp|cc|s|S)\.obj|\S+\.o)")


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
    archive_members: dict[str, int] = field(default_factory=dict)
    archive_member_names: dict[str, list[str]] = field(default_factory=dict)
    discarded_sections: list[DiscardedSection] = field(default_factory=list)
    discarded_symbols: dict[str, DiscardedSection] = field(default_factory=dict)
    discarded_by_component: dict[str, int] = field(default_factory=dict)
    linked_object_paths: list[str] = field(default_factory=list)
    has_tmp_objects: bool = False

    @property
    def discarded_total(self) -> int:
        return len(self.discarded_sections)

    @property
    def discarded_text_count(self) -> int:
        return sum(1 for d in self.discarded_sections if d.section.startswith(".text."))


def _extract_symbol_from_section(section: str) -> str | None:
    if section.startswith(".text."):
        sym = section[len(".text.") :]
        # Strip GCC clone suffixes like .part.0 / .isra.0 / .constprop.0
        for suffix in (".part.", ".isra.", ".constprop."):
            idx = sym.find(suffix)
            if idx != -1:
                sym = sym[:idx]
        return sym or None
    return None


def _compile_component_patterns() -> dict[str, re.Pattern[str]]:
    compiled: dict[str, re.Pattern[str]] = {}
    for cid, spec in COMPONENT_CATALOG.items():
        if spec.map_patterns:
            pat = "|".join(re.escape(p) for p in spec.map_patterns)
            compiled[cid] = re.compile(pat, re.I)
    return compiled


_COMPONENT_MAP_PATTERNS = _compile_component_patterns()


def parse_map(map_path: Path) -> MapInfo:
    if not map_path.exists():
        raise FileNotFoundError(f"Linker map file not found: {map_path}")

    info = MapInfo(path=map_path)
    state = "none"
    pending_section: str | None = None
    linked_objs_set: set[str] = set()

    with map_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\n")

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
                    arch, member = m.group(1), m.group(2)
                    info.archive_members[arch] = info.archive_members.get(arch, 0) + 1
                    bucket = info.archive_member_names.setdefault(arch, [])
                    if len(bucket) < 200:
                        bucket.append(member)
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

                haystack = f"{sec} {obj}"
                for cid, pat in _COMPONENT_MAP_PATTERNS.items():
                    if pat.search(haystack):
                        info.discarded_by_component[cid] = (
                            info.discarded_by_component.get(cid, 0) + 1
                        )
                continue

            if state == "linker":
                # Collect real linked object paths (ignore LOAD lines / linker expressions)
                s = line.strip()
                if s.startswith("0x") or ".text." in s or ".rodata." in s or ".data." in s or ".bss." in s:
                    m_obj = OBJ_PATH_RE.search(s)
                    if m_obj:
                        p = m_obj.group(1)
                        if p.startswith("/tmp/cc"):
                            info.has_tmp_objects = True
                        elif p not in linked_objs_set:
                            linked_objs_set.add(p)

    info.linked_object_paths = sorted(linked_objs_set)
    return info
