"""Parser for CMake/Bear compile_commands.json databases.

Extracts actual compiled source files, include paths, preprocessor defines,
and compiler security/hardening flags so shadow trees are ignored.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class CompileDbInfo:
    path: Path
    entry_count: int = 0
    compiled_files: list[Path] = field(default_factory=list)
    include_dirs: list[Path] = field(default_factory=list)
    defines: dict[str, str] = field(default_factory=dict)
    stack_protector_flags: list[str] = field(default_factory=list)
    has_fortify_source: bool = False
    has_function_sections: bool = False
    has_data_sections: bool = False
    has_debug_flag: bool = False
    debug_flags: list[str] = field(default_factory=list)
    optimization_flags: list[str] = field(default_factory=list)
    has_ndebug: bool = False


def parse_compile_db(path: Path) -> CompileDbInfo:
    if not path.exists():
        raise FileNotFoundError(f"compile_commands.json not found: {path}")

    entries = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    info = CompileDbInfo(path=path, entry_count=len(entries))

    compiled_seen: set[Path] = set()
    inc_seen: set[Path] = set()
    sp_seen: set[str] = set()
    dbg_seen: set[str] = set()
    opt_seen: set[str] = set()

    for entry in entries:
        base_dir = Path(entry.get("directory") or path.parent)
        raw_file = entry.get("file")
        if raw_file:
            fp = Path(raw_file)
            if not fp.is_absolute():
                fp = (base_dir / fp).resolve()
            if fp not in compiled_seen:
                compiled_seen.add(fp)

        args = entry.get("arguments")
        if not args and entry.get("command"):
            try:
                args = shlex.split(entry["command"])
            except ValueError:
                args = entry["command"].split()
        if not args:
            continue

        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-I", "-isystem") and i + 1 < len(args):
                inc = Path(args[i + 1])
                if not inc.is_absolute():
                    inc = base_dir / inc
                inc_seen.add(inc)
                i += 2
                continue
            if tok.startswith("-I") and len(tok) > 2:
                inc = Path(tok[2:])
                if not inc.is_absolute():
                    inc = base_dir / inc
                inc_seen.add(inc)
            elif tok.startswith("-D") and len(tok) > 2:
                body = tok[2:]
                if "=" in body:
                    k, v = body.split("=", 1)
                else:
                    k, v = body, "1"
                info.defines[k] = v
                if k == "_FORTIFY_SOURCE":
                    info.has_fortify_source = True
                if k == "NDEBUG":
                    info.has_ndebug = True
            elif tok.startswith("-fstack-protector"):
                sp_seen.add(tok)
            elif tok == "-ffunction-sections":
                info.has_function_sections = True
            elif tok == "-fdata-sections":
                info.has_data_sections = True
            elif tok in ("-g", "-g1", "-g2", "-g3", "-ggdb", "-ggdb3"):
                info.has_debug_flag = True
                dbg_seen.add(tok)
            elif tok in ("-O0", "-O1", "-O2", "-O3", "-Os", "-Og", "-Oz"):
                opt_seen.add(tok)
            i += 1

    info.compiled_files = sorted(compiled_seen)
    info.include_dirs = sorted(inc_seen)
    info.stack_protector_flags = sorted(sp_seen)
    info.debug_flags = sorted(dbg_seen)
    info.optimization_flags = sorted(opt_seen)
    return info
