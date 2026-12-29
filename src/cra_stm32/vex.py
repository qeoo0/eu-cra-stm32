"""Standalone OpenVEX v0.2.0 generator and instant Article 14 symbol triage.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import TOOL_NAME, __version__
from .analyzer import ScanResult, VexFinding
from .parsers import ElfInfo, MapInfo


def triage_symbol(
    elf: ElfInfo, map_info: MapInfo | None, symbol: str
) -> dict[str, Any]:
    """Classify a single C symbol as LINKED, DISCARDED_BY_GC_SECTIONS, or NOT_COMPILED."""
    if symbol in elf.defined_symbols:
        addr, sym_type = elf.defined_symbols[symbol]
        return {
            "symbol": symbol,
            "status": "LINKED",
            "address": f"0x{addr}",
            "sym_type": sym_type,
            "evidence": f"{elf.path.name}: defined symbol {symbol} ({sym_type}) at 0x{addr}",
        }

    if map_info and symbol in map_info.discarded_symbols:
        ds = map_info.discarded_symbols[symbol]
        return {
            "symbol": symbol,
            "status": "DISCARDED_BY_GC_SECTIONS",
            "section": ds.section,
            "object": ds.object_path,
            "line_number": ds.line_number,
            "size_bytes": ds.size_bytes,
            "evidence": (
                f"{map_info.path.name}:{ds.line_number} discarded {ds.section} "
                f"({ds.size_bytes} B) from {ds.object_path}"
            ),
        }

    return {
        "symbol": symbol,
        "status": "NOT_COMPILED",
        "evidence": f"{symbol} absent from {elf.path.name} symbol table"
        + (f" and {map_info.path.name} discarded sections" if map_info else ""),
    }


def generate_openvex(
    scan: ScanResult, findings: list[VexFinding] | None = None
) -> dict[str, Any]:
    cfg = scan.config
    items = findings if findings is not None else scan.vex_findings
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if scan.binaries:
        primary_sha512 = scan.binaries[0].sha512
        primary_sha256 = scan.binaries[0].sha256
    else:
        primary_sha512 = scan.elf.sha512
        primary_sha256 = scan.elf.sha256

    product_id = f"pkg:generic/{cfg.product_purl_namespace}/{cfg.product_name}@{cfg.product_version}"
    author = cfg.resolved_author_email() or cfg.sbom_author_name

    statements: list[dict[str, Any]] = []
    for f in items:
        stmt: dict[str, Any] = {
            "vulnerability": {
                "name": f.cve_id,
                "description": f.summary,
            },
            "products": [
                {
                    "@id": product_id,
                    "identifiers": {
                        "purl": product_id,
                    },
                    "hashes": {
                        "sha-512": primary_sha512,
                        "sha-256": primary_sha256,
                    },
                }
            ],
            "status": f.status,
            "impact_statement": f.impact_statement,
        }
        if f.justification:
            stmt["justification"] = f.justification
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://example.invalid/vex/{cfg.product_name}-{cfg.product_version}",
        "author": author,
        "timestamp": now_iso,
        "version": 1,
        "tooling": f"{TOOL_NAME}/{__version__}",
        "statements": statements,
    }
