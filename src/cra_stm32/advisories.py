"""Offline STM32 advisory loader and version-range matcher.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DATA_PATH = Path(__file__).resolve().parent / "data" / "stm32_cves.json"


@dataclass(frozen=True)
class Advisory:
    id: str
    component: str
    affected_range: str
    fixed_version: str
    severity: str
    cvss: float | None
    module: str
    summary: str
    symbols: tuple[str, ...]
    references: tuple[str, ...]
    source_files: tuple[str, ...] = ()
    config_guards: tuple[dict[str, str], ...] = ()
    may_inline: bool = False


def normalize_version(raw: str | None) -> tuple[int, ...] | None:
    """Normalize embedded library version strings to numeric tuples.

    Examples:
      "V10.6.2" -> (10, 6, 2)
      "V11.1.0+" -> (11, 1, 0)
      "v2.1.2_20260921" -> (2, 1, 2)
      "mbed-tls-v2.16.2" -> (2, 16, 2)
      "7.24" -> (7, 24, 0)
    """
    if not raw:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(raw))
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3)) if m.group(3) is not None else 0
    return (major, minor, patch)


def normalize_version_string(raw: str | None) -> str | None:
    """Return canonical numeric version preserving single patch letter (e.g. 0.15a) or '+' suffix."""
    if not raw:
        return None
    s = str(raw).strip()
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?([a-z](?![a-z0-9_])|\+)?", s)
    if not m:
        return None
    major, minor, patch, suffix = m.group(1), m.group(2), m.group(3), m.group(4) or ""
    if patch is not None:
        return f"{int(major)}.{int(minor)}.{int(patch)}{suffix}"
    return f"{int(major)}.{int(minor)}{suffix}"


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def version_in_range(raw_version: str | None, expr: str) -> bool:
    """Evaluate comma-separated version constraints like '>= 2.1.0, <= 2.1.2'."""
    ver = normalize_version(raw_version)
    if ver is None:
        return False
    for clause in expr.split(","):
        clause = clause.strip()
        if not clause:
            continue
        m = re.match(r"^(<=|>=|==|<|>)\s*(.+)$", clause)
        if not m:
            raise ValueError(f"Unsupported version constraint: {clause!r}")
        op, target_raw = m.group(1), m.group(2)
        target = normalize_version(target_raw)
        if target is None:
            raise ValueError(f"Cannot parse target version: {target_raw!r}")
        c = _cmp(ver, target)
        if op == "<=" and c > 0:
            return False
        if op == "<" and c >= 0:
            return False
        if op == ">=" and c < 0:
            return False
        if op == ">" and c <= 0:
            return False
        if op == "==" and c != 0:
            return False
    return True


def load_advisories(path: Path | None = None) -> list[Advisory]:
    target = path or DATA_PATH
    data: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
    out: list[Advisory] = []
    for item in data.get("advisories", []):
        out.append(
            Advisory(
                id=item["id"],
                component=item["component"],
                affected_range=item["affected_range"],
                fixed_version=item.get("fixed_version", ""),
                severity=item.get("severity", "UNKNOWN"),
                cvss=item.get("cvss"),
                module=item.get("module", ""),
                summary=item.get("summary", ""),
                symbols=tuple(item.get("symbols", [])),
                references=tuple(item.get("references", [])),
                source_files=tuple(item.get("source_files", [])),
                config_guards=tuple(item.get("config_guards", [])),
                may_inline=bool(item.get("may_inline", False)),
            )
        )
    return out


def match_advisories(
    component_id: str, version: str | None, advisories: list[Advisory] | None = None
) -> list[Advisory]:
    """Return advisories affecting component_id at version."""
    if not version or version.lower() == "unknown":
        return []
    db = advisories if advisories is not None else load_advisories()
    return [
        adv
        for adv in db
        if adv.component == component_id and version_in_range(version, adv.affected_range)
    ]
