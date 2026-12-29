"""Optional live NVD API v2 client with local JSON caching.

Uses Python standard library only (zero new runtime dependencies).
Default `cra-stm32 scan` stays 100% offline; this module is invoked ONLY when
`--online` or `cra-stm32 sync-cves` is explicitly requested.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import TOOL_NAME, __version__

if TYPE_CHECKING:
    from .analyzer import DetectedComponent

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "cra-stm32" / "nvd_cache.json"
DEFAULT_TTL_SECONDS = 86400


@dataclass(frozen=True)
class NvdCveRecord:
    id: str
    cpe: str
    severity: str
    cvss: float | None
    summary: str
    references: tuple[str, ...]
    published: str


def _load_cache(cache_path: Path) -> dict[str, Any]:
    if not cache_path.is_file():
        return {"entries": {}}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("entries"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"entries": {}}


def _save_cache(cache_path: Path, cache: dict[str, Any]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(cache_path)


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    candidates: list[tuple[float, str]] = []
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for item in metrics.get(key) or []:
            if not isinstance(item, dict):
                continue
            cvss_data = item.get("cvssData") or {}
            score = cvss_data.get("baseScore")
            sev = cvss_data.get("baseSeverity") or item.get("baseSeverity") or "UNKNOWN"
            if isinstance(score, (int, float)):
                candidates.append((float(score), str(sev).upper()))
    if not candidates:
        return None, "UNKNOWN"
    candidates.sort(key=lambda t: t[0], reverse=True)
    return candidates[0]


def _parse_nvd_response(cpe: str, payload: dict[str, Any]) -> list[NvdCveRecord]:
    out: list[NvdCveRecord] = []
    for item in payload.get("vulnerabilities") or []:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not cve.get("id"):
            continue
        desc_text = ""
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                desc_text = str(d["value"]).strip()
                break
        if not desc_text and cve.get("descriptions"):
            first = cve["descriptions"][0]
            if isinstance(first, dict) and first.get("value"):
                desc_text = str(first["value"]).strip()
        cvss_score, severity = _extract_cvss(cve.get("metrics") or {})
        refs = tuple(
            str(r["url"])
            for r in (cve.get("references") or [])
            if isinstance(r, dict) and r.get("url")
        )[:3]
        out.append(
            NvdCveRecord(
                id=str(cve["id"]),
                cpe=cpe,
                severity=severity,
                cvss=cvss_score,
                summary=desc_text,
                references=refs,
                published=str(cve.get("published", "")),
            )
        )
    return out


def _record_from_dict(d: dict[str, Any], cpe: str) -> NvdCveRecord:
    return NvdCveRecord(
        id=str(d["id"]),
        cpe=str(d.get("cpe", cpe)),
        severity=str(d.get("severity", "UNKNOWN")),
        cvss=d.get("cvss"),
        summary=str(d.get("summary", "")),
        references=tuple(d.get("references") or ()),
        published=str(d.get("published", "")),
    )


def query_nvd_for_cpe(
    cpe: str,
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    force_refresh: bool = False,
    api_key: str | None = None,
    timeout: float = 15.0,
    delay_seconds: float | None = None,
) -> tuple[list[NvdCveRecord], bool]:
    """Query NVD API v2 for a single CPE string. Returns (records, from_cache)."""
    cache = _load_cache(cache_path)
    entries: dict[str, Any] = cache.setdefault("entries", {})
    now = time.time()

    if not force_refresh and cpe in entries:
        entry = entries[cpe]
        fetched_at = float(entry.get("fetched_at", 0))
        if now - fetched_at < ttl_seconds and isinstance(entry.get("records"), list):
            return [_record_from_dict(r, cpe) for r in entry["records"]], True

    if delay_seconds and delay_seconds > 0:
        time.sleep(delay_seconds)

    encoded = urllib.parse.quote(cpe, safe="")
    url = f"{NVD_API_URL}?cpeName={encoded}"
    headers = {"User-Agent": f"{TOOL_NAME}/{__version__}"}
    resolved_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
    if resolved_key:
        headers["apiKey"] = resolved_key

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_body = resp.read().decode("utf-8")
    payload = json.loads(raw_body)
    if not isinstance(payload, dict):
        raise ValueError(f"Unexpected NVD API response type for {cpe}")

    records = _parse_nvd_response(cpe, payload)
    entries[cpe] = {
        "fetched_at": now,
        "records": [
            {
                **asdict(r),
                "references": list(r.references),
            }
            for r in records
        ],
    }
    _save_cache(cache_path, cache)
    return records, False


def fetch_nvd_for_components(
    components: list[DetectedComponent],
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    force_refresh: bool = False,
    api_key: str | None = None,
    timeout: float = 15.0,
    delay_seconds: float | None = None,
) -> tuple[dict[str, list[NvdCveRecord]], list[str]]:
    """Query NVD API v2 for each component's CPE / legacy CPE.

    Returns (component_id -> deduplicated NvdCveRecords, warnings).
    Never raises on network/parse failures; degrades gracefully with warnings.
    """
    resolved_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
    inter_req_delay = (
        delay_seconds
        if delay_seconds is not None
        else (0.3 if resolved_key else 1.2)
    )

    cpe_results: dict[str, list[NvdCveRecord]] = {}
    warnings: list[str] = []
    live_calls_made = 0

    for comp in components:
        cpes = [c for c in (comp.cpe, comp.legacy_cpe) if c]
        for cpe in cpes:
            if cpe in cpe_results:
                continue
            try:
                recs, from_cache = query_nvd_for_cpe(
                    cpe,
                    cache_path=cache_path,
                    ttl_seconds=ttl_seconds,
                    force_refresh=force_refresh,
                    api_key=resolved_key,
                    timeout=timeout,
                    delay_seconds=inter_req_delay if live_calls_made > 0 else 0.0,
                )
                cpe_results[cpe] = recs
                if not from_cache:
                    live_calls_made += 1
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                warnings.append(f"NVD lookup failed for {cpe}: {exc}")
                cpe_results[cpe] = []

    by_comp: dict[str, list[NvdCveRecord]] = {}
    for comp in components:
        seen_ids: set[str] = set()
        merged: list[NvdCveRecord] = []
        for cpe in (comp.cpe, comp.legacy_cpe):
            if not cpe:
                continue
            for rec in cpe_results.get(cpe, []):
                if rec.id not in seen_ids:
                    seen_ids.add(rec.id)
                    merged.append(rec)
        if merged:
            by_comp[comp.id] = merged

    return by_comp, warnings
