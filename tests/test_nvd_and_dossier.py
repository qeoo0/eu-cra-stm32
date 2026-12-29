"""Unit tests for optional NVD API v2 client and Annex VII / Article 14 dossier exporter."""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path

from click.testing import CliRunner

from cra_stm32 import nvd_client
from cra_stm32.analyzer import run_scan
from cra_stm32.cli import main
from cra_stm32.dossier import write_dossier
from cra_stm32.validator import validate_sbom
from cra_stm32.sbom import generate_cyclonedx_16
from tests.test_schema_and_versions import make_synthetic_scan


class _FakeHttpResp:
    def __init__(self, payload: dict) -> None:
        self._bytes = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._bytes

    def __enter__(self) -> _FakeHttpResp:
        return self

    def __exit__(self, *args: object) -> bool:
        return False


def test_nvd_query_parsing_and_cache_hit(tmp_path: Path, monkeypatch) -> None:
    calls = {"count": 0}
    sample_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-99999",
                    "published": "2026-10-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Synthetic lwIP parser bug."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                        ]
                    },
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-99999"}],
                }
            }
        ]
    }

    def fake_urlopen(req, timeout=15.0):
        calls["count"] += 1
        return _FakeHttpResp(sample_payload)

    monkeypatch.setattr(nvd_client.urllib.request, "urlopen", fake_urlopen)
    cache_path = tmp_path / "nvd_cache.json"
    cpe = "cpe:2.3:a:lwip_project:lwip:2.1.2:*:*:*:*:*:*:*"

    recs1, from_cache1 = nvd_client.query_nvd_for_cpe(cpe, cache_path=cache_path)
    assert from_cache1 is False
    assert calls["count"] == 1
    assert len(recs1) == 1
    assert recs1[0].id == "CVE-2026-99999"
    assert recs1[0].severity == "HIGH"
    assert recs1[0].cvss == 8.1
    assert recs1[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2026-99999",)

    recs2, from_cache2 = nvd_client.query_nvd_for_cpe(cpe, cache_path=cache_path)
    assert from_cache2 is True
    assert calls["count"] == 1  # served strictly from cache
    assert recs2[0].id == "CVE-2026-99999"


def test_nvd_graceful_degradation_on_network_error(tmp_path: Path, monkeypatch) -> None:
    def boom(req, timeout=15.0):
        raise urllib.error.URLError("offline sandbox")

    monkeypatch.setattr(nvd_client.urllib.request, "urlopen", boom)
    scan = make_synthetic_scan(tmp_path)
    by_comp, warnings = nvd_client.fetch_nvd_for_components(
        scan.components, cache_path=tmp_path / "cache.json", delay_seconds=0.0
    )
    assert by_comp == {}
    assert len(warnings) >= 1
    assert "offline sandbox" in warnings[0]


def test_run_scan_merges_nvd_without_overwriting_curated_not_affected(
    tmp_path: Path, monkeypatch
) -> None:
    # Minimal valid dummy ELF won't exist; invoke run_scan by mocking parse_elf & fetch_nvd_for_components
    scan = make_synthetic_scan(tmp_path)
    dummy_elf = tmp_path / "firmware.elf"
    dummy_elf.write_bytes(b"\x7fELF")

    monkeypatch.setattr("cra_stm32.analyzer.parse_elf", lambda p: scan.elf)
    monkeypatch.setattr("cra_stm32.analyzer.scan_headers_for_versions", lambda **kw: ({}, {}))
    monkeypatch.setattr(
        "cra_stm32.analyzer.load_advisories",
        lambda: [],
    )

    from cra_stm32.advisories import Advisory

    curated = Advisory(
        id="CVE-2020-22284",
        component="lwip",
        affected_range=">= 2.1.0, <= 2.1.2",
        fixed_version="2.1.3",
        severity="MEDIUM",
        cvss=5.3,
        module="zepif",
        summary="Curated advisory",
        symbols=("zepif_init",),
        references=(),
        config_guards=({"header": "lwipopts.h", "macro": "LWIP_IPV6", "disabled_when": "undefined_or_zero"},),
    )
    scan.elf.dwarf_macros["LWIP_IPV6"] = "0"
    monkeypatch.setattr("cra_stm32.analyzer.load_advisories", lambda: [curated])

    def fake_fetch(components, cache_path):
        return (
            {
                "lwip": [
                    nvd_client.NvdCveRecord(
                        id="CVE-2020-22284",
                        cpe="cpe:2.3:a:lwip_project:lwip:2.1.2:*:*:*:*:*:*:*",
                        severity="MEDIUM",
                        cvss=5.3,
                        summary="Duplicate from NVD",
                        references=(),
                        published="",
                    ),
                    nvd_client.NvdCveRecord(
                        id="CVE-2026-88888",
                        cpe="cpe:2.3:a:lwip_project:lwip:2.1.2:*:*:*:*:*:*:*",
                        severity="HIGH",
                        cvss=7.5,
                        summary="Unseen NVD CVE",
                        references=("https://nvd.nist.gov/vuln/detail/CVE-2026-88888",),
                        published="2026-11-01",
                    ),
                ]
            },
            [],
        )

    monkeypatch.setattr(nvd_client, "fetch_nvd_for_components", fake_fetch)
    res = run_scan(
        elf_path=dummy_elf,
        config=scan.config,
        online=True,
        nvd_cache_path=tmp_path / "cache.json",
    )
    by_id = {v.cve_id: v for v in res.vex_findings}
    # Curated symbol-level finding MUST stay not_affected!
    assert by_id["CVE-2020-22284"].status == "not_affected"
    assert by_id["CVE-2020-22284"].justification == "vulnerable_code_not_present"
    # Unseen live NVD CVE MUST be added as under_investigation and flip Part I(2)(a) to WARN
    assert by_id["CVE-2026-88888"].status == "under_investigation"
    part_i_a = next(c for c in res.checks if c.ref == "Annex I, Part I(2)(a)")
    assert part_i_a.status == "WARN"
    assert "CVE-2026-88888" in part_i_a.evidence


def test_write_dossier_contains_required_regulatory_content(tmp_path: Path) -> None:
    scan = make_synthetic_scan(tmp_path)
    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(generate_cyclonedx_16(scan), indent=2), encoding="utf-8")
    validation = validate_sbom(sbom_path)

    dossier_dir = tmp_path / "dossier"
    written = write_dossier(scan, validation, dossier_dir)
    assert set(written.keys()) == {"annex_vii", "article_14", "cvd_policy"}

    annex_vii = written["annex_vii"].read_text(encoding="utf-8")
    article_14 = written["article_14"].read_text(encoding="utf-8")
    cvd = written["cvd_policy"].read_text(encoding="utf-8")

    for content in (annex_vii, article_14, cvd):
        assert "Engineering readiness tool — not legal advice." in content

    for idx in range(1, 9):
        assert f"## ({idx})" in annex_vii
    assert "C/2026/6013" in annex_vii
    assert "11/11 required" in annex_vii

    assert "11 September 2026" in article_14
    assert "24 Hours" in article_14
    assert "72 Hours" in article_14
    assert "14 days" in article_14
    assert "CVE-2020-22284" in article_14

    assert "/.well-known/security.txt" in cvd
    assert "Contact: mailto:sec@acme.example" in cvd


def test_cli_sync_cves_and_export_dossier_mocked(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    monkeypatch.setattr(
        "cra_stm32.cli.query_nvd_for_cpe",
        lambda cpe, **kw: (
            [
                nvd_client.NvdCveRecord(
                    id="CVE-2020-22283",
                    cpe=cpe,
                    severity="HIGH",
                    cvss=7.5,
                    summary="test",
                    references=(),
                    published="",
                )
            ],
            False,
        ),
    )
    res_sync = runner.invoke(
        main,
        [
            "sync-cves",
            "--cpe",
            "cpe:2.3:a:lwip_project:lwip:2.1.2:*:*:*:*:*:*:*",
            "--cache-path",
            str(tmp_path / "cache.json"),
        ],
    )
    assert res_sync.exit_code == 0, res_sync.output
    assert "CVE-2020-22283" in res_sync.output
    assert "Engineering readiness tool — not legal advice." in res_sync.output

    dummy_elf = tmp_path / "fw.elf"
    dummy_elf.write_bytes(b"\x7fELF")
    fake_scan = make_synthetic_scan(tmp_path)
    monkeypatch.setattr("cra_stm32.cli.run_scan", lambda **kw: fake_scan)
    out_dossier = tmp_path / "out-dossier"
    res_dos = runner.invoke(
        main,
        ["export-dossier", "--elf", str(dummy_elf), "--out-dir", str(out_dossier)],
    )
    assert res_dos.exit_code == 0, res_dos.output
    assert "Engineering readiness tool — not legal advice." in res_dos.output
    assert (out_dossier / "annex-vii-technical-file-draft.md").is_file()
    assert (out_dossier / "article-14-enisa-srp-template.md").is_file()
    assert (out_dossier / "SECURITY-CVD-template.md").is_file()
