"""End-to-end CLI tests across all 4 real compiled STM32 testbed targets (5 ELFs)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = REPO_ROOT / "testbed" / "artifacts"
REPOS = REPO_ROOT / "testbed" / "repos"
SCHEMA_DIR = REPO_ROOT / "tests" / "schemas" / "cyclonedx-1.6"

pytestmark = pytest.mark.skipif(
    not (ARTIFACTS / "stm32h5-zenoh-lwip" / "firmware.elf").exists(),
    reason="local compiled testbed artifacts not present",
)


def _cdx_validator() -> Draft7Validator:
    resources = []
    for p in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res = Resource.from_contents(doc)
        resources.append((p.name, res))
        if "$id" in doc:
            resources.append((doc["$id"], res))
        resources.append((f"https://cyclonedx.org/schema/{p.name}", res))
    registry = Registry().with_resources(resources)
    bom_schema = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    return Draft7Validator(bom_schema, registry=registry)


def _write_config(path: Path, name: str) -> Path:
    cfg = path / "cra-stm32.yaml"
    cfg.write_text(
        f"""\
product_name: {name}
product_version: 1.0.0
product_license: LicenseRef-Proprietary
product_purl_namespace: test-vendor
manufacturer_name: Test Industrial GmbH
manufacturer_email: compliance@test-vendor.example
manufacturer_url: https://test-vendor.example
sbom_author_name: Firmware CI
sbom_author_email: sec@test-vendor.example
cra_class: default
support_period_months: 60
security_contact: sec@test-vendor.example
has_cvd_policy: true
has_factory_reset: true
""",
        encoding="utf-8",
    )
    return cfg


def _run_scan_and_check(
    tmp_path: Path,
    name: str,
    elf: Path,
    bins: list[Path],
    map_file: Path,
    ioc: Path | None = None,
    compile_db: Path | None = None,
    source_dir: Path | None = None,
    with_dossier: bool = False,
) -> tuple[dict, dict, str, Path]:
    cfg = _write_config(tmp_path, name)
    out_dir = tmp_path / f"out-{name}"
    cmd = [
        "cra-stm32",
        "scan",
        "--elf",
        str(elf),
        "--map",
        str(map_file),
        "--config",
        str(cfg),
        "--out-dir",
        str(out_dir),
    ]
    for b in bins:
        cmd.extend(["--bin", str(b)])
    if ioc:
        cmd.extend(["--ioc", str(ioc)])
    if compile_db:
        cmd.extend(["--compile-db", str(compile_db)])
    if source_dir:
        cmd.extend(["--source-dir", str(source_dir)])
    if with_dossier:
        cmd.append("--dossier")

    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    assert res.returncode == 0, f"scan failed:\n{res.stdout}\n{res.stderr}"

    sbom_path = out_dir / "sbom.cdx.json"
    chk = subprocess.run(
        ["cra-stm32", "check-sbom", str(sbom_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert chk.returncode == 0, f"check-sbom failed:\n{chk.stdout}\n{chk.stderr}"

    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    errors = list(_cdx_validator().iter_errors(sbom))
    assert errors == [], [e.message for e in errors]

    summary = json.loads((out_dir / "scan-summary.json").read_text(encoding="utf-8"))
    report_md = (out_dir / "cra-readiness-report.md").read_text(encoding="utf-8")

    assert "vulnerabilities" not in sbom
    assert sbom["compositions"][0]["aggregate"] == "incomplete_first_party_only"
    assert "Engineering readiness tool — not legal advice." in report_md
    assert "C/2026/6013" in report_md
    return sbom, summary, report_md, out_dir


def _comp_versions(summary: dict) -> dict[str, str]:
    return {c["id"]: c["version"] for c in summary["components"]}


def test_e2e_stm32h5_zenoh_lwip(tmp_path: Path) -> None:
    art = ARTIFACTS / "stm32h5-zenoh-lwip"
    _, summary, report_md, _ = _run_scan_and_check(
        tmp_path,
        "h5-zenoh",
        elf=art / "firmware.elf",
        bins=[art / "firmware.bin"],
        map_file=art / "firmware.map",
        ioc=art / "firmware.ioc",
        compile_db=art / "compile_commands.json",
        source_dir=REPOS / "stm32h5-zenoh-lwip" / "firmware",
    )
    vers = _comp_versions(summary)
    assert "unknown" not in vers.values()
    assert vers == {
        "stm32_hal_h5": "1.4.0",
        "freertos": "10.6.2",
        "cmsis_rtos2": "2.1.3",
        "lwip": "2.1.3",
        "zenoh_pico": "1.3.3",
    }
    assert "TrustZoneDisabled" in report_md


def test_e2e_stm32h7_flexptp(tmp_path: Path) -> None:
    art = ARTIFACTS / "stm32h7-flexptp"
    _, summary, _, _ = _run_scan_and_check(
        tmp_path,
        "h7-flexptp",
        elf=art / "flexptp-demo.elf",
        bins=[art / "flexptp-demo.bin"],
        map_file=art / "flexptp-demo.map",
        compile_db=art / "compile_commands.json",
        source_dir=REPOS / "stm32h7-flexptp",
    )
    vers = _comp_versions(summary)
    assert "unknown" not in vers.values()
    assert vers == {
        "stm32_hal_h7": "1.11.5",
        "freertos": "11.1.0+",
        "cmsis_rtos2": "2.1.3",
        "lwip": "2.2.2",
    }


def test_e2e_stm32f4_mongoose_minimal(tmp_path: Path) -> None:
    art = ARTIFACTS / "stm32f4-mongoose-minimal"
    sbom, summary, _, _ = _run_scan_and_check(
        tmp_path,
        "f4-mongoose",
        elf=art / "firmware.elf",
        bins=[art / "firmware.bin"],
        map_file=art / "firmware.map",
    )
    vers = _comp_versions(summary)
    assert "unknown" not in vers.values()
    assert vers == {"mongoose": "7.24"}
    assert sbom["metadata"]["component"]["licenses"][0]["expression"] == "LicenseRef-Proprietary"
    assert sbom["metadata"]["component"]["licenses"][0]["acknowledgement"] == "declared"


def test_e2e_stm32h7_can_sniffer_app_shadow_tree_immunity(tmp_path: Path) -> None:
    art = ARTIFACTS / "stm32h7-can-sniffer"
    _, summary, _, out_dir = _run_scan_and_check(
        tmp_path,
        "h7-can-app",
        elf=art / "SPI_FullDuplex_ComDMA_CM7_app.elf",
        bins=[
            art / "SPI_FullDuplex_ComDMA_CM7_app.bin",
            art / "SPI_FullDuplex_ComDMA_CM7_app-signed.bin",
            art / "SPI_FullDuplex_ComDMA_CM7_app-signed-encrypted-padded.bin",
        ],
        map_file=art / "SPI_FullDuplex_ComDMA_CM7_app.map",
        compile_db=art / "compile_commands.json",
        source_dir=REPOS / "stm32h7-can-sniffer",
        with_dossier=True,
    )
    vers = _comp_versions(summary)
    assert "unknown" not in vers.values()
    # MUST pick actual linked versions, NOT shadow trees (FreeRTOS 10.3.1 or lwIP 2.2.2)
    assert vers == {
        "stm32_hal_h7": "1.11.1",
        "freertos": "11.1.0",
        "lwip": "2.1.2",
        "corejson": "3.3.0",
        "fatfs": "0.15a",
        "lwrb": "3.4.1",
    }
    dossier_dir = out_dir / "dossier"
    assert (dossier_dir / "annex-vii-technical-file-draft.md").is_file()
    assert (dossier_dir / "article-14-enisa-srp-template.md").is_file()
    assert (dossier_dir / "SECURITY-CVD-template.md").is_file()


def test_e2e_stm32h7_can_sniffer_boot_shadow_tree_immunity(tmp_path: Path) -> None:
    art = ARTIFACTS / "stm32h7-can-sniffer"
    repo = REPOS / "stm32h7-can-sniffer"
    _, summary, _, _ = _run_scan_and_check(
        tmp_path,
        "h7-can-boot",
        elf=art / "SPI_FullDuplex_ComDMA_CM7_boot.elf",
        bins=[art / "SPI_FullDuplex_ComDMA_CM7_boot.bin"],
        map_file=art / "SPI_FullDuplex_ComDMA_CM7_boot.map",
        compile_db=repo / "build" / "bootloader" / "compile_commands.json",
        source_dir=repo,
    )
    vers = _comp_versions(summary)
    assert "unknown" not in vers.values()
    # MUST pick linked Mbed TLS 3.6.5, NOT 2.16.2 (CubeH7) or 3.0.0 (mcuboot/ext)
    assert vers == {
        "mbedtls": "3.6.5",
        "mcuboot": "2.4.0",
    }
