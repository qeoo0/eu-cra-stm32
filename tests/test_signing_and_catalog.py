"""Unit tests for JSF 0.82 Ed25519 SBOM signing, expanded STM32 catalog, and sample showcase."""

from __future__ import annotations

import json
import os
from pathlib import Path

from urllib.parse import urlparse

from click.testing import CliRunner
from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from cra_stm32.analyzer import BinaryArtifact, DetectedComponent, _evaluate_checks
from cra_stm32.catalog import COMPONENT_CATALOG, FAMILY_TO_HAL_ID
from cra_stm32.cli import main
from cra_stm32.config import ProjectConfig
from cra_stm32.parsers.elf_parser import ElfInfo, _derive_versions_from_macros
from cra_stm32.parsers.source_scanner import ConfigSecurityFindings, scan_headers_for_versions
from cra_stm32.sbom import generate_cyclonedx_16
from cra_stm32.signing import (
    generate_ed25519_keypair,
    sign_sbom_dict,
    verify_sbom_dict,
)
from cra_stm32.validator import validate_sbom
from tests.test_schema_and_versions import make_synthetic_scan

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO_ROOT / "tests" / "schemas" / "cyclonedx-1.6"
SAMPLE_DIR = REPO_ROOT / "examples" / "sample-output"


def _load_cdx_16_validator() -> Draft7Validator:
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
    # Enable URI format checking so JSF 0.82 algorithm oneOf (enum vs format:uri)
    # does not falsely match plain algorithm names like "Ed25519" as URIs.
    checker = FormatChecker()

    @checker.checks("uri")
    def _is_uri(value: object) -> bool:
        if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
            return False
        parsed = urlparse(value)
        return bool(parsed.scheme and ":" in value)

    return Draft7Validator(bom_schema, registry=registry, format_checker=checker)


def test_ed25519_jsf_sign_verify_strict_and_schema(tmp_path: Path) -> None:
    priv, pub = generate_ed25519_keypair(
        tmp_path / "k.priv.pem", tmp_path / "k.pub.pem", backend="cryptography"
    )
    assert (os.stat(priv).st_mode & 0o777) == 0o600

    scan = make_synthetic_scan(tmp_path)
    sbom = generate_cyclonedx_16(scan)
    signed = sign_sbom_dict(sbom, priv, key_id="ci-key-1", backend="cryptography")

    errors = sorted(_load_cdx_16_validator().iter_errors(signed), key=lambda e: list(e.path))
    assert errors == [], [(list(e.path), e.message) for e in errors]

    ok, detail = verify_sbom_dict(signed, public_key_path=pub, backend="cryptography")
    assert ok is True
    assert "ci-key-1" in detail

    signed_path = tmp_path / "signed.cdx.json"
    signed_path.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    report = validate_sbom(signed_path, require_signature=True, public_key_path=pub)
    assert report.passed_required is True
    req_total = sum(1 for c in report.checks if c.required)
    assert req_total == 12
    assert report.required_failures == []


def test_tampered_and_wrong_key_signatures_always_fail(tmp_path: Path) -> None:
    priv1, pub1 = generate_ed25519_keypair(tmp_path / "k1.priv.pem", tmp_path / "k1.pub.pem")
    _, pub2 = generate_ed25519_keypair(tmp_path / "k2.priv.pem", tmp_path / "k2.pub.pem")

    sbom = generate_cyclonedx_16(make_synthetic_scan(tmp_path))
    signed = sign_sbom_dict(sbom, priv1, key_id="k1")

    # Wrong pinned public key
    ok_wrong, detail_wrong = verify_sbom_dict(signed, public_key_path=pub2)
    assert ok_wrong is False
    assert "mismatch" in detail_wrong.lower()

    # Tamper component version after signing
    tampered = json.loads(json.dumps(signed))
    tampered["components"][0]["version"] = "9.9.9"
    ok_tamp, _ = verify_sbom_dict(tampered, public_key_path=pub1)
    assert ok_tamp is False

    tampered_path = tmp_path / "tampered.cdx.json"
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    # MUST fail even with require_signature=False!
    rep = validate_sbom(tampered_path, require_signature=False)
    assert rep.passed_required is False
    assert "cisa_author_signature_present" in {c.id for c in rep.required_failures}


def test_openssl_backend_and_cross_verification(tmp_path: Path) -> None:
    priv_o, pub_o = generate_ed25519_keypair(
        tmp_path / "o.priv.pem", tmp_path / "o.pub.pem", backend="openssl"
    )
    priv_c, pub_c = generate_ed25519_keypair(
        tmp_path / "c.priv.pem", tmp_path / "c.pub.pem", backend="cryptography"
    )
    base_sbom = generate_cyclonedx_16(make_synthetic_scan(tmp_path))

    # Sign with openssl, verify with openssl AND cryptography
    signed_o = sign_sbom_dict(base_sbom, priv_o, key_id="ossl", backend="openssl")
    assert verify_sbom_dict(signed_o, public_key_path=pub_o, backend="openssl")[0] is True
    assert verify_sbom_dict(signed_o, public_key_path=pub_o, backend="cryptography")[0] is True

    # Sign with cryptography, verify with openssl
    signed_c = sign_sbom_dict(base_sbom, priv_c, key_id="crypto", backend="cryptography")
    assert verify_sbom_dict(signed_c, public_key_path=pub_c, backend="openssl")[0] is True

    # Tampered fails openssl backend too
    signed_o["metadata"]["component"]["version"] = "0.0.0"
    assert verify_sbom_dict(signed_o, public_key_path=pub_o, backend="openssl")[0] is False


def test_cli_keygen_sign_verify_check_strict(tmp_path: Path) -> None:
    runner = CliRunner()
    key_dir = tmp_path / "keys"
    res_kg = runner.invoke(main, ["keygen", "--out-dir", str(key_dir), "--name", "rel"])
    assert res_kg.exit_code == 0, res_kg.output
    assert "NEVER commit private keys" in res_kg.output
    assert "Engineering readiness tool — not legal advice." in res_kg.output

    priv = key_dir / "rel.priv.pem"
    pub = key_dir / "rel.pub.pem"
    sbom_file = tmp_path / "sbom.cdx.json"
    sbom_file.write_text(json.dumps(generate_cyclonedx_16(make_synthetic_scan(tmp_path))), encoding="utf-8")

    # Unsigned fails verify-sbom
    assert runner.invoke(main, ["verify-sbom", str(sbom_file)]).exit_code == 1

    res_sig = runner.invoke(
        main, ["sign-sbom", str(sbom_file), "--key", str(priv), "--key-id", "rel-2026"]
    )
    assert res_sig.exit_code == 0, res_sig.output
    assert "PASS" in res_sig.output

    res_ver = runner.invoke(main, ["verify-sbom", str(sbom_file), "--public-key", str(pub)])
    assert res_ver.exit_code == 0, res_ver.output

    res_chk = runner.invoke(
        main, ["check-sbom", "--strict", "--public-key", str(pub), str(sbom_file)]
    )
    assert res_chk.exit_code == 0, res_chk.output
    assert "Required passed: 12/12" in res_chk.output

    # Tamper and verify CLI check-sbom exits 1 even without --strict
    tampered = json.loads(sbom_file.read_text(encoding="utf-8"))
    tampered["version"] = 99
    sbom_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert runner.invoke(main, ["verify-sbom", str(sbom_file)]).exit_code == 1
    assert runner.invoke(main, ["check-sbom", str(sbom_file)]).exit_code == 1


def test_expanded_stm32_families_and_middleware_extractors(tmp_path: Path) -> None:
    # 12 STM32 families registered
    for fam in ("F0", "F1", "F4", "F7", "G0", "G4", "H5", "H7", "L4", "U5", "WB", "WL"):
        assert f"STM32{fam}" in FAMILY_TO_HAL_ID
        assert FAMILY_TO_HAL_ID[f"STM32{fam}"] in COMPONENT_CATALOG

    # Tier-1 DWARF macro extraction
    versions, hal_fam = _derive_versions_from_macros(
        {
            "__STM32WLxx_HAL_VERSION_MAIN": "0x01",
            "__STM32WLxx_HAL_VERSION_SUB1": "0x03",
            "__STM32WLxx_HAL_VERSION_SUB2": "0x00",
            "THREADX_MAJOR_VERSION": "6",
            "THREADX_MINOR_VERSION": "4",
            "THREADX_PATCH_VERSION": "0",
            "NETXDUO_MAJOR_VERSION": "6",
            "NETXDUO_MINOR_VERSION": "4",
            "NETXDUO_PATCH_VERSION": "1",
            "LFS_VERSION": "0x00020009",
            "LIBWOLFSSL_VERSION_STRING": '"5.7.2"',
        }
    )
    assert hal_fam == "STM32WL"
    assert versions == {
        "stm32_hal_wl": "1.3.0",
        "threadx": "6.4.0",
        "netxduo": "6.4.1",
        "littlefs": "2.9",
        "wolfssl": "5.7.2",
    }

    # Tier-2 header/source extraction
    hal_c = tmp_path / "stm32wbxx_hal.c"
    hal_c.write_text(
        "#define __STM32WBxx_HAL_VERSION_MAIN (0x01U)\n"
        "#define __STM32WBxx_HAL_VERSION_SUB1 (0x14U)\n"
        "#define __STM32WBxx_HAL_VERSION_SUB2 (0x02U)\n",
        encoding="utf-8",
    )
    inc = tmp_path / "inc"
    (inc / "wolfssl").mkdir(parents=True)
    (inc / "tx_api.h").write_text(
        "#define THREADX_MAJOR_VERSION 6\n"
        "#define THREADX_MINOR_VERSION 2\n"
        "#define THREADX_PATCH_VERSION 1\n",
        encoding="utf-8",
    )
    (inc / "nx_api.h").write_text(
        "#define NETXDUO_MAJOR_VERSION 6\n"
        "#define NETXDUO_MINOR_VERSION 2\n"
        "#define NETXDUO_PATCH_VERSION 0\n",
        encoding="utf-8",
    )
    (inc / "lfs.h").write_text("#define LFS_VERSION 0x00020009\n", encoding="utf-8")
    (inc / "wolfssl" / "version.h").write_text(
        '#define LIBWOLFSSL_VERSION_STRING "5.6.6"\n', encoding="utf-8"
    )
    compile_hits, _ = scan_headers_for_versions(include_dirs=[inc], compiled_files=[hal_c])
    assert [h.version for h in compile_hits["stm32_hal_wb"]] == ["1.20.2"]
    assert [h.version for h in compile_hits["threadx"]] == ["6.2.1"]
    assert [h.version for h in compile_hits["netxduo"]] == ["6.2.0"]
    assert [h.version for h in compile_hits["littlefs"]] == ["2.9"]
    assert [h.version for h in compile_hits["wolfssl"]] == ["5.6.6"]


def test_sbsfu_and_wolfssl_recognized_in_annex_i_checks(tmp_path: Path) -> None:
    elf = ElfInfo(
        path=tmp_path / "fw.elf",
        size_bytes=1024,
        sha256="a" * 64,
        sha512="b" * 128,
        defined_symbols={
            "SE_VerifyHeaderSignature": ("08001000", "T"),
            "wolfSSL_Init": ("08002000", "T"),
        },
    )
    comps = [
        DetectedComponent(
            id="st_sbsfu",
            name="STM32Cube SBSFU",
            version="2.6.0",
            version_raw="2.6.0",
            provenance="compile-db-header",
            evidence="sbsfu",
            supplier_name="STMicroelectronics",
            supplier_url="https://www.st.com",
            license_spdx="BSD-3-Clause",
        ),
        DetectedComponent(
            id="wolfssl",
            name="wolfSSL",
            version="5.7.2",
            version_raw="5.7.2",
            provenance="dwarf-macro",
            evidence="elf",
            supplier_name="wolfSSL Inc.",
            supplier_url="https://www.wolfssl.com",
            license_spdx="GPL-2.0-or-later",
        ),
    ]
    checks = _evaluate_checks(
        ProjectConfig(),
        elf,
        [BinaryArtifact(tmp_path / "fw.bin", "fw.bin", 512, "c" * 64, "d" * 128)],
        None,
        None,
        None,
        ConfigSecurityFindings(),
        comps,
        [],
    )
    by_ref = {c.ref: c for c in checks}
    assert by_ref["Annex I, Part I(2)(c)"].status == "PASS"
    assert "SBSFU" in by_ref["Annex I, Part I(2)(c)"].evidence
    assert by_ref["Annex I, Part I(2)(e)"].status == "PASS"
    assert by_ref["Annex I, Part I(2)(f)"].status == "PASS"
    assert by_ref["Annex I, Part II(7)"].status == "PASS"


def test_committed_sample_output_is_signed_valid_and_sanitized() -> None:
    sbom_path = SAMPLE_DIR / "sbom.cdx.json"
    assert sbom_path.is_file()
    report = validate_sbom(sbom_path, require_signature=True)
    assert report.passed_required is True, [c for c in report.required_failures]
    assert sum(1 for c in report.checks if c.required) == 12

    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    errors = sorted(_load_cdx_16_validator().iter_errors(data), key=lambda e: list(e.path))
    assert errors == [], [(list(e.path), e.message) for e in errors]

    for p in SAMPLE_DIR.rglob("*"):
        if p.is_file():
            txt = p.read_text(encoding="utf-8")
            assert "/home/antigravity" not in txt, f"Leaked path in {p}"
