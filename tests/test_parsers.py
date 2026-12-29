"""Unit tests for .ioc, .map, and advisory version-range parsers."""

from __future__ import annotations

from pathlib import Path

import pytest

from cra_stm32.advisories import normalize_version, normalize_version_string, version_in_range
from cra_stm32.parsers import parse_ioc, parse_map

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = REPO_ROOT / "testbed" / "artifacts"


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32h5-zenoh-lwip" / "firmware.ioc").exists(),
    reason="local compiled testbed artifact not present",
)
def test_parse_ioc_stm32h5() -> None:
    ioc_path = ARTIFACTS / "stm32h5-zenoh-lwip" / "firmware.ioc"
    info = parse_ioc(ioc_path)
    assert info.device_id == "STM32H563ZITx"
    assert info.family == "STM32H5"
    assert info.firmware_package == "STM32Cube FW_H5 V1.4.0"
    assert info.trustzone_context == "TrustZoneDisabled"
    assert "ETH" in info.enabled_ips
    assert "IWDG" in info.enabled_ips


def test_parse_map_synthetic_single_and_wrapped(tmp_path: Path) -> None:
    map_file = tmp_path / "synthetic.map"
    map_file.write_text(
        "\n".join(
            [
                "Archive member included to satisfy reference by file (symbol)",
                "libfreertos.a(tasks.o)        main.o (vTaskStartScheduler)",
                "",
                "Allocating common symbols",
                "",
                "Discarded input sections",
                " .text.foo_single 0x00000000 0x24 Core/Src/foo.o",
                " .text.bar_wrapped_very_long_name",
                "                0x00000000 0x40 Middlewares/lwip/api/bar.o",
                " .text.baz_func.isra.0 0x00000000 0x10 Middlewares/mbedtls/baz.o",
                "",
                "Memory Configuration",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    info = parse_map(map_file)
    assert info.archive_members == {"libfreertos.a": 1}
    assert info.discarded_total == 3
    assert info.discarded_text_count == 3
    assert "foo_single" in info.discarded_symbols
    assert info.discarded_symbols["foo_single"].line_number == 7
    assert "bar_wrapped_very_long_name" in info.discarded_symbols
    assert info.discarded_symbols["bar_wrapped_very_long_name"].line_number == 9
    assert "baz_func" in info.discarded_symbols


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32f4-mongoose-minimal" / "firmware.map").exists(),
    reason="local compiled testbed artifact not present",
)
def test_parse_map_real_mongoose_tmp_objects() -> None:
    map_path = ARTIFACTS / "stm32f4-mongoose-minimal" / "firmware.map"
    info = parse_map(map_path)
    assert info.has_tmp_objects is True
    assert info.discarded_by_component.get("mongoose", 0) > 100
    assert "mg_md5_transform" in info.discarded_symbols
    assert "mg_sha1_transform" in info.discarded_symbols


@pytest.mark.skipif(
    not (ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_boot.map").exists(),
    reason="local compiled testbed artifact not present",
)
def test_parse_map_real_can_sniffer_boot() -> None:
    map_path = ARTIFACTS / "stm32h7-can-sniffer" / "SPI_FullDuplex_ComDMA_CM7_boot.map"
    info = parse_map(map_path)
    assert "mbedtls_aes_xts_init" in info.discarded_symbols
    assert info.discarded_by_component.get("mbedtls", 0) > 100
    assert info.discarded_by_component.get("mcuboot", 0) > 100


def test_version_normalization_and_ranges() -> None:
    assert normalize_version("V10.6.2") == (10, 6, 2)
    assert normalize_version("V11.1.0+") == (11, 1, 0)
    assert normalize_version("v2.1.2_20260921") == (2, 1, 2)
    assert normalize_version("mbed-tls-v2.16.2") == (2, 16, 2)
    assert normalize_version_string("V11.1.0+") == "11.1.0+"
    assert normalize_version_string("V10.6.2") == "10.6.2"

    assert version_in_range("V10.6.1", "<= 10.6.1") is True
    assert version_in_range("V10.6.2", "<= 10.6.1") is False
    assert version_in_range("V11.1.0+", "<= 10.6.1") is False
    assert version_in_range("2.1.2", ">= 2.1.0, <= 2.1.2") is True
    assert version_in_range("2.1.3", ">= 2.1.0, <= 2.1.2") is False
    assert version_in_range("2.2.1", "== 2.2.1") is True
    assert version_in_range("2.2.2", "== 2.2.1") is False
