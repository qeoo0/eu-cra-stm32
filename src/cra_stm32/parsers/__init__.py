"""Build-artifact parsers for STM32Cube + FreeRTOS firmware.

Engineering readiness tool — not legal advice.
"""

from .compile_db import CompileDbInfo, parse_compile_db
from .elf_parser import ElfInfo, hash_file, parse_elf
from .ioc_parser import IocInfo, parse_ioc
from .map_parser import DiscardedSection, MapInfo, parse_map
from .source_scanner import (
    ConfigSecurityFindings,
    VersionHit,
    scan_headers_for_versions,
    scan_security_configs,
)

__all__ = [
    "CompileDbInfo",
    "ConfigSecurityFindings",
    "DiscardedSection",
    "ElfInfo",
    "IocInfo",
    "MapInfo",
    "VersionHit",
    "hash_file",
    "parse_compile_db",
    "parse_elf",
    "parse_ioc",
    "parse_map",
    "scan_headers_for_versions",
    "scan_security_configs",
]
