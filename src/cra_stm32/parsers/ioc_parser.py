"""STM32CubeMX .ioc project metadata parser.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class IocInfo:
    path: Path
    device_id: str | None = None
    cpn: str | None = None
    family: str | None = None
    firmware_package: str | None = None
    trustzone_context: str | None = None
    enabled_ips: list[str] = field(default_factory=list)
    expansion_packs: dict[str, str] = field(default_factory=dict)


def parse_ioc(ioc_path: Path) -> IocInfo:
    if not ioc_path.exists():
        raise FileNotFoundError(f".ioc file not found: {ioc_path}")

    info = IocInfo(path=ioc_path)
    ips: set[str] = set()
    xcube_re = re.compile(r"^(X-CUBE-[A-Za-z0-9_-]+)\.([0-9]+\.[0-9]+(?:\.[0-9]+)?)$")

    for raw_line in ioc_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()

        if k == "ProjectManager.DeviceId" and v:
            info.device_id = v
        elif k == "Mcu.CPN" and v:
            info.cpn = v
        elif k == "Mcu.Family" and v:
            info.family = v
        elif k == "ProjectManager.FirmwarePackage" and v:
            info.firmware_package = v
        elif k == "Mcu.ContextProject" and v:
            info.trustzone_context = v
        elif re.match(r"^Mcu\.IP\d+$", k) and v:
            ips.add(v)
        elif k.startswith("VP_") and "X-CUBE-" in v:
            m = xcube_re.match(v)
            if m:
                info.expansion_packs[m.group(1)] = m.group(2)
        elif k.startswith("X-CUBE-"):
            pack_name = k.split(".", 1)[0]
            if re.match(r"^\d+\.\d+(?:\.\d+)?$", v):
                info.expansion_packs[pack_name] = v
            else:
                info.expansion_packs.setdefault(pack_name, "enabled")
        elif "X-CUBE-" in v:
            for m in re.finditer(r"(X-CUBE-[A-Za-z0-9_-]+)\.(\d+\.\d+(?:\.\d+)?)", v):
                info.expansion_packs[m.group(1)] = m.group(2)

    info.enabled_ips = sorted(ips)
    return info
