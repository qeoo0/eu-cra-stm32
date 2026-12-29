"""Header version scanner and static security-configuration auditor.

Enforces strict provenance separation between:
  - compile-db-header (Tier 2): only headers/sources reachable from
    compile_commands.json / .map linked object paths (immune to shadow trees)
  - source-fallback (Tier 4): whole source directory scan used only if higher
    tiers produced no version

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIR_NAMES = {"build", "_deps", "tests", "test", "unit_tests", ".git", "__pycache__"}

SECRET_PATTERNS = (
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----")),
    (
        "hardcoded_credential",
        re.compile(
            r'(?i)(?:WIFI_PASS(?:WORD)?|MQTT_PASS(?:WORD)?|API_KEY|AUTH_TOKEN|ADMIN_PASS(?:WORD)?)\s*(?:=|\s)\s*"([^"\n]{4,})"'
        ),
    ),
)

UNCOMMENTED_DEFINE_RE = re.compile(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(.*))?$")
UNCOMMENTED_UNDEF_RE = re.compile(r"^\s*#undef\s+([A-Za-z_][A-Za-z0-9_]*)\b")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)


@dataclass(frozen=True)
class VersionHit:
    component_id: str
    version: str
    source_path: str
    provenance: str  # "compile-db-header" | "dwarf-cu-header" | "source-fallback"


@dataclass
class ConfigSecurityFindings:
    freertos_config_paths: list[str] = field(default_factory=list)
    lwipopts_paths: list[str] = field(default_factory=list)
    mbedtls_config_paths: list[str] = field(default_factory=list)
    mcuboot_config_paths: list[str] = field(default_factory=list)
    freertos_stack_overflow_check: str | None = None
    freertos_enable_mpu: str | None = None
    freertos_has_assert: bool = False
    lwip_enabled_features: dict[str, str] = field(default_factory=dict)
    mbedtls_weak_defines: list[str] = field(default_factory=list)
    active_defines: dict[str, dict[str, str]] = field(default_factory=dict)
    explicit_undefs: dict[str, set[str]] = field(default_factory=dict)
    standalone_headers: set[str] = field(default_factory=set)
    secret_hits: list[dict[str, str]] = field(default_factory=list)


def _record_hit(
    bucket: dict[str, list[VersionHit]],
    cid: str,
    version: str,
    src_path: Path,
    provenance: str,
) -> None:
    s_path = str(src_path)
    items = bucket.setdefault(cid, [])
    if not any(h.version == version and h.source_path == s_path for h in items):
        items.append(VersionHit(cid, version, s_path, provenance))


def _probe_single_file(
    p: Path, bucket: dict[str, list[VersionHit]], provenance: str
) -> None:
    if not p.is_file():
        return
    name = p.name
    try:
        txt = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    if name == "task.h":
        m = re.search(r'#define\s+tskKERNEL_VERSION_NUMBER\s+"([^"]+)"', txt)
        if m:
            _record_hit(bucket, "freertos", m.group(1), p, provenance)
    elif name == "init.h" and "lwip" in str(p).lower():
        maj = re.search(r"#define\s+LWIP_VERSION_MAJOR\s+(\d+)", txt)
        mnr = re.search(r"#define\s+LWIP_VERSION_MINOR\s+(\d+)", txt)
        rev = re.search(r"#define\s+LWIP_VERSION_REVISION\s+(\d+)", txt)
        if maj and mnr and rev:
            _record_hit(
                bucket,
                "lwip",
                f"{maj.group(1)}.{mnr.group(1)}.{rev.group(1)}",
                p,
                provenance,
            )
    elif name in ("version.h", "build_info.h") and "mbedtls" in str(p).lower():
        m = re.search(r'#define\s+MBEDTLS_VERSION_STRING\s+"([^"]+)"', txt)
        if m:
            _record_hit(bucket, "mbedtls", m.group(1), p, provenance)
    elif name == "mongoose.h":
        m = re.search(r'#define\s+MG_VERSION\s+"([^"]+)"', txt)
        if m:
            _record_hit(bucket, "mongoose", m.group(1), p, provenance)
    elif name == "core_json.h":
        m = re.search(r'#define\s+JSON_VERSION\s+"([^"]+)"', txt)
        if not m:
            m = re.search(r"coreJSON\s+v?(\d+\.\d+\.\d+)", txt)
        if m:
            _record_hit(bucket, "corejson", m.group(1), p, provenance)
    elif name == "cmsis_os2.h":
        m = re.search(r"\$Revision:\s*V?(\d+\.\d+\.\d+)", txt)
        if m:
            _record_hit(bucket, "cmsis_rtos2", m.group(1), p, provenance)
    elif name == "ff.h":
        m = re.search(r"FatFs[^\n]*?\bR(\d+\.\d+[a-z]?)", txt)
        if m:
            _record_hit(bucket, "fatfs", m.group(1), p, provenance)
    elif name == "lwrb.h":
        m = re.search(r"Version:\s*v?(\d+\.\d+\.\d+)", txt)
        if m:
            _record_hit(bucket, "lwrb", m.group(1), p, provenance)
    elif name == "version.txt" and p.parent.name.lower() == "zenoh-pico":
        for line in txt.splitlines():
            s = line.strip()
            if s:
                m = re.match(r"^v?(\d+\.\d+\.\d+)", s)
                if m:
                    _record_hit(bucket, "zenoh_pico", m.group(1), p, provenance)
                break
    elif name == "VERSION" and "mcuboot" in str(p).lower() and "tinycrypt" not in str(p).lower():
        maj = re.search(r"^\s*VERSION_MAJOR\s*=\s*(\d+)", txt, re.M)
        mnr = re.search(r"^\s*VERSION_MINOR\s*=\s*(\d+)", txt, re.M)
        pat = re.search(r"^\s*PATCHLEVEL\s*=\s*(\d+)", txt, re.M)
        if maj and mnr and pat:
            extra_m = re.search(r"^\s*EXTRAVERSION\s*=\s*(\S+)", txt, re.M)
            ver = f"{maj.group(1)}.{mnr.group(1)}.{pat.group(1)}"
            if extra_m and extra_m.group(1):
                ver = f"{ver}-{extra_m.group(1)}"
            _record_hit(bucket, "mcuboot", ver, p, provenance)
    elif name == "__init__.py" and p.parent.name == "imgtool" and "mcuboot" in str(p).lower():
        m = re.search(r'imgtool_version\s*=\s*"([^"]+)"', txt)
        if m:
            _record_hit(bucket, "mcuboot", m.group(1), p, provenance)
    elif name == "tx_api.h":
        maj = re.search(r"#define\s+THREADX_MAJOR_VERSION\s+(\d+)", txt)
        mnr = re.search(r"#define\s+THREADX_MINOR_VERSION\s+(\d+)", txt)
        pat = re.search(r"#define\s+THREADX_PATCH_VERSION\s+(\d+)", txt)
        if maj and mnr and pat:
            _record_hit(
                bucket,
                "threadx",
                f"{maj.group(1)}.{mnr.group(1)}.{pat.group(1)}",
                p,
                provenance,
            )
    elif name == "nx_api.h":
        maj = re.search(r"#define\s+NETXDUO_MAJOR_VERSION\s+(\d+)", txt)
        mnr = re.search(r"#define\s+NETXDUO_MINOR_VERSION\s+(\d+)", txt)
        pat = re.search(r"#define\s+NETXDUO_PATCH_VERSION\s+(\d+)", txt)
        if maj and mnr and pat:
            _record_hit(
                bucket,
                "netxduo",
                f"{maj.group(1)}.{mnr.group(1)}.{pat.group(1)}",
                p,
                provenance,
            )
    elif name == "lfs.h":
        m = re.search(r"#define\s+LFS_VERSION\s+(0x[0-9a-fA-F]+|\d+)", txt)
        if m:
            lfs_val = int(m.group(1), 0)
            _record_hit(
                bucket,
                "littlefs",
                f"{lfs_val >> 16}.{lfs_val & 0xFFFF}",
                p,
                provenance,
            )
    elif name == "version.h" and (
        "wolfssl" in str(p).lower() or "LIBWOLFSSL_VERSION_STRING" in txt
    ):
        m = re.search(r'#define\s+LIBWOLFSSL_VERSION_STRING\s+"([^"]+)"', txt)
        if m:
            _record_hit(bucket, "wolfssl", m.group(1), p, provenance)
    elif re.match(r"^stm32([a-z]\d|w[bl])xx_hal\.c$", name, re.I):
        fam = re.match(r"^stm32([a-z]\d|w[bl])xx_hal\.c$", name, re.I).group(1).lower()
        m_main = re.search(
            r"#define\s+__STM32\w+_HAL_VERSION_MAIN\s+\(?(0x[0-9a-fA-F]+|\d+)", txt
        )
        m_s1 = re.search(
            r"#define\s+__STM32\w+_HAL_VERSION_SUB1\s+\(?(0x[0-9a-fA-F]+|\d+)", txt
        )
        m_s2 = re.search(
            r"#define\s+__STM32\w+_HAL_VERSION_SUB2\s+\(?(0x[0-9a-fA-F]+|\d+)", txt
        )
        if m_main and m_s1 and m_s2:
            vals = [int(x.group(1), 0) for x in (m_main, m_s1, m_s2)]
            _record_hit(
                bucket,
                f"stm32_hal_{fam}",
                f"{vals[0]}.{vals[1]}.{vals[2]}",
                p,
                provenance,
            )


def scan_headers_for_versions(
    include_dirs: list[Path] | None = None,
    compiled_files: list[Path] | None = None,
    fallback_source_dir: Path | None = None,
    tier2_provenance: str = "compile-db-header",
) -> tuple[dict[str, list[VersionHit]], dict[str, list[VersionHit]]]:
    """Return (tier2_hits, fallback_hits)."""
    compile_hits: dict[str, list[VersionHit]] = {}

    # Tier 2: check exact compiled files and known header subpaths inside include_dirs.
    for cf in compiled_files or []:
        if re.match(r"^stm32([a-z]\d|w[bl])xx_hal\.c$", cf.name, re.I) or cf.name in (
            "mongoose.h",
        ):
            _probe_single_file(cf, compile_hits, tier2_provenance)

    rel_header_candidates = (
        "task.h",
        "lwip/init.h",
        "init.h",
        "mbedtls/version.h",
        "mbedtls/build_info.h",
        "wolfssl/version.h",
        "version.h",
        "build_info.h",
        "mongoose.h",
        "core_json.h",
        "cmsis_os2.h",
        "ff.h",
        "lwrb/lwrb.h",
        "lwrb.h",
        "tx_api.h",
        "nx_api.h",
        "lfs.h",
    )
    for inc_dir in include_dirs or []:
        if not inc_dir.exists():
            continue
        for rel in rel_header_candidates:
            cand = inc_dir / rel
            if cand.exists():
                _probe_single_file(cand, compile_hits, tier2_provenance)

        # Anchored library-root metadata files strictly scoped to active include dirs.
        inc_l = str(inc_dir).lower()
        if "zenoh" in inc_l or (inc_dir / "zenoh-pico.h").is_file():
            zp_ver = inc_dir.parent / "version.txt"
            if zp_ver.is_file():
                _probe_single_file(zp_ver, compile_hits, tier2_provenance)

        if "mcuboot" in inc_l or (inc_dir / "bootutil" / "bootutil.h").is_file():
            anc = inc_dir
            for _ in range(5):
                zephyr_ver = anc / "boot" / "zephyr" / "VERSION"
                imgtool_init = anc / "scripts" / "imgtool" / "__init__.py"
                if zephyr_ver.is_file():
                    _probe_single_file(zephyr_ver, compile_hits, tier2_provenance)
                    break
                if imgtool_init.is_file():
                    _probe_single_file(imgtool_init, compile_hits, tier2_provenance)
                    break
                if anc.parent == anc:
                    break
                anc = anc.parent

    # Tier 4: fallback whole-tree scan (skipping build/tests).
    fallback_hits: dict[str, list[VersionHit]] = {}
    if fallback_source_dir and fallback_source_dir.exists():
        target_names = {
            "task.h",
            "init.h",
            "version.h",
            "build_info.h",
            "mongoose.h",
            "core_json.h",
            "cmsis_os2.h",
            "ff.h",
            "lwrb.h",
            "tx_api.h",
            "nx_api.h",
            "lfs.h",
            "version.txt",
            "VERSION",
        }
        hal_re = re.compile(r"^stm32([a-z]\d|w[bl])xx_hal\.c$", re.I)
        for p in fallback_source_dir.rglob("*"):
            if not p.is_file():
                continue
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            if p.name in target_names or hal_re.match(p.name):
                _probe_single_file(p, fallback_hits, "source-fallback")

    return compile_hits, fallback_hits


def _read_header_meta(path: Path) -> tuple[dict[str, str], set[str], bool]:
    """Return (defines, undefs, is_standalone_without_includes)."""
    defs: dict[str, str] = {}
    undefs: set[str] = set()
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return defs, undefs, False
    cleaned = BLOCK_COMMENT_RE.sub("", raw)
    has_include = False
    for line in cleaned.splitlines():
        no_line_comment = line.split("//", 1)[0]
        if re.match(r"^\s*#\s*include\b", no_line_comment):
            has_include = True
            continue
        m_undef = UNCOMMENTED_UNDEF_RE.match(no_line_comment)
        if m_undef:
            name = m_undef.group(1)
            defs.pop(name, None)
            undefs.add(name)
            continue
        m = UNCOMMENTED_DEFINE_RE.match(no_line_comment)
        if m:
            name = m.group(1)
            val = (m.group(2) or "1").strip()
            defs[name] = val
            undefs.discard(name)
    return defs, undefs, (not has_include)


def _read_defines(path: Path) -> dict[str, str]:
    defs, _, _ = _read_header_meta(path)
    return defs


def scan_security_configs(
    include_dirs: list[Path] | None = None,
    source_dir: Path | None = None,
    explicit_config_files: list[Path] | None = None,
) -> ConfigSecurityFindings:
    findings = ConfigSecurityFindings()
    weak_mbedtls_names = (
        "MBEDTLS_MD5_C",
        "MBEDTLS_SHA1_C",
        "MBEDTLS_DES_C",
        "MBEDTLS_ARC4_C",
        "MBEDTLS_SSL_PROTO_TLS1",
        "MBEDTLS_SSL_PROTO_TLS1_1",
    )
    lwip_feature_names = (
        "LWIP_HTTPD",
        "LWIP_SNMP",
        "LWIP_TELNET",
        "LWIP_DNS",
        "LWIP_IPV6",
        "LWIP_DHCP",
    )

    candidate_files: dict[str, set[Path]] = {
        "freertos": set(),
        "lwip": set(),
        "mbedtls": set(),
        "mcuboot": set(),
    }
    name_to_bucket = (
        ("FreeRTOSConfig.h", "freertos"),
        ("lwipopts.h", "lwip"),
        ("mbedtls_config.h", "mbedtls"),
        ("mcuboot_config.h", "mcuboot"),
    )

    for fp in explicit_config_files or []:
        if not fp.is_file():
            continue
        for fname, bucket in name_to_bucket:
            if fp.name == fname:
                candidate_files[bucket].add(fp.resolve())

    for inc in include_dirs or []:
        if not inc.exists():
            continue
        for fname, bucket in name_to_bucket:
            fp = inc / fname
            if fp.is_file():
                candidate_files[bucket].add(fp.resolve())
            fp_sub = inc / "mcuboot_config" / fname
            if bucket == "mcuboot" and fp_sub.is_file():
                candidate_files[bucket].add(fp_sub.resolve())

    if source_dir and source_dir.exists() and not any(candidate_files.values()):
        for p in source_dir.rglob("*.h"):
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            for fname, bucket in name_to_bucket:
                if p.name == fname:
                    candidate_files[bucket].add(p.resolve())

    def _record_bucket(bucket: str, fp: Path, defs: dict[str, str], undefs: set[str], standalone: bool) -> None:
        merged = findings.active_defines.setdefault(bucket, {})
        merged.update(defs)
        if undefs:
            u_set = findings.explicit_undefs.setdefault(bucket, set())
            u_set.update(undefs)
        for u in undefs:
            merged.pop(u, None)
        if standalone:
            # Mark bucket standalone only when a single self-contained header was found.
            if len(candidate_files[bucket]) == 1:
                findings.standalone_headers.add(bucket)

    for fp in sorted(candidate_files["freertos"]):
        findings.freertos_config_paths.append(str(fp))
        defs, undefs, standalone = _read_header_meta(fp)
        _record_bucket("freertos", fp, defs, undefs, standalone)
        if "configCHECK_FOR_STACK_OVERFLOW" in defs:
            findings.freertos_stack_overflow_check = defs["configCHECK_FOR_STACK_OVERFLOW"]
        if "configENABLE_MPU" in defs:
            findings.freertos_enable_mpu = defs["configENABLE_MPU"]
        if "configASSERT" in defs or any(k.startswith("configASSERT(") for k in defs):
            findings.freertos_has_assert = True
        else:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            if re.search(r"^\s*#define\s+configASSERT\s*\(", txt, re.M):
                findings.freertos_has_assert = True

    for fp in sorted(candidate_files["lwip"]):
        findings.lwipopts_paths.append(str(fp))
        defs, undefs, standalone = _read_header_meta(fp)
        _record_bucket("lwip", fp, defs, undefs, standalone)
        for feat in lwip_feature_names:
            if feat in defs:
                findings.lwip_enabled_features[feat] = defs[feat]

    for fp in sorted(candidate_files["mbedtls"]):
        findings.mbedtls_config_paths.append(str(fp))
        defs, undefs, standalone = _read_header_meta(fp)
        _record_bucket("mbedtls", fp, defs, undefs, standalone)
        for wk in weak_mbedtls_names:
            if wk in defs and defs[wk] != "0":
                entry = f"{wk} ({fp.name})"
                if entry not in findings.mbedtls_weak_defines:
                    findings.mbedtls_weak_defines.append(entry)

    for fp in sorted(candidate_files["mcuboot"]):
        findings.mcuboot_config_paths.append(str(fp))
        defs, undefs, standalone = _read_header_meta(fp)
        _record_bucket("mcuboot", fp, defs, undefs, standalone)

    # Lightweight hardcoded secret scan in app/Core directories only (avoid vendor test fixtures).
    if source_dir and source_dir.exists():
        app_roots = [
            source_dir / sub
            for sub in ("Core", "app", "Src", "Inc", "main")
            if (source_dir / sub).exists()
        ]
        if not app_roots:
            app_roots = [source_dir]
        for root in app_roots:
            for p in root.rglob("*"):
                if not p.is_file() or p.suffix not in (".c", ".h", ".cpp", ".hpp"):
                    continue
                if any(part in SKIP_DIR_NAMES or part in ("Drivers", "Middlewares", "libs") for part in p.parts):
                    continue
                if p.stat().st_size > 512_000:
                    continue
                try:
                    txt = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for kind, pat in SECRET_PATTERNS:
                    m = pat.search(txt)
                    if m:
                        findings.secret_hits.append(
                            {
                                "kind": kind,
                                "file": str(p),
                            }
                        )
                        if len(findings.secret_hits) >= 20:
                            return findings

    return findings
