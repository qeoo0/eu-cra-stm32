"""Core firmware analyzer combining ELF, MAP, IOC, compile_db, and source evidence.

Resolves component versions with 4-tier provenance precedence and evaluates
all 13 Annex I Part I and 8 Annex I Part II engineering readiness checks.

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .advisories import Advisory, load_advisories, match_advisories, normalize_version_string
from .catalog import COMPONENT_CATALOG, FAMILY_TO_HAL_ID, ComponentSpec
from .config import ProjectConfig
from .parsers import (
    CompileDbInfo,
    ConfigSecurityFindings,
    ElfInfo,
    IocInfo,
    MapInfo,
    VersionHit,
    hash_file,
    parse_compile_db,
    parse_elf,
    parse_ioc,
    parse_map,
    scan_headers_for_versions,
    scan_security_configs,
)

WEAK_CRYPTO_SYMBOLS = (
    "md5_starts",
    "mbedtls_md5_init",
    "mbedtls_md5",
    "mg_md5_transform",
    "sha1_starts",
    "mbedtls_sha1_init",
    "mbedtls_sha1",
    "mg_sha1_transform",
    "mbedtls_des_init",
    "mbedtls_des_crypt_ecb",
    "mbedtls_arc4_init",
    "arc4_crypt",
)


@dataclass
class BinaryArtifact:
    path: Path
    name: str
    size_bytes: int
    sha256: str
    sha512: str
    is_signed: bool = False
    is_encrypted: bool = False


@dataclass
class DetectedComponent:
    id: str
    name: str
    version: str  # canonical string or "unknown"
    version_raw: str | None
    provenance: str  # dwarf-macro | compile-db-header | ioc-metadata | source-fallback | unknown
    evidence: str
    supplier_name: str
    supplier_url: str
    license_spdx: str
    purl: str | None = None
    cpe: str | None = None
    legacy_cpe: str | None = None
    linked_symbols: list[str] = field(default_factory=list)
    discarded_map_sections: int = 0
    conflict_note: str | None = None
    deployment_form: str = "statically-linked-into-firmware"
    notes: str = ""


@dataclass
class CheckResult:
    part: str  # "Part I" | "Part II"
    ref: str
    title: str
    status: str  # "PASS" | "WARN" | "FAIL" | "MANUAL"
    evidence: str
    recommendation: str


@dataclass
class VexFinding:
    cve_id: str
    component_id: str
    component_name: str
    component_version: str
    severity: str
    cvss: float | None
    module: str
    summary: str
    fixed_version: str
    status: str  # "under_investigation" | "not_affected"
    justification: str | None
    impact_statement: str
    linked_symbols: list[str] = field(default_factory=list)
    discarded_evidence: list[dict[str, Any]] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    config: ProjectConfig
    elf: ElfInfo
    binaries: list[BinaryArtifact]
    map_info: MapInfo | None
    ioc_info: IocInfo | None
    compile_db: CompileDbInfo | None
    security_configs: ConfigSecurityFindings
    components: list[DetectedComponent]
    checks: list[CheckResult]
    vex_findings: list[VexFinding] = field(default_factory=list)
    source_dir: Path | None = None
    online_nvd_used: bool = False
    online_warnings: list[str] = field(default_factory=list)


def _detect_linked_component_ids(
    elf: ElfInfo, map_info: MapInfo | None, ioc_info: IocInfo | None
) -> tuple[list[str], dict[str, list[str]]]:
    syms = elf.defined_symbols
    linked: list[str] = []
    sym_hits: dict[str, list[str]] = {}

    hal_id: str | None = None
    if elf.detected_hal_family:
        hal_id = FAMILY_TO_HAL_ID.get(elf.detected_hal_family)
    if not hal_id and ioc_info and ioc_info.family:
        hal_id = FAMILY_TO_HAL_ID.get(ioc_info.family.upper())
    if not hal_id and map_info:
        for obj in map_info.linked_object_paths:
            m = re.search(r"stm32([a-z]\d|w[bl])xx_hal", obj, re.I)
            if m:
                cand = f"stm32_hal_{m.group(1).lower()}"
                if cand in COMPONENT_CATALOG:
                    hal_id = cand
                    break

    for cid, spec in COMPONENT_CATALOG.items():
        if cid.startswith("stm32_hal_"):
            if hal_id and cid != hal_id:
                continue
        if cid == "cmsis_device_f4" and hal_id != "stm32_hal_f4":
            continue

        hits = [s for s in spec.symbol_probes if s in syms]
        if not hits and spec.symbol_prefixes:
            for pfx in spec.symbol_prefixes:
                pfx_hits = sorted(s for s in syms if s.startswith(pfx))[:5]
                if pfx_hits:
                    hits.extend(pfx_hits)
                    break

        if hits:
            # Avoid adding cmsis_device_f4 if stm32_hal_f4 already covers HAL unless SystemInit uniquely needed
            if cid == "cmsis_device_f4" and "stm32_hal_f4" in linked:
                continue
            linked.append(cid)
            sym_hits[cid] = hits

    return linked, sym_hits


def _resolve_version(
    cid: str,
    elf: ElfInfo,
    compile_hits: dict[str, list[VersionHit]],
    fallback_hits: dict[str, list[VersionHit]],
    ioc_info: IocInfo | None,
) -> tuple[str, str | None, str, str, str | None]:
    """Return (canonical_version, raw_version, provenance, evidence, conflict_note)."""
    # Tier 1: DWARF macro embedded directly in linked ELF
    if cid in elf.dwarf_versions:
        raw = elf.dwarf_versions[cid]
        norm = normalize_version_string(raw) or raw
        return norm, raw, "dwarf-macro", f"{elf.path.name} (.debug_macro)", None

    # Tier 2: Headers reachable via compile_commands.json / .map linked object dirs
    if cid in compile_hits and compile_hits[cid]:
        uniq = sorted({h.version for h in compile_hits[cid]})
        src = compile_hits[cid][0].source_path
        if len(uniq) == 1:
            raw = uniq[0]
            norm = normalize_version_string(raw) or raw
            return norm, raw, "compile-db-header", src, None
        return (
            "unknown",
            None,
            "compile-db-header",
            src,
            f"Conflicting versions in compile paths: {uniq}",
        )

    # Tier 3: CubeMX .ioc metadata (e.g. STM32Cube firmware pack / precompiled X-CUBE-*)
    if ioc_info and ioc_info.firmware_package and cid.startswith("stm32_hal_"):
        m = re.search(r"V?(\d+\.\d+\.\d+)", ioc_info.firmware_package)
        if m:
            raw = m.group(1)
            return (
                raw,
                raw,
                "ioc-metadata",
                f"{ioc_info.path.name}: ProjectManager.FirmwarePackage={ioc_info.firmware_package}",
                None,
            )

    # Tier 4: Fallback source-tree scan (only when Tiers 1-3 did not resolve)
    if cid in fallback_hits and fallback_hits[cid]:
        uniq = sorted({h.version for h in fallback_hits[cid]})
        src = fallback_hits[cid][0].source_path
        if len(uniq) == 1:
            raw = uniq[0]
            norm = normalize_version_string(raw) or raw
            return norm, raw, "source-fallback", src, None
        return (
            "unknown",
            None,
            "source-fallback",
            src,
            f"Shadow-tree conflict (no DWARF/compile_db match): {uniq}",
        )

    return "unknown", None, "unknown", "No version macro or metadata found", None


def _build_identifiers(
    spec: ComponentSpec, version: str
) -> tuple[str | None, str | None, str | None]:
    if not version or version == "unknown":
        return None, None, None
    cpe_ver = version.rstrip("+")
    purl = spec.purl_template.format(version=cpe_ver) if spec.purl_template else None
    cpe = spec.cpe_template.format(version=cpe_ver) if spec.cpe_template else None
    legacy_cpe = (
        spec.legacy_cpe_template.format(version=cpe_ver)
        if spec.legacy_cpe_template
        else None
    )
    return purl, cpe, legacy_cpe


def _evaluate_advisories_internal(
    components: list[DetectedComponent],
    elf: ElfInfo,
    map_info: MapInfo | None,
    advisories: list[Advisory] | None = None,
) -> list[VexFinding]:
    db = advisories if advisories is not None else load_advisories()
    findings: list[VexFinding] = []
    for comp in components:
        matched = match_advisories(comp.id, comp.version, db)
        for adv in matched:
            linked_syms = [s for s in adv.symbols if s in elf.defined_symbols]
            if linked_syms:
                addrs = ", ".join(
                    f"{s}@0x{elf.defined_symbols[s][0]}" for s in linked_syms
                )
                findings.append(
                    VexFinding(
                        cve_id=adv.id,
                        component_id=comp.id,
                        component_name=comp.name,
                        component_version=comp.version,
                        severity=adv.severity,
                        cvss=adv.cvss,
                        module=adv.module,
                        summary=adv.summary,
                        fixed_version=adv.fixed_version,
                        status="under_investigation",
                        justification=None,
                        impact_statement=(
                            f"Affected symbol(s) linked in {elf.path.name}: {addrs}. "
                            "Manual exploitability/reachability triage required (Article 14 24h/72h workflow)."
                        ),
                        linked_symbols=linked_syms,
                        references=list(adv.references),
                    )
                )
                continue

            discarded_hits: list[dict[str, Any]] = []
            if map_info:
                for s in adv.symbols:
                    if s in map_info.discarded_symbols:
                        ds = map_info.discarded_symbols[s]
                        discarded_hits.append(
                            {
                                "symbol": s,
                                "section": ds.section,
                                "object": ds.object_path,
                                "line": ds.line_number,
                            }
                        )
            if discarded_hits:
                ev = "; ".join(
                    f"{d['section']} ({d['object']}, map line {d['line']})"
                    for d in discarded_hits
                )
                impact = (
                    f"Vulnerable symbol(s) discarded by GNU ld --gc-sections in "
                    f"{map_info.path.name}: {ev}."
                )
            else:
                impact = (
                    f"Vulnerable symbol(s) ({', '.join(adv.symbols)}) are absent from "
                    f"{elf.path.name} symbol table (module not compiled/linked)."
                )
            findings.append(
                VexFinding(
                    cve_id=adv.id,
                    component_id=comp.id,
                    component_name=comp.name,
                    component_version=comp.version,
                    severity=adv.severity,
                    cvss=adv.cvss,
                    module=adv.module,
                    summary=adv.summary,
                    fixed_version=adv.fixed_version,
                    status="not_affected",
                    justification="vulnerable_code_not_present",
                    impact_statement=impact,
                    discarded_evidence=discarded_hits,
                    references=list(adv.references),
                )
            )
    return findings


def _evaluate_checks(
    config: ProjectConfig,
    elf: ElfInfo,
    binaries: list[BinaryArtifact],
    map_info: MapInfo | None,
    ioc_info: IocInfo | None,
    compile_db: CompileDbInfo | None,
    sec: ConfigSecurityFindings,
    components: list[DetectedComponent],
    vex_findings: list[VexFinding],
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    comp_ids = {c.id for c in components}
    open_cves = [v for v in vex_findings if v.status != "not_affected"]
    not_affected_cves = [v for v in vex_findings if v.status == "not_affected"]

    # --- Annex I Part I (13 requirements) ---
    # (a) No known exploitable vulnerabilities
    if open_cves:
        cve_list = ", ".join(f"{v.cve_id} ({v.component_name} {v.component_version})" for v in open_cves)
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(a)",
                "No known exploitable vulnerabilities",
                "WARN",
                f"{len(open_cves)} advisory match(es) have linked symbols (under_investigation): {cve_list}; {len(not_affected_cves)} triaged not_affected.",
                "Upgrade affected libraries or document verified exploitability/mitigation rationale in vex.openvex.json before market placement.",
            )
        )
    else:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(a)",
                "No known exploitable vulnerabilities",
                "PASS",
                f"0 linked advisory matches in offline rulebook ({len(not_affected_cves)} matched CVE(s) proven not_affected via ELF/MAP).",
                "Supplement curated offline DB with live NVD/OSV/ST PSIRT feeds prior to release.",
            )
        )

    # (b) Secure by default & factory reset
    b_issues = []
    if sec.secret_hits:
        b_issues.append(f"{len(sec.secret_hits)} potential hardcoded secret/key hit(s)")
    if compile_db and compile_db.has_ndebug and elf.has_debug_macro:
        b_issues.append(f"{elf.path.name} built with NDEBUG yet retains -g3 DWARF macro sections")
    if not config.has_factory_reset:
        b_issues.append("has_factory_reset=false in config")
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(b)",
            "Secure by default & factory reset",
            "FAIL" if sec.secret_hits else ("WARN" if b_issues else "PASS"),
            "; ".join(b_issues) if b_issues else "No hardcoded secrets found; factory reset declared.",
            "Remove hardcoded secrets/credentials, strip debug symbols from shipping ELF/images where appropriate, and document factory-reset flow.",
        )
    )

    # (c) Security updates
    has_signed_bin = any(b.is_signed for b in binaries)
    has_mcuboot = "mcuboot" in comp_ids
    has_sbsfu = "st_sbsfu" in comp_ids
    has_secure_boot = has_mcuboot or has_sbsfu
    if has_secure_boot or has_signed_bin:
        ev = []
        if has_mcuboot:
            ev.append("MCUboot linked")
        if has_sbsfu:
            ev.append("STM32Cube SBSFU linked")
        if has_signed_bin:
            ev.append("signed binary artifact present")
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(c)",
                "Addressable via security updates",
                "PASS",
                "; ".join(ev),
                "Document update notification, user opt-out/postpone behavior, and anti-rollback counter policy in Annex VII.",
            )
        )
    else:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(c)",
                "Addressable via security updates",
                "WARN",
                "No bootloader (MCUboot/SBSFU/STiRoT) or signed image artifact detected in supplied inputs.",
                "If bootloader is a separate ELF/project, scan it too; otherwise document secure update architecture (e.g., MCUboot/SBSFU/STiRoT).",
            )
        )

    # (d) Unauthorized access protection
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(d)",
            "Protection from unauthorised access",
            "MANUAL",
            "Authentication/RBAC policies cannot be proven from ELF/MAP alone.",
            "Verify authentication on all network/debug/local interfaces and document unauthorised-access event reporting.",
        )
    )

    # (e) Confidentiality of data / state-of-the-art crypto
    weak_syms = sorted(s for s in WEAK_CRYPTO_SYMBOLS if s in elf.defined_symbols)
    weak_items = list(weak_syms) + list(sec.mbedtls_weak_defines)
    if weak_items:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(e)",
                "Confidentiality & state-of-the-art crypto",
                "WARN",
                f"Weak/legacy crypto indicator(s): {', '.join(weak_items[:10])}",
                "Confirm weak algorithms (MD5/SHA-1/DES/RC4/TLS<1.2) are not used for security-sensitive transport or authentication; prefer TLS 1.2+/ECDSA/AES/SHA-256+.",
            )
        )
    elif "mbedtls" in comp_ids or "wolfssl" in comp_ids or any(b.is_encrypted for b in binaries):
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(e)",
                "Confidentiality & state-of-the-art crypto",
                "PASS",
                "Crypto library / encrypted image detected with no linked legacy MD5/SHA-1/DES/RC4 symbols or weak TLS<1.2 defines.",
                "Verify TLS cipher suites, certificate validation, and hardware TRNG/key protection (RDP/HUK/TrustZone).",
            )
        )
    else:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(e)",
                "Confidentiality & state-of-the-art crypto",
                "MANUAL",
                "No TLS/crypto library linked in this ELF image (may run in companion bootloader/modem or plaintext LAN).",
                "Document whether data in transit/at rest requires encryption under the Article 13(2) risk assessment.",
            )
        )

    # (f) Integrity of data/programs/commands
    has_verify_sym = any(
        s in elf.defined_symbols
        for s in (
            "boot_go",
            "bootutil_verify_image",
            "mbedtls_pk_verify",
            "SE_VerifyHeaderSignature",
            "SFU_BOOT_RunSecureBootService",
        )
    )
    if has_verify_sym or has_signed_bin:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(f)",
                "Integrity of programs, data & config",
                "PASS",
                f"Image verification / signed artifact detected (verify_sym={has_verify_sym}, signed_bin={has_signed_bin}).",
                "Confirm production option bytes enforce RDP/WRP and verify tampering/corruption reporting.",
            )
        )
    else:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(f)",
                "Integrity of programs, data & config",
                "WARN",
                "No firmware signature verification symbol or signed binary detected in this image.",
                "Verify cryptographic firmware signing (MCUboot/STiRoT/SBSFU) and config integrity checks (CRC/HMAC).",
            )
        )

    # (g) Data minimisation
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(g)",
            "Data minimisation",
            "MANUAL",
            "Requires product-level data inventory review.",
            "Document all personal/operational telemetry fields collected, necessity, and retention window in Annex VII.",
        )
    )

    # (h) Availability & DoS resilience
    has_watchdog = any(
        s.startswith(("HAL_IWDG_", "HAL_WWDG_")) for s in elf.defined_symbols
    ) or bool(ioc_info and any(ip in ("IWDG", "WWDG") for ip in ioc_info.enabled_ips))
    stack_chk = sec.freertos_stack_overflow_check
    h_ev = [
        f"watchdog={'yes' if has_watchdog else 'not_detected'}",
        f"configCHECK_FOR_STACK_OVERFLOW={stack_chk or 'not_found'}",
    ]
    h_status = "PASS" if (has_watchdog and stack_chk in ("1", "2")) else "WARN"
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(h)",
            "Availability & DoS resilience",
            h_status,
            "; ".join(h_ev),
            "Enable IWDG/WWDG hardware watchdog and FreeRTOS configCHECK_FOR_STACK_OVERFLOW=2; document lwIP pool limits against DoS.",
        )
    )

    # (i) Minimise impact on other devices
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(i)",
            "Minimise impact on other devices/networks",
            "MANUAL",
            "Requires network/system test evidence.",
            "Document broadcast/multicast bounds, rate limiting, and fail-safe network behavior.",
        )
    )

    # (j) Limit attack surfaces
    j_notes = []
    j_warn = False
    if ioc_info and ioc_info.trustzone_context == "TrustZoneDisabled":
        j_notes.append("TrustZoneDisabled in .ioc on TrustZone-capable MCU")
        j_warn = True
    exposed_lwip = [
        k for k, v in sec.lwip_enabled_features.items() if k in ("LWIP_HTTPD", "LWIP_SNMP", "LWIP_TELNET") and v not in ("0", "")
    ]
    if exposed_lwip:
        j_notes.append(f"lwIP service(s) enabled in lwipopts.h: {', '.join(exposed_lwip)}")
        j_warn = True
    if "httpd_init" in elf.defined_symbols or "mg_http_listen" in elf.defined_symbols:
        j_notes.append("Embedded HTTP server symbol linked in ELF")
        j_warn = True
    if map_info:
        j_notes.append(f"--gc-sections discarded {map_info.discarded_text_count} .text function sections")
    if elf.has_debug_info:
        j_notes.append("ELF retains DWARF debug info (.debug_info)")
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(j)",
            "Limit attack surfaces",
            "WARN" if j_warn else "PASS",
            "; ".join(j_notes) if j_notes else "No unnecessary exposed network services detected.",
            "Disable unused lwIP protocols (Telnet/SNMP/HTTP), evaluate TrustZone & SWD/JTAG RDP lock in mass production.",
        )
    )

    # (k) Exploitation mitigations
    has_stack_prot = bool(compile_db and compile_db.stack_protector_flags) or (
        "__stack_chk_fail" in elf.defined_symbols
    )
    has_mpu = (sec.freertos_enable_mpu == "1") or any(
        s.startswith("ARM_MPU_") for s in elf.defined_symbols
    )
    k_ev = [
        f"stack_protector={'yes' if has_stack_prot else 'no'}",
        f"mpu={'yes' if has_mpu else 'no'}",
        f"gc_sections_map={'yes' if (map_info and map_info.discarded_total > 0) else 'no'}",
    ]
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(k)",
            "Exploitation mitigation mechanisms",
            "PASS" if (has_stack_prot and has_mpu) else "WARN",
            "; ".join(k_ev),
            "Consider -fstack-protector-strong, Cortex-M MPU region isolation (configENABLE_MPU=1), and -D_FORTIFY_SOURCE=2 where feasible.",
        )
    )

    # (l) Security logging
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(l)",
            "Security-relevant logging with opt-out",
            "MANUAL",
            "Verify runtime audit logging scope and user opt-out mechanism.",
            "Document logged security events (auth failures, firmware updates, config changes) and opt-out design.",
        )
    )

    # (m) Secure permanent deletion & portability
    has_zeroize = "mbedtls_platform_zeroize" in elf.defined_symbols
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(m)",
            "Secure permanent deletion & data transfer",
            "MANUAL",
            f"mbedtls_platform_zeroize linked={has_zeroize}; flash/key wipe flow requires verification.",
            "Document permanent erasure procedure for user data, credentials, and keys (EEPROM/Flash/LittleFS).",
        )
    )

    # --- Annex I Part II (8 vulnerability handling requirements) ---
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(1)",
            "Identify & document components (SBOM)",
            "PASS",
            f"Post-build CycloneDX 1.6 SBOM generated for {len(components)} linked component(s) (no embedded vulnerabilities).",
            "Archive SBOM in Annex VII technical file for >= 10 years or declared support period (Recital 77: not required to be public).",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(2)",
            "Remediate vulnerabilities without delay",
            "MANUAL",
            "Requires manufacturer PSIRT SLA and separation of security vs feature updates.",
            "Maintain patch workflow & binary/SBOM diff logs across releases.",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(3)",
            "Effective & regular security testing",
            "MANUAL",
            "CI testing cadence not visible in single firmware artifact.",
            "Archive SAST, fuzzing, unit test, and SBOM regression reports in Annex VII.",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(4)",
            "Public disclosure of fixed vulnerabilities",
            "MANUAL",
            "Requires advisory publishing process (e.g., CSAF v2.0 / web advisories).",
            "Prepare security advisory template covering affected product, severity, impact, and remediation.",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(5)",
            "Coordinated Vulnerability Disclosure (CVD) policy",
            "PASS" if config.has_cvd_policy else "WARN",
            f"has_cvd_policy={config.has_cvd_policy}",
            "Publish SECURITY.md / CVD policy and record URL in Annex VII documentation.",
        )
    )
    has_sec_contact = bool(config.security_contact.strip())
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(6)",
            "Vulnerability reporting contact & sharing",
            "PASS" if has_sec_contact else "WARN",
            f"security_contact={config.security_contact or 'MISSING'}",
            "Configure security_contact (email/URL) and publish /.well-known/security.txt.",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(7)",
            "Secure update distribution mechanism",
            "PASS" if (has_secure_boot or has_signed_bin) else "WARN",
            "Signed image / secure bootloader (MCUboot/SBSFU) evidence present."
            if (has_secure_boot or has_signed_bin)
            else "No signed image / bootloader evidence supplied.",
            "Document authenticated OTA / local update transport, signature verification, and rollback protection.",
        )
    )
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(8)",
            "Timely, free security updates in support period",
            "WARN" if config.support_period_months < 60 else "MANUAL",
            f"Declared support_period_months={config.support_period_months} (Art. 13(8) & C/2026/6013 Point 126: 60 mo is a floor, not a universal default).",
            "Ensure security patches are free of charge and justify support period against expected hardware lifetime.",
        )
    )

    return checks


def run_scan(
    elf_path: Path,
    bin_paths: list[Path] | None = None,
    map_path: Path | None = None,
    ioc_path: Path | None = None,
    compile_db_path: Path | None = None,
    source_dir: Path | None = None,
    config: ProjectConfig | None = None,
    online: bool = False,
    nvd_cache_path: Path | None = None,
) -> ScanResult:
    cfg = config or ProjectConfig()
    elf = parse_elf(elf_path)

    binaries: list[BinaryArtifact] = []
    for bp in bin_paths or []:
        sz, h256, h512 = hash_file(bp)
        nm_l = bp.name.lower()
        binaries.append(
            BinaryArtifact(
                path=bp,
                name=bp.name,
                size_bytes=sz,
                sha256=h256,
                sha512=h512,
                is_signed="signed" in nm_l,
                is_encrypted="encrypt" in nm_l,
            )
        )

    map_info = parse_map(map_path) if map_path else None
    ioc_info = parse_ioc(ioc_path) if ioc_path else None
    compile_db = parse_compile_db(compile_db_path) if compile_db_path else None

    # Build Tier-2 search paths from compile_db (and .map linked object dirs if source_dir given)
    tier2_includes: list[Path] = list(compile_db.include_dirs) if compile_db else []
    tier2_files: list[Path] = list(compile_db.compiled_files) if compile_db else []
    if source_dir and map_info:
        for obj in map_info.linked_object_paths:
            # CMake object paths often look like CMakeFiles/tgt.dir/path/to/file.c.obj
            m = re.search(r"\.dir/(.+\.(?:c|cpp|cc))\.obj$", obj)
            if m:
                cand = source_dir / m.group(1)
                if cand.is_file() and cand not in tier2_files:
                    tier2_files.append(cand)

    compile_hits, fallback_hits = scan_headers_for_versions(
        include_dirs=tier2_includes,
        compiled_files=tier2_files,
        fallback_source_dir=source_dir,
    )
    sec_findings = scan_security_configs(
        include_dirs=tier2_includes,
        source_dir=source_dir,
    )

    linked_ids, sym_hits = _detect_linked_component_ids(elf, map_info, ioc_info)

    components: list[DetectedComponent] = []
    for cid in linked_ids:
        spec = COMPONENT_CATALOG[cid]
        ver, ver_raw, prov, ev, conflict = _resolve_version(
            cid, elf, compile_hits, fallback_hits, ioc_info
        )
        purl, cpe, legacy_cpe = _build_identifiers(spec, ver)
        disc_count = map_info.discarded_by_component.get(cid, 0) if map_info else 0
        components.append(
            DetectedComponent(
                id=cid,
                name=spec.name,
                version=ver,
                version_raw=ver_raw,
                provenance=prov,
                evidence=ev,
                supplier_name=spec.supplier_name,
                supplier_url=spec.supplier_url,
                license_spdx=spec.license_spdx,
                purl=purl,
                cpe=cpe,
                legacy_cpe=legacy_cpe,
                linked_symbols=sym_hits.get(cid, []),
                discarded_map_sections=disc_count,
                conflict_note=conflict,
                notes=spec.notes,
            )
        )

    vex_findings = _evaluate_advisories_internal(components, elf, map_info)
    online_warnings: list[str] = []
    if online:
        from .nvd_client import DEFAULT_CACHE_PATH, fetch_nvd_for_components

        cache_target = nvd_cache_path or DEFAULT_CACHE_PATH
        nvd_by_comp, online_warnings = fetch_nvd_for_components(
            components, cache_path=cache_target
        )
        existing_pairs = {(v.cve_id.upper(), v.component_id) for v in vex_findings}
        comp_map = {c.id: c for c in components}
        for cid, records in nvd_by_comp.items():
            comp = comp_map[cid]
            for rec in records:
                pair = (rec.id.upper(), cid)
                if pair in existing_pairs:
                    continue
                existing_pairs.add(pair)
                vex_findings.append(
                    VexFinding(
                        cve_id=rec.id,
                        component_id=cid,
                        component_name=comp.name,
                        component_version=comp.version,
                        severity=rec.severity,
                        cvss=rec.cvss,
                        module="NVD CPE match (symbol not mapped)",
                        summary=rec.summary,
                        fixed_version="see NVD advisory",
                        status="under_investigation",
                        justification=None,
                        impact_statement=(
                            f"Matched via live NVD API v2 CPE query ({rec.cpe}); "
                            "no curated symbol rule in local DB yet. Inspect NVD references "
                            "and run 'cra-stm32 triage --symbol <fn>' to evaluate reachability."
                        ),
                        references=list(rec.references),
                    )
                )

    checks = _evaluate_checks(
        cfg, elf, binaries, map_info, ioc_info, compile_db, sec_findings, components, vex_findings
    )

    return ScanResult(
        config=cfg,
        elf=elf,
        binaries=binaries,
        map_info=map_info,
        ioc_info=ioc_info,
        compile_db=compile_db,
        security_configs=sec_findings,
        components=components,
        checks=checks,
        vex_findings=vex_findings,
        source_dir=source_dir,
        online_nvd_used=online,
        online_warnings=online_warnings,
    )
