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
    provenance: str  # dwarf-macro | compile-db-header | dwarf-cu-header | ioc-metadata | source-fallback | rodata-banner | unknown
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
    rulebook_tier: str = "sbom-only"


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
    status: str  # "under_investigation" | "not_affected" | "affected" | "fixed"
    justification: str | None
    impact_statement: str
    proof_kind: str = "unverified_symbol_absence"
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
    degraded_stripped: bool = False
    auto_not_affected_enabled: bool = True


HAL_PATH_FAMILY_RE = re.compile(r"stm32([a-z]\d|w[bl])xx_hal", re.I)
GENERIC_HAL_PROBES = ("HAL_Init", "HAL_InitTick", "HAL_Delay")


def _infer_hal_family_id(
    elf: ElfInfo,
    map_info: MapInfo | None,
    ioc_info: IocInfo | None,
    compile_db: CompileDbInfo | None = None,
    compile_hits: dict[str, list[VersionHit]] | None = None,
    fallback_hits: dict[str, list[VersionHit]] | None = None,
) -> str | None:
    """Resolve the single STM32 HAL family ID from all available build evidence."""
    # 1. DWARF .debug_macro triplet (__STM32xx_HAL_VERSION_*)
    if elf.detected_hal_family:
        cand = FAMILY_TO_HAL_ID.get(elf.detected_hal_family)
        if cand:
            return cand

    # 2. CubeMX .ioc project metadata
    if ioc_info and ioc_info.family:
        cand = FAMILY_TO_HAL_ID.get(ioc_info.family.upper())
        if cand:
            return cand

    # 3. Linker .map linked object paths and discarded sections
    if map_info:
        for obj in map_info.linked_object_paths:
            m = HAL_PATH_FAMILY_RE.search(obj)
            if m:
                cand = f"stm32_hal_{m.group(1).lower()}"
                if cand in COMPONENT_CATALOG:
                    return cand
        for ds in map_info.discarded_sections:
            m = HAL_PATH_FAMILY_RE.search(ds.object_path)
            if m:
                cand = f"stm32_hal_{m.group(1).lower()}"
                if cand in COMPONENT_CATALOG:
                    return cand

    # 4. DWARF .debug_info compile unit source paths (works with -g2, no -g3 required)
    for cu in elf.dwarf_compile_units:
        m = HAL_PATH_FAMILY_RE.search(cu)
        if m:
            cand = f"stm32_hal_{m.group(1).lower()}"
            if cand in COMPONENT_CATALOG:
                return cand

    # 5. compile_commands.json compiled files & include directories
    if compile_db:
        for p in list(compile_db.compiled_files) + list(compile_db.include_dirs):
            m = HAL_PATH_FAMILY_RE.search(str(p))
            if m:
                cand = f"stm32_hal_{m.group(1).lower()}"
                if cand in COMPONENT_CATALOG:
                    return cand

    # 6. Unique HAL family found in Tier-2 header hits
    if compile_hits:
        fams = [k for k in compile_hits if k.startswith("stm32_hal_") and k != "stm32_hal_generic"]
        if len(fams) == 1:
            return fams[0]

    # 7. Unique HAL family found in Tier-4 fallback header hits
    if fallback_hits:
        fams = [k for k in fallback_hits if k.startswith("stm32_hal_") and k != "stm32_hal_generic"]
        if len(fams) == 1:
            return fams[0]

    return None


def _detect_linked_component_ids(
    elf: ElfInfo,
    map_info: MapInfo | None,
    ioc_info: IocInfo | None,
    compile_db: CompileDbInfo | None = None,
    compile_hits: dict[str, list[VersionHit]] | None = None,
    fallback_hits: dict[str, list[VersionHit]] | None = None,
) -> tuple[list[str], dict[str, list[str]]]:
    syms = set(elf.defined_symbols.keys())
    if map_info and map_info.global_symbols:
        syms.update(map_info.global_symbols.keys())
    linked: list[str] = []
    sym_hits: dict[str, list[str]] = {}

    hal_id = _infer_hal_family_id(
        elf,
        map_info,
        ioc_info,
        compile_db=compile_db,
        compile_hits=compile_hits,
        fallback_hits=fallback_hits,
    )

    # Precompute lowercase linked object/CU paths for unambiguous deep-vex fallback detection
    linked_path_blobs: list[str] = []
    if map_info:
        linked_path_blobs.extend(p.lower() for p in map_info.linked_object_paths)
    if elf.dwarf_compile_units:
        linked_path_blobs.extend(p.lower() for p in elf.dwarf_compile_units)

    for cid, spec in COMPONENT_CATALOG.items():
        if cid == "stm32_hal_generic":
            continue
        if cid.startswith("stm32_hal_"):
            # NEVER fan out generic HAL symbols across all 12 STM32 families.
            if not hal_id or cid != hal_id:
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

        if not hits and spec.rulebook_tier == "deep-vex" and linked_path_blobs:
            obj_match = next(
                (
                    p
                    for p in linked_path_blobs
                    if any(pat.lower() in p for pat in spec.map_patterns)
                ),
                None,
            )
            if obj_match:
                hits = [f"obj:{Path(obj_match).name}"]

        if not hits and elf.is_stripped and cid in elf.rodata_banners:
            hits = [f"rodata:{elf.rodata_banners[cid]}"]

        if hits:
            # Avoid adding cmsis_device_f4 if stm32_hal_f4 already covers HAL unless SystemInit uniquely needed
            if cid == "cmsis_device_f4" and "stm32_hal_f4" in linked:
                continue
            linked.append(cid)
            sym_hits[cid] = hits

    # Emit AT MOST ONE generic HAL entry if generic HAL symbols are linked and family could not be inferred.
    if not hal_id:
        generic_hits = [s for s in GENERIC_HAL_PROBES if s in syms]
        if generic_hits:
            linked.insert(0, "stm32_hal_generic")
            sym_hits["stm32_hal_generic"] = generic_hits

    return linked, sym_hits


def _resolve_version(
    cid: str,
    elf: ElfInfo,
    compile_hits: dict[str, list[VersionHit]],
    fallback_hits: dict[str, list[VersionHit]],
    ioc_info: IocInfo | None,
) -> tuple[str, str | None, str, str, str | None]:
    """Return (canonical_version, raw_version, provenance, evidence, conflict_note)."""
    # Tier 1: DWARF macro embedded directly in linked ELF (-g3)
    if cid in elf.dwarf_versions:
        raw = elf.dwarf_versions[cid]
        norm = normalize_version_string(raw) or raw
        return norm, raw, "dwarf-macro", f"{elf.path.name} (.debug_macro)", None

    # Tier 2: Headers reachable via compile_commands.json / DWARF CU (.debug_info) / .map linked object dirs
    if cid in compile_hits and compile_hits[cid]:
        uniq = sorted({h.version for h in compile_hits[cid]})
        src = compile_hits[cid][0].source_path
        prov = compile_hits[cid][0].provenance
        if len(uniq) == 1:
            raw = uniq[0]
            norm = normalize_version_string(raw) or raw
            return norm, raw, prov, src, None
        return (
            "unknown",
            None,
            prov,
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

    # Last-resort degraded fallback for stripped ELFs: .rodata banner string
    if elf.is_stripped and cid in elf.rodata_banners:
        raw = elf.rodata_banners[cid]
        norm = normalize_version_string(raw) or raw
        return norm, raw, "rodata-banner", f"{elf.path.name} (.rodata banner)", None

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


def _parse_simple_int(val: str) -> int | None:
    s = val.strip().strip("()")
    s = re.sub(r"[uUlL]+$", "", s)
    try:
        return int(s, 0)
    except ValueError:
        return None


def _check_config_guard_disabled(
    comp_id: str,
    guards: tuple[dict[str, str], ...],
    elf: ElfInfo,
    sec: ConfigSecurityFindings | None,
    compile_db: CompileDbInfo | None = None,
) -> str | None:
    """Return proof description if any guard macro is positively proven disabled.

    Never infers 'disabled' solely from a missing #define in a standalone header
    (indirect #includes or compiler -D flags could enable the macro).
    """
    if not guards:
        return None
    header_defs = (sec.active_defines.get(comp_id, {}) if sec else {})
    header_undefs = (sec.explicit_undefs.get(comp_id, set()) if sec else set())
    cmd_defs = (compile_db.defines if compile_db else {})
    comp_compiled_with_g3 = elf.has_debug_macro and (comp_id in elf.dwarf_versions)

    for g in guards:
        macro = g.get("macro", "").strip()
        mode = g.get("disabled_when", "undefined_or_zero").strip()
        hdr = g.get("header", "config header")
        if not macro:
            continue

        # 1. Explicit compiler -D flag in compile_commands.json
        if macro in cmd_defs:
            val_int = _parse_simple_int(cmd_defs[macro])
            if val_int == 0:
                return f"compile_commands.json passes -D{macro}={cmd_defs[macro]}"
            # Explicitly enabled on compiler command line — overrides header defaults.
            continue

        # 2. Explicit DWARF .debug_macro definition in ELF
        if macro in elf.dwarf_macros:
            val_int = _parse_simple_int(elf.dwarf_macros[macro])
            if val_int == 0:
                return f"DWARF .debug_macro defines {macro}={elf.dwarf_macros[macro]}"
            continue

        # 3. Absence from .debug_macro ONLY when THIS component itself carries a -g3 version macro
        if comp_compiled_with_g3 and mode == "undefined_or_zero":
            return f"Macro {macro} is absent from ELF .debug_macro (verified -g3 build for {comp_id})"

        # 4. Explicit #define MACRO 0 in active config header
        if macro in header_defs:
            val_int = _parse_simple_int(header_defs[macro])
            if val_int == 0:
                return f"{hdr} explicitly defines {macro}={header_defs[macro]}"
            continue

        # 5. Explicit #undef MACRO in active config header
        if macro in header_undefs and mode == "undefined_or_zero":
            return f"{hdr} explicitly #undefs {macro}"

    return None


def _evaluate_advisories_internal(
    components: list[DetectedComponent],
    elf: ElfInfo,
    map_info: MapInfo | None,
    advisories: list[Advisory] | None = None,
    config: ProjectConfig | None = None,
    compile_db: CompileDbInfo | None = None,
    sec: ConfigSecurityFindings | None = None,
    auto_not_affected: bool = True,
) -> list[VexFinding]:
    db = advisories if advisories is not None else load_advisories()
    overrides = config.vex_overrides if config else {}

    # Build compiled TU basename set when a complete TU list is available.
    # Prefer compile_commands.json over DWARF CUs because static libs (e.g. FetchContent
    # FreeRTOS built with -O3 -DNDEBUG) may omit -g debug info.
    compiled_tu_basenames: set[str] = set()
    tu_source_label: str | None = None
    tu_from_dwarf_only = False
    if compile_db is not None and compile_db.compiled_files:
        for cf in compile_db.compiled_files:
            compiled_tu_basenames.add(cf.name.lower())
        tu_source_label = f"{compile_db.path.name}"
    elif elf.has_debug_info and elf.dwarf_compile_units and not elf.has_lto:
        for cu in elf.dwarf_compile_units:
            compiled_tu_basenames.add(Path(cu.replace("\\", "/")).name.lower())
        tu_source_label = f"{elf.path.name} (.debug_info DW_TAG_compile_unit)"
        tu_from_dwarf_only = True

    dwarf_core_markers: dict[str, set[str]] = {
        "freertos": {"tasks.c"},
        "lwip": {"init.c", "netif.c"},
        "mbedtls": {"platform_util.c", "aes.c", "sha256.c", "ssl_tls.c"},
        "mcuboot": {"loader.c", "bootutil_public.c"},
    }

    map_global = map_info.global_symbols if map_info else {}
    findings: list[VexFinding] = []
    for comp in components:
        matched = match_advisories(comp.id, comp.version, db)
        for adv in matched:
            adv_key = adv.id.upper()
            # 1. Human-reviewed override ALWAYS takes precedence.
            if adv_key in overrides:
                ov = overrides[adv_key]
                reviewer_parts = []
                if ov.get("reviewed_by"):
                    reviewer_parts.append(f"by {ov['reviewed_by']}")
                if ov.get("reviewed_at"):
                    reviewer_parts.append(f"on {ov['reviewed_at']}")
                prefix = (
                    f"[human-reviewed {' '.join(reviewer_parts)}] "
                    if reviewer_parts
                    else "[human-reviewed] "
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
                        status=ov["status"],
                        justification=ov.get("justification"),
                        impact_statement=prefix + ov["impact_statement"],
                        proof_kind="human_override",
                        references=list(adv.references),
                    )
                )
                continue

            # 2. Symbol linked in ELF or linker map global symbol table.
            linked_syms = [
                s for s in adv.symbols if s in elf.defined_symbols or s in map_global
            ]
            if linked_syms:
                addr_parts = []
                for s in linked_syms:
                    if s in elf.defined_symbols:
                        addr_parts.append(f"{s}@0x{elf.defined_symbols[s][0]}")
                    else:
                        addr_parts.append(f"{s}@{map_global[s]} (map)")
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
                            f"Affected symbol(s) linked in {elf.path.name}: {', '.join(addr_parts)}. "
                            "Manual exploitability/reachability triage required (Article 14 24h/72h workflow)."
                        ),
                        proof_kind="symbol_linked",
                        linked_symbols=linked_syms,
                        references=list(adv.references),
                    )
                )
                continue

            # 3. Positive exclusion proofs (disabled on stripped ELFs or when --no-auto-not-affected).
            if auto_not_affected and not elf.is_stripped:
                # 3a. Config macro guard positively disabled (valid even under LTO/inlining)
                guard_proof = _check_config_guard_disabled(
                    comp.id, adv.config_guards, elf, sec, compile_db=compile_db
                )
                if guard_proof:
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
                            impact_statement=f"Feature disabled by configuration guard: {guard_proof}.",
                            proof_kind="config_macro_disabled",
                            references=list(adv.references),
                        )
                    )
                    continue

                # 3b. Translation unit(s) absent from complete compiled TU list (non-header CVEs only)
                core_markers = dwarf_core_markers.get(comp.id)
                dwarf_tu_complete_for_comp = (not tu_from_dwarf_only) or (
                    bool(core_markers) and not core_markers.isdisjoint(compiled_tu_basenames)
                )
                if adv.source_files and compiled_tu_basenames and tu_source_label and dwarf_tu_complete_for_comp:
                    target_tus = {sf.lower() for sf in adv.source_files}
                    if target_tus.isdisjoint(compiled_tu_basenames):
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
                                impact_statement=(
                                    f"Vulnerable source file(s) ({', '.join(adv.source_files)}) not present in "
                                    f"compiled translation units ({tu_source_label})."
                                ),
                                proof_kind="tu_not_compiled",
                                references=list(adv.references),
                            )
                        )
                        continue

                # 3c. Linker discarded ALL vulnerable symbols (non-inline, non-LTO only)
                if (
                    not adv.may_inline
                    and not elf.has_lto
                    and map_info is not None
                    and len(adv.symbols) > 0
                    and all(s in map_info.discarded_symbols for s in adv.symbols)
                ):
                    discarded_hits: list[dict[str, Any]] = []
                    for s in adv.symbols:
                        ds = map_info.discarded_symbols[s]
                        discarded_hits.append(
                            {
                                "symbol": s,
                                "section": ds.section,
                                "object": ds.object_path,
                                "line": ds.line_number,
                            }
                        )
                    ev = "; ".join(
                        f"{d['section']} ({d['object']}, map line {d['line']})"
                        for d in discarded_hits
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
                            impact_statement=(
                                f"All vulnerable symbol(s) discarded by linker ({map_info.toolchain}) in "
                                f"{map_info.path.name}: {ev}."
                            ),
                            proof_kind="linker_gc_discarded",
                            discarded_evidence=discarded_hits,
                            references=list(adv.references),
                        )
                    )
                    continue

            # 4. Conservative fallback: NEVER emit auto not_affected on bare symbol absence!
            reasons: list[str] = []
            if elf.is_stripped:
                reasons.append("ELF .symtab is stripped")
            if not auto_not_affected:
                reasons.append("automatic not_affected disabled by policy/flag")
            if adv.may_inline:
                reasons.append("affected routine may be inlined or static (header/helper)")
            if elf.has_lto:
                reasons.append("LTO enabled in build")
            if not reasons:
                reasons.append(
                    "symbol absent from .symtab without positive proof (disabled config macro, "
                    "complete TU exclusion via DWARF/compile_commands.json, or linker discard record)"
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
                        f"Automatic not_affected withheld ({'; '.join(reasons)}). "
                        f"Verify manually and record sign-off in cra-stm32.yaml vex_overrides[{adv.id}]."
                    ),
                    proof_kind="unverified_symbol_absence",
                    references=list(adv.references),
                )
            )

    # 5. Unconditional orphan / unknown-version vulnerable symbol sweep:
    # NEVER silently drop a linked vulnerable symbol just because a component was
    # missed or its version could not be resolved.
    seen_pairs = {(f.cve_id.upper(), f.component_id) for f in findings}
    comp_by_id = {c.id: c for c in components}
    for adv in db:
        pair = (adv.id.upper(), adv.component)
        if pair in seen_pairs:
            continue
        comp = comp_by_id.get(adv.component)
        if comp is not None and comp.version and comp.version.lower() != "unknown":
            # Component version is known and already evaluated against affected_range in step 1-4.
            continue
        linked_syms = [
            s for s in adv.symbols if s in elf.defined_symbols or s in map_global
        ]
        if not linked_syms:
            continue
        addr_parts = [
            f"{s}@0x{elf.defined_symbols[s][0]}" if s in elf.defined_symbols else f"{s}@{map_global[s]} (map)"
            for s in linked_syms
        ]
        if comp is None:
            spec = COMPONENT_CATALOG.get(adv.component)
            comp_name = spec.name if spec else adv.component
            comp_ver = "unknown"
            proof_kind = "orphan_symbol_linked"
            reason = (
                f"Vulnerable symbol(s) linked in {elf.path.name}: {', '.join(addr_parts)}, "
                f"but component '{comp_name}' was not resolved with a version. "
                "Manual Article 14 triage required (do NOT treat as unaffected)."
            )
        else:
            comp_name = comp.name
            comp_ver = comp.version
            proof_kind = "unknown_version_symbol_linked"
            reason = (
                f"Vulnerable symbol(s) linked in {elf.path.name}: {', '.join(addr_parts)}, "
                f"while '{comp_name}' version is '{comp_ver}' (cannot auto-evaluate range {adv.affected_range}). "
                "Manual Article 14 triage required (do NOT treat as unaffected)."
            )

        adv_key = adv.id.upper()
        if adv_key in overrides:
            ov = overrides[adv_key]
            reviewer_parts = []
            if ov.get("reviewed_by"):
                reviewer_parts.append(f"by {ov['reviewed_by']}")
            if ov.get("reviewed_at"):
                reviewer_parts.append(f"on {ov['reviewed_at']}")
            prefix = (
                f"[human-reviewed {' '.join(reviewer_parts)}] "
                if reviewer_parts
                else "[human-reviewed] "
            )
            findings.append(
                VexFinding(
                    cve_id=adv.id,
                    component_id=adv.component,
                    component_name=comp_name,
                    component_version=comp_ver,
                    severity=adv.severity,
                    cvss=adv.cvss,
                    module=adv.module,
                    summary=adv.summary,
                    fixed_version=adv.fixed_version,
                    status=ov["status"],
                    justification=ov.get("justification"),
                    impact_statement=prefix + ov["impact_statement"],
                    proof_kind="human_override",
                    linked_symbols=linked_syms,
                    references=list(adv.references),
                )
            )
        else:
            findings.append(
                VexFinding(
                    cve_id=adv.id,
                    component_id=adv.component,
                    component_name=comp_name,
                    component_version=comp_ver,
                    severity=adv.severity,
                    cvss=adv.cvss,
                    module=adv.module,
                    summary=adv.summary,
                    fixed_version=adv.fixed_version,
                    status="under_investigation",
                    justification=None,
                    impact_statement=reason,
                    proof_kind=proof_kind,
                    linked_symbols=linked_syms,
                    references=list(adv.references),
                )
            )
        seen_pairs.add(pair)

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
    source_dir: Path | None = None,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    comp_ids = {c.id for c in components}
    open_cves = [v for v in vex_findings if v.status != "not_affected"]
    not_affected_cves = [v for v in vex_findings if v.status == "not_affected"]

    # --- Annex I Part I (13 requirements) ---
    # (a) No known exploitable vulnerabilities
    if elf.is_stripped:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(a)",
                "No known exploitable vulnerabilities",
                "WARN",
                f"Degraded stripped ELF mode (.symtab absent/empty); {len(open_cves)} advisory match(es) remain under_investigation and auto not_affected is disabled.",
                "Provide the unstripped build-stage .elf/.axf/.out alongside the shipping .bin and supplement with live NVD/vendor PSIRT feeds.",
            )
        )
    elif open_cves:
        cve_list = ", ".join(f"{v.cve_id} ({v.component_name} {v.component_version})" for v in open_cves)
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(a)",
                "No known exploitable vulnerabilities",
                "WARN",
                f"{len(open_cves)} advisory match(es) require review ({cve_list}); {len(not_affected_cves)} excluded with positive proof or human override.",
                "Upgrade affected libraries, verify reachability manually, or record reviewed rationale in cra-stm32.yaml vex_overrides before market placement.",
            )
        )
    else:
        checks.append(
            CheckResult(
                "Part I",
                "Annex I, Part I(2)(a)",
                "No known exploitable vulnerabilities",
                "PASS",
                f"0 open advisory matches in core-stack rulebook ({len(not_affected_cves)} matched CVE(s) excluded with positive proof or human override).",
                "Supplement curated core-stack rulebook (FreeRTOS/lwIP/Mbed TLS/MCUboot) with --online NVD and vendor PSIRT feeds prior to release.",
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
    if sec.secret_hits:
        b_status = "FAIL"
        b_ev = "; ".join(b_issues)
    elif b_issues:
        b_status = "WARN"
        b_ev = "; ".join(b_issues)
    else:
        b_status = "MANUAL"
        b_ev = "No hardcoded secrets found; has_factory_reset=true declared in cra-stm32.yaml (verify test evidence for Annex VII)."
    checks.append(
        CheckResult(
            "Part I",
            "Annex I, Part I(2)(b)",
            "Secure by default & factory reset",
            b_status,
            b_ev,
            "Remove hardcoded secrets/credentials, keep unstripped ELFs build-side only (ship .bin/.hex), and archive factory-reset test evidence.",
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
    cvd_file_present = bool(
        source_dir
        and (
            (source_dir / "SECURITY.md").is_file()
            or (source_dir / ".well-known" / "security.txt").is_file()
        )
    )
    if cvd_file_present:
        cvd_status = "PASS"
        cvd_ev = "SECURITY.md or .well-known/security.txt found in source_dir."
    elif config.has_cvd_policy:
        cvd_status = "MANUAL"
        cvd_ev = "has_cvd_policy=true declared in cra-stm32.yaml; no SECURITY.md / security.txt found in source_dir."
    else:
        cvd_status = "WARN"
        cvd_ev = "has_cvd_policy=false and no SECURITY.md / security.txt found."
    checks.append(
        CheckResult(
            "Part II",
            "Annex I, Part II(5)",
            "Coordinated Vulnerability Disclosure (CVD) policy",
            cvd_status,
            cvd_ev,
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


def _resolve_dwarf_cu_paths(
    dwarf_cus: list[str], source_dir: Path | None
) -> tuple[list[Path], list[Path]]:
    """Resolve non-toolchain DWARF CU paths on disk to (compiled_files, include_dirs)."""
    files: list[Path] = []
    inc_dirs: list[Path] = []
    seen_files: set[Path] = set()
    seen_incs: set[Path] = set()

    for raw in dwarf_cus:
        norm = raw.replace("\\", "/")
        if "/build/newlib" in norm or "/build/gcc-" in norm or "/arm-none-eabi/" in norm:
            continue
        p = Path(norm)
        resolved: Path | None = None
        if p.is_file():
            resolved = p
        elif source_dir and source_dir.exists():
            parts = [seg for seg in p.parts if seg not in ("/", "", ".")]
            for k in range(min(len(parts), 6), 1, -1):
                cand = source_dir.joinpath(*parts[-k:])
                if cand.is_file():
                    resolved = cand
                    break
        if resolved is None:
            continue
        if resolved not in seen_files:
            seen_files.add(resolved)
            files.append(resolved)
        for cand_inc in (
            resolved.parent,
            resolved.parent.parent,
            resolved.parent / "include",
            resolved.parent / "Inc",
            resolved.parent.parent / "include",
            resolved.parent.parent / "Inc",
        ):
            if cand_inc.is_dir() and cand_inc not in seen_incs:
                seen_incs.add(cand_inc)
                inc_dirs.append(cand_inc)
    return files, inc_dirs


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
    allow_stripped: bool = False,
    no_auto_not_affected: bool = False,
) -> ScanResult:
    cfg = config or ProjectConfig()
    elf = parse_elf(elf_path)

    if elf.is_stripped and not allow_stripped:
        raise ValueError(
            f"ELF '{elf_path.name}' appears stripped (.symtab absent or 0 defined symbols). "
            "Pass the unstripped build-stage .elf/.axf/.out alongside the shipping --bin, "
            "or pass --allow-stripped for degraded mode (disables auto not_affected and sets aggregate=incomplete)."
        )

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

    # Build Tier-2 search paths from compile_db, DWARF compile units (-g2), and .map linked object dirs
    tier2_includes: list[Path] = list(compile_db.include_dirs) if compile_db else []
    tier2_files: list[Path] = list(compile_db.compiled_files) if compile_db else []
    tier2_provenance = "compile-db-header"

    if elf.dwarf_compile_units:
        cu_files, cu_incs = _resolve_dwarf_cu_paths(elf.dwarf_compile_units, source_dir)
        if compile_db is None and (cu_files or cu_incs):
            tier2_provenance = "dwarf-cu-header"
        for cf in cu_files:
            if cf not in tier2_files:
                tier2_files.append(cf)
        for ci in cu_incs:
            if ci not in tier2_includes:
                tier2_includes.append(ci)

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
        tier2_provenance=tier2_provenance,
    )
    sec_findings = scan_security_configs(
        include_dirs=tier2_includes,
        source_dir=source_dir,
    )

    linked_ids, sym_hits = _detect_linked_component_ids(
        elf,
        map_info,
        ioc_info,
        compile_db=compile_db,
        compile_hits=compile_hits,
        fallback_hits=fallback_hits,
    )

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
                rulebook_tier=spec.rulebook_tier,
            )
        )

    auto_na = bool(cfg.vex_auto_not_affected and not no_auto_not_affected and not elf.is_stripped)
    vex_findings = _evaluate_advisories_internal(
        components,
        elf,
        map_info,
        config=cfg,
        compile_db=compile_db,
        sec=sec_findings,
        auto_not_affected=auto_na,
    )
    # If orphan vulnerable symbols surfaced a component not yet in components[], register it.
    present_ids = {c.id for c in components}
    for vf in vex_findings:
        if vf.proof_kind == "orphan_symbol_linked" and vf.component_id not in present_ids:
            spec = COMPONENT_CATALOG.get(vf.component_id)
            if spec:
                components.append(
                    DetectedComponent(
                        id=spec.id,
                        name=spec.name,
                        version="unknown",
                        version_raw=None,
                        provenance="symbol-orphan",
                        evidence=f"Recovered via linked advisory symbol(s): {', '.join(vf.linked_symbols[:5])}",
                        supplier_name=spec.supplier_name,
                        supplier_url=spec.supplier_url,
                        license_spdx=spec.license_spdx,
                        linked_symbols=list(vf.linked_symbols),
                        notes=spec.notes,
                        rulebook_tier=spec.rulebook_tier,
                    )
                )
                present_ids.add(spec.id)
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
                        proof_kind="nvd_cpe_match",
                        references=list(rec.references),
                    )
                )

    checks = _evaluate_checks(
        cfg,
        elf,
        binaries,
        map_info,
        ioc_info,
        compile_db,
        sec_findings,
        components,
        vex_findings,
        source_dir=source_dir,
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
        degraded_stripped=elf.is_stripped,
        auto_not_affected_enabled=auto_na,
    )
