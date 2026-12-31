**English** | [简体中文](README.zh-CN.md) | [Docs Index](docs/README.md)

# eu-cra-stm32

[![CI](https://github.com/mcutrust/eu-cra-stm32/actions/workflows/ci.yml/badge.svg)](https://github.com/mcutrust/eu-cra-stm32/actions/workflows/ci.yml)
[![Pages](https://img.shields.io/badge/Site-GitHub%20Pages-0f4c81.svg)](https://mcutrust.github.io/eu-cra-stm32/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6%20%2B%20JSF%20Ed25519-0f4c81.svg)](docs/en/03-sbom-and-vex-spec.md)

> **Engineering readiness tool — not legal advice.**
> `cra-stm32` generates technical draft artifacts (CycloneDX 1.6 SBOMs, JSF 0.82 Ed25519 signatures, standalone OpenVEX v0.2.0 statements, static configuration findings, and Annex VII / Article 14 draft templates). It does **not** constitute legal advice, a Declaration of Conformity, Notified Body assessment, or presumption of conformity under Regulation (EU) 2024/2847 (EU Cyber Resilience Act).

Offline-first CLI for **STM32Cube** bare-metal Cortex-M firmware projects built with **GCC (`arm-none-eabi`)**, plus linker `.map` parsing for **Keil MDK (`armlink`)** and **IAR EWARM (`ilinkarm`)**. Produces post-build CycloneDX 1.6 SBOMs aligned with BSI TR-03183-2 v2.1.0 / CISA 2026, conservative OpenVEX v0.2.0 triage backed by positive exclusion evidence, and Annex VII / Article 14 draft files.

- **Website**: <https://mcutrust.github.io/eu-cra-stm32/> ([简体中文](https://mcutrust.github.io/eu-cra-stm32/zh-CN.html))
- **Timeline**: Article 14 vulnerability reporting active since **11 September 2026** (including legacy products per Article 69(3)); full CRA applicability on **11 December 2027**.
- **Guidance reference**: `Communication C/2026/6013` (OJ 17 Nov 2026, originally `C(2026) 5252 final`).

---

## Why Upstream SDK SBOMs Cannot Replace Firmware Build SBOMs

ST ships `sbom_cdx.json` with `STM32Cube` firmware packages. Those files are **`pre-build` SDK inventories**, not `post-build` product SBOMs. Comparing them on a single pass/fail scorecard mixes two different lifecycle stages — an upstream SDK package cannot carry the SHA-512 hash, signing key, or compiler dead-code choices of a downstream manufacturer's shipping `.bin`.

In practice, teams need both layers:

1. **Lifecycle gap (expected)**: `STM32CubeF4 v1.29.0` (`2026-10-29`) is CycloneDX `1.5`, omits deployment hashes, lacks `post-build` lifecycle context, has no manufacturer contact, and covers the entire SDK tree rather than the subset linked into your binary.
2. **Upstream CPE hygiene bugs (unexpected — affects NVD matching)**:
   - `STM32CubeH7 v1.13.1` misspells both lwIP CPEs as `cpe:2.3:a:iwip_project:iwip:2.2.1` (`iwip`, not `lwip`), causing automated NVD queries to silently return zero matches.
   - `STM32CubeF4 v1.29.0` assigns Linux distro CPEs (`debian_package:liblwip-dev`, `debian_package:libjpeg-progs`) to bare-metal libraries.
   - Mbed TLS entries in both CubeF4 and CubeH7 omit CPE and PURL entirely; CubeF4 lists FreeRTOS as `a:amazon:freertos` instead of NVD's OS CPE type `o:amazon:freertos`.

See [docs/en/05-st-sbom-gap-benchmark.md](docs/en/05-st-sbom-gap-benchmark.md) for the exact breakdown.

---

## Core Capabilities (`v0.4.1`)

- **Post-build SBOM generation**: Emits schema-valid CycloneDX 1.6 JSON (no embedded `vulnerabilities[]`, `post-build` lifecycle, SHA-512 on `.bin`/`.elf` images, independent component SPDX licenses, complete `dependencies[]`, `compositions[]`, optional JSF 0.82 Ed25519 signature with automatic RFC 7638 `keyId` thumbprint via `cryptography` or `openssl` CLI fallback).
- **Shadow-tree-immune version resolution**: `dwarf-macro (.debug_macro)` → `compile-db-header` / `dwarf-cu-header (.debug_info, works with -g2)` → `ioc-metadata` → `source-fallback`. Tested across 4 compiled STM32 repos (5 ELFs) where repos carry 2–3 simultaneous copies of Mbed TLS, FreeRTOS, and lwIP.
- **Multi-toolchain linker `.map` parser**:
  - **GNU ld** (`arm-none-eabi-gcc`): archive members, single-line & wrapped `--gc-sections` discarded sections, `/tmp/cc*.o` handling, linked object paths, and global symbols.
  - **Keil MDK `armlink`**: ARMCC v5 (`i.fn`) and ARMClang v6 (`.text.fn`) `Removing Unused input sections from the image`, `Image Symbol Table`, and `Memory Map`.
  - **IAR EWARM `ilinkarm`**: `*** MODULE SUMMARY`, `*** ENTRY LIST` (with `0x0800'0241` digit separators), and optional `--log unused_fragments`.
- **Conservative OpenVEX v0.2.0 policy (Article 14)**:
  - Automatic `not_affected` is emitted **only** with positive proof:
    1. `config_macro_disabled` — guard macro defined `0`, explicitly `#undef`'d, absent from standalone config header, or absent from `-g3` `.debug_macro`;
    2. `tu_not_compiled` — vulnerable `.c` file absent from `compile_commands.json` (or from `.debug_info` when core component TUs are present and LTO is off);
    3. `linker_gc_discarded` — **all** listed vulnerable symbols recorded as discarded in the linker `.map`, with `may_inline: false` and no LTO.
  - Bare `.symtab` absence, header/inline CVEs (`may_inline: true`), LTO builds, and stripped binaries remain **`under_investigation`**.
  - Human-reviewed sign-offs live in `cra-stm32.yaml` under `vex_overrides` and always take precedence.
- **Focused, MITRE-verified core-stack rulebook (`stm32_cves.json` v2.0)**:
  - **35 `PUBLISHED` CVEs** verified live against MITRE CVE Services API (`cveawg.mitre.org`) with `source_files`, `config_guards`, `may_inline`, CVSS scores, and upstream advisory/commit links:
    - `FreeRTOS-Kernel` (9) · `lwIP` (8) · `Mbed TLS` (12) · `MCUboot` (6)
  - Other cataloged components (`STM32 HAL`, `ThreadX`, `NetX Duo`, `wolfSSL`, `Mongoose`, `zenoh-pico`, `coreJSON`, `FatFs`, `littlefs`, `LwRB`, `SBSFU`) are explicitly marked **`sbom-only`** in offline mode; use `--online` (NVD API v2 CPE sync) or vendor PSIRT feeds for advisories.

---

## Known Limitations

Be aware of these boundaries before relying on `cra-stm32` in release engineering:

1. **Requires unstripped build-stage ELF by default**: MCU devices flash `.bin`/`.hex`, not `.elf`, so CI builds should retain the unstripped `.elf`/`.axf`/`.out` alongside the shipping `.bin`. Passing a stripped ELF fails with a non-zero exit unless `--allow-stripped` is set (which downgrades `compositions[].aggregate` to `incomplete` and disables all automatic `not_affected` verdicts).
2. **Offline rulebook is NOT a complete CVE database**: `stm32_cves.json` covers 35 curated CVEs across 4 core libraries (`FreeRTOS-Kernel`, `lwIP`, `Mbed TLS`, `MCUboot`) to power symbol/macro reachability rules. Always supplement with `--online` NVD API v2 queries, ST PSIRT advisories, and internal vulnerability tracking.
3. **Static libraries without `-g` / LTO builds**: If a static archive (e.g., `libfreertos_kernel.a`) was built with `-O3 -DNDEBUG` without `-g`, DWARF `.debug_info` omits its translation units. Pass `compile_commands.json` for complete TU coverage; without it, `tu_not_compiled` refuses to fire for that component. Under `-flto`, linker-discard proofs are disabled automatically.
4. **No binary disassembly or call-graph analysis**: OpenVEX reachability checks linker symbols, compiled TUs, and `#define` configuration guards — it does not prove runtime exploitability or analyze indirect function pointers.
5. **Default IAR maps omit unused fragments**: Unless IAR builds pass `--log unused_fragments`, `ilinkarm` `.map` files provide global symbol and module inventories without discarded-section proof records.
6. **Organizational CRA checks remain `MANUAL`**: YAML flags (`has_factory_reset`, `has_cvd_policy`) do not turn organizational requirements into automated `PASS` results unless concrete artifacts (e.g., `SECURITY.md` / `.well-known/security.txt`) exist in `source_dir`.

---

## Quickstart (`cra-stm32` v0.4.0)

```bash
git clone https://github.com/mcutrust/eu-cra-stm32.git
cd eu-cra-stm32
pip install -e ".[sign]"    # runtime deps: click + PyYAML; optional cryptography (openssl fallback included)
cra-stm32 --version         # cra-stm32, version 0.4.0
```

Requires `arm-none-eabi-readelf` and `arm-none-eabi-nm` (`binutils-arm-none-eabi` on Ubuntu/Debian).

```bash
# 1. Create manifest (includes vex_auto_not_affected and vex_overrides) & Ed25519 key
cra-stm32 init-config --out cra-stm32.yaml
cra-stm32 keygen --out-dir .keys --name sbom-ed25519   # NEVER commit .keys/

# 2. Scan unstripped build ELF + shipping .bin(s) + .map (offline default)
cra-stm32 scan \
  --elf build/firmware.elf \
  --bin build/firmware-signed.bin \
  --map build/firmware.map \
  --compile-db build/compile_commands.json \
  --source-dir . \
  --config cra-stm32.yaml \
  --sign-key .keys/sbom-ed25519.priv.pem \
  --dossier \
  --out-dir cra-out

# Optional stricter / fallback flags:
#   --no-auto-not-affected   only human vex_overrides emit not_affected
#   --allow-stripped         degraded scan when .symtab was stripped (aggregate=incomplete)
#   --online                 merge live NVD API v2 CPE matches (kept under_investigation)

# 3. Verify Ed25519 signature & BSI/CISA SBOM checks
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json

# 4. Article 14 symbol / CVE triage (use a verified rulebook ID such as CVE-2026-25833 or CVE-2020-22284)
cra-stm32 triage \
  --elf path/to/bootloader.elf \
  --map path/to/bootloader.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-25833
```

---

## Documentation (`docs/en/` & `docs/zh-CN/`)

- [01 — Architecture & Ecosystem](docs/en/01-architecture-and-ecosystem.md) ([中文](docs/zh-CN/01-architecture-and-ecosystem.md))
- [02 — EU CRA Regulatory Map](docs/en/02-cra-regulatory-map.md) ([中文](docs/zh-CN/02-cra-regulatory-map.md))
- [03 — SBOM & VEX Specification](docs/en/03-sbom-and-vex-spec.md) ([中文](docs/zh-CN/03-sbom-and-vex-spec.md))
- [04 — Testbed Inventory](docs/en/04-testbed-inventory.md) ([中文](docs/zh-CN/04-testbed-inventory.md))
- [05 — Upstream SDK SBOM vs. Post-Build Firmware SBOM](docs/en/05-st-sbom-gap-benchmark.md) ([中文](docs/zh-CN/05-st-sbom-gap-benchmark.md))
- [Sample Output Showcase (`v0.4.0`)](examples/sample-output/README.md) · [CHANGELOG](CHANGELOG.md)

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

Licensed under [Apache-2.0](LICENSE).
