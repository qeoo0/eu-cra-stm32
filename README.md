**English** | [简体中文](README.zh-CN.md) | [Docs Index](docs/README.md)

# eu-cra-stm32

[![CI](https://github.com/qeoo0/eu-cra-stm32/actions/workflows/ci.yml/badge.svg)](https://github.com/qeoo0/eu-cra-stm32/actions/workflows/ci.yml)
[![Pages](https://img.shields.io/badge/Site-GitHub%20Pages-0f4c81.svg)](https://qeoo0.github.io/eu-cra-stm32/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6%20%2B%20JSF%20Ed25519-0f4c81.svg)](docs/en/03-sbom-and-vex-spec.md)

> **Disclaimer: Engineering readiness tool — not legal advice.**
> This repository and the `cra-stm32` CLI produce engineering artifacts (CycloneDX 1.6 SBOMs, JSF 0.82 Ed25519 signatures, standalone OpenVEX v0.2.0 documents, configuration findings, and Annex VII / Article 14 draft reports). They do **not** constitute legal advice, regulatory certification, a Declaration of Conformity, or a presumption of conformity under Regulation (EU) 2024/2847 (EU Cyber Resilience Act).

Local-first, offline-by-default CLI readiness toolkit and real-firmware testbed for **bare-metal ARM Cortex-M** projects built with **STM32CubeIDE**, **STM32CubeMX**, **CMake**, or **Make** (`STM32Cube` + `FreeRTOS`, `Eclipse ThreadX`, `NetX Duo`, `lwIP`, `Mbed TLS`, `wolfSSL`, `MCUboot`, `STM32Cube SBSFU`, `littlefs`). Generates **BSI TR-03183-2 v2.1.0** & **CISA 2026** aligned CycloneDX 1.6 SBOMs, standalone OpenVEX reachability proofs from **GNU ld linker map** (`--gc-sections`) discarded sections, and **Article 14** / Annex VII drafts under the **EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847)**.

- **Live Website / 在线展示页**: <https://qeoo0.github.io/eu-cra-stm32/> ([简体中文](https://qeoo0.github.io/eu-cra-stm32/zh-CN.html))
- **Article 14 reporting has been ACTIVE since 11 September 2026** (including legacy products per Article 69(3)).
- **Commission Guidance OJ reference**: `Communication C/2026/6013` (17 Nov 2026, originally `C(2026) 5252 final`).
- **Full CRA applicability**: 11 December 2027.

---

## Why `cra-stm32`? (`1/11` vs `12/12 --strict`)

Measured with `cra-stm32 check-sbom` on ST's official `STM32CubeF4 v1.29.0` package SBOM versus the sanitized, JSF Ed25519-signed output at [`examples/sample-output/sbom.cdx.json`](examples/sample-output/sbom.cdx.json) (`stm32h7-can-sniffer` CM7 App: 3 `.bin` images + `.elf` + 6 linked libraries):

| Check (BSI TR-03183-2 v2.1.0 / CISA 2026) | ST `stm32cubef4_sbom_cdx.json` | `examples/sample-output/sbom.cdx.json` |
| :--- | :---: | :---: |
| `bsi_spec_version_ge_1_6` | **FAIL** (`1.5`) | **PASS** (`1.6`, official schema: 0 errs) |
| `bsi_author_contact_present` | **FAIL** | **PASS** |
| `bsi_root_sha512_present` | **FAIL** | **PASS** |
| `bsi_components_supplier_contact` | **FAIL** (`0/140`) | **PASS** (`9/9`) |
| `bsi_components_spdx_licenses` | **FAIL** (`76/140`) | **PASS** (`9/9`) |
| `bsi_file_properties_present` | **FAIL** | **PASS** |
| `bsi_dependency_graph_complete_refs` | **FAIL** (`7/141`) | **PASS** (`10/10`) |
| `bsi_compositions_declared` | **FAIL** (`0`) | **PASS** (`incomplete_first_party_only`) |
| `bsi_no_embedded_vulnerabilities` | **PASS** (`0`) | **PASS** (`0`) |
| `cisa_generation_context_present` | **FAIL** | **PASS** (`post-build`) |
| `quality_no_suspicious_distro_cpes` | **FAIL** (`3` `debian_package:*` CPEs) | **PASS** (`0`) |
| `cisa_author_signature_present` (`--strict`) | *UNSIGNED* | **PASS** (JSF 0.82 Ed25519) |
| **Required Checks Passed** | **`1 / 11`** (exit `1`) | **`12 / 12`** (`--strict`, exit `0`) |

---

## Quickstart (`cra-stm32` v0.3.0)

### Install

```bash
git clone https://github.com/qeoo0/eu-cra-stm32.git
cd eu-cra-stm32
pip install -e ".[sign]"    # runtime deps: click + PyYAML; optional cryptography (or built-in openssl fallback)
cra-stm32 --version
```

Requires `arm-none-eabi-readelf` and `arm-none-eabi-nm` (`binutils-arm-none-eabi` on Ubuntu/Debian).

### 1. Create manifest & Ed25519 signing key

```bash
cra-stm32 init-config --out cra-stm32.yaml
cra-stm32 keygen --out-dir .keys --name sbom-ed25519   # NEVER commit .keys/ or *.priv.pem
```

### 2. Scan STM32 build artifacts, sign SBOM & export dossier (offline default)

```bash
cra-stm32 scan \
  --elf path/to/firmware.elf \
  --bin path/to/firmware.bin \
  --bin path/to/firmware-signed.bin \
  --map path/to/firmware.map \
  --ioc path/to/project.ioc \
  --compile-db path/to/compile_commands.json \
  --source-dir path/to/project \
  --config cra-stm32.yaml \
  --sign-key .keys/sbom-ed25519.priv.pem \
  --key-id release-2026-q4 \
  --dossier \
  --out-dir cra-out
```

### 3. Verify signature & validate CycloneDX 1.6 SBOMs

```bash
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json
```

### 4. Instant Article 14 symbol / CVE triage

```bash
cra-stm32 triage \
  --elf path/to/bootloader.elf \
  --map path/to/bootloader.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-49300
```

### 5. Optional live NVD API v2 advisory sync (opt-in only)

```bash
cra-stm32 sync-cves --sbom cra-out/sbom.cdx.json
cra-stm32 scan --elf firmware.elf --map firmware.map --online --out-dir cra-out
```

---

## Supported STM32 Ecosystem (v0.3.0)

- **12 STM32 HAL families**: `F0`, `F1`, `F4`, `F7`, `G0`, `G4`, `H5`, `H7`, `L4`, `U5`, `WB`, `WL`
- **15 RTOS / networking / TLS / boot / storage libraries**: `FreeRTOS-Kernel`, `CMSIS-RTOS2`, `Eclipse ThreadX`, `Eclipse NetX Duo`, `lwIP`, `Mbed TLS`, `wolfSSL`, `Mongoose`, `MCUboot`, `STM32Cube SBSFU`, `zenoh-pico`, `coreJSON`, `FatFs`, `littlefs`, `LwRB`
- **Verified real testbed**: 4 compiled STM32 repos (5 ELFs), **18/18 linked components resolved (0 `unknown`)**

## Engineering Design Principles

1. **Offline-first & local-only by default**: Runs locally or in CI without uploading proprietary firmware; network calls happen only on explicit `--online` or `sync-cves`.
2. **Minimal runtime footprint**: Strictly `click` + `PyYAML`, with stdlib HTTP (`urllib`) and automatic `openssl` CLI fallback for Ed25519 signing.
3. **Strict standards separation**: CycloneDX 1.6 SBOMs contain zero embedded `vulnerabilities[]`; reachability findings live in standalone OpenVEX v0.2.0.
4. **Honest legal boundary**: Every output and document carries **`Engineering readiness tool — not legal advice.`**

---

## Documentation (`docs/en/` & `docs/zh-CN/`)

See [docs/README.md](docs/README.md) for the full bilingual index:

- [01 — Architecture & Ecosystem](docs/en/01-architecture-and-ecosystem.md) ([中文](docs/zh-CN/01-architecture-and-ecosystem.md))
- [02 — EU CRA Regulatory Map](docs/en/02-cra-regulatory-map.md) ([中文](docs/zh-CN/02-cra-regulatory-map.md))
- [03 — SBOM & VEX Specification](docs/en/03-sbom-and-vex-spec.md) ([中文](docs/zh-CN/03-sbom-and-vex-spec.md))
- [04 — Testbed Inventory](docs/en/04-testbed-inventory.md) ([中文](docs/zh-CN/04-testbed-inventory.md))
- [05 — ST Official SBOM Gap Benchmark](docs/en/05-st-sbom-gap-benchmark.md) ([中文](docs/zh-CN/05-st-sbom-gap-benchmark.md))
- [Sample Output Showcase](examples/sample-output/README.md) · [Static Site](site/index.html) ([中文](site/zh-CN.html))

---

## Repository Layout

```text
eu-cra-stm32/
├── README.md / README.zh-CN.md           # Bilingual overview
├── LICENSE                               # Apache License 2.0
├── SECURITY.md                           # Bilingual CVD policy
├── CONTRIBUTING.md                       # Bilingual contributor guide
├── CHANGELOG.md                          # Bilingual release notes
├── pyproject.toml                        # Package metadata (v0.3.0)
├── .github/
│   ├── workflows/ci.yml                  # Python 3.10/3.12 CI + strict signed checks
│   └── ISSUE_TEMPLATE/                   # Bilingual issue templates
├── docs/
│   ├── README.md                         # Bilingual docs index
│   ├── en/                               # English docs (01–05)
│   └── zh-CN/                            # Simplified Chinese docs (01–05)
├── examples/sample-output/               # Sanitized JSF Ed25519-signed showcase (12/12)
├── site/                                 # Zero-CDN static landing page (EN & zh-CN)
├── src/cra_stm32/                        # CLI, parsers, catalog, signing, SBOM/VEX, dossier
├── tests/                                # Offline CycloneDX 1.6/JSF schemas & pytest suite
├── scripts/                              # ST SBOM audit & testbed inspection scripts
└── testbed/                              # Tracked reference SBOMs & ground-truth JSON
```

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

Licensed under [Apache-2.0](LICENSE).
