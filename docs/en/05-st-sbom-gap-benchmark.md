**English** | [简体中文](../zh-CN/05-st-sbom-gap-benchmark.md) | [Docs Index](../README.md)

# 05 — Why ST's Official STM32Cube SBOM Fails 10 of 11 EU CRA Checks

> **Engineering readiness tool — not legal advice.**
> All benchmarks, tools, and templates referenced below are engineering readiness artifacts only. They do not constitute legal advice, a Declaration of Conformity, or a Notified Body assessment under Regulation (EU) 2024/2847 (EU Cyber Resilience Act).

---

Most embedded teams building on STM32Cube + FreeRTOS assume they can grab `sbom_cdx.json` from STMicroelectronics' firmware package, drop it into their EU Cyber Resilience Act (CRA) technical file, and move on.

When we audited ST's latest official SBOMs (`STM32CubeF4 v1.29.0`, dated `2026-10-29`, and `STM32CubeH7 v1.13.1`, dated `2026-10-01`) against **BSI TR-03183-2 v2.1.0** and the **2026 CISA Minimum Elements for SBOM**:

**`STM32CubeF4 v1.29.0` scored `1 / 11`.**

Meanwhile, **Article 14 vulnerability and incident reporting is already active — it took effect on 11 September 2026**, including for legacy products already on the EU market (Article 69(3)), well ahead of full CRA applicability on **11 December 2027**.

---

## 1. Empirical Audit: ST Official SBOM vs. Signed `cra-stm32` v0.3.0

Measured with `cra-stm32 check-sbom` on ST's `STM32CubeF4 v1.29.0` package SBOM versus the sanitized, JSF Ed25519-signed output at [`examples/sample-output/sbom.cdx.json`](../../examples/sample-output/sbom.cdx.json):

| BSI TR-03183-2 v2.1.0 / CISA 2026 Check | ST `STM32CubeF4 v1.29.0` | `cra-stm32` v0.3.0 Signed Output |
| :--- | :---: | :---: |
| `bsi_spec_version_ge_1_6` | **FAIL** (`1.5`) | **PASS** (`1.6`, official schema: 0 errs) |
| `bsi_author_contact_present` | **FAIL** (no email/URL) | **PASS** |
| `bsi_root_sha512_present` | **FAIL** (0 hashes) | **PASS** (SHA-512 on deployable `.bin`) |
| `bsi_components_supplier_contact` | **FAIL** (`0/140`) | **PASS** (`9/9`) |
| `bsi_components_spdx_licenses` | **FAIL** (`76/140`) | **PASS** (`9/9`) |
| `bsi_file_properties_present` | **FAIL** (no `bsi:component:*`) | **PASS** |
| `bsi_dependency_graph_complete_refs` | **FAIL** (`7/141`) | **PASS** (`10/10`) |
| `bsi_compositions_declared` | **FAIL** (`0`) | **PASS** (`incomplete_first_party_only`) |
| `bsi_no_embedded_vulnerabilities` | **PASS** (`0`) | **PASS** (`0` — standalone OpenVEX) |
| `cisa_generation_context_present` | **FAIL** (no lifecycle) | **PASS** (`post-build`) |
| `quality_no_suspicious_distro_cpes` | **FAIL** (`3` `debian_package:*` CPEs) | **PASS** (`0`) |
| `cisa_author_signature_present` (`--strict`) | *UNSIGNED* | **PASS** (JSF 0.82 Ed25519) |
| **Required checks passed** | **`1 / 11`** (exit `1`) | **`12 / 12`** (`--strict`, exit `0`) |

Three concrete data bugs stand out in [`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json):

1. **Linux-distro CPEs on bare-metal firmware**: `STM32CubeF4 v1.29.0` maps `lwIP 2.1.2` to `cpe:2.3:a:debian_package:liblwip-dev:2.1.2:dfsg1-1:*:*:*:*:*:*` and `libjpeg` to `cpe:2.3:a:debian_package:libjpeg-progs:8d:1+deb7u1:*:*:*:*:*:*`.
2. **Literal typo in `STM32CubeH7 v1.13.1`**: both lwIP CPE entries read `cpe:2.3:a:iwip_project:iwip:2.2.1` (`iwip`, not `lwip`), causing automated NVD scanners to silently return zero CVEs.
3. **Missing Mbed TLS identifiers & wrong FreeRTOS CPE type**: both Mbed TLS entries in `CubeF4` and `CubeH7` omit CPE and PURL entirely, while `CubeF4` tags FreeRTOS as `a:amazon:freertos` instead of NVD's OS type `o:amazon:freertos`.

---

## 2. Eliminating Multi-Version Shadow Trees

In `stm32h7-can-sniffer`, a single git checkout simultaneously contains:

- **Three** versions of Mbed TLS (`2.16.2` in CubeH7, `3.0.0` in `mcuboot/ext`, and **`3.6.5`** actually linked into the bootloader)
- **Two** versions of FreeRTOS (`10.3.1` and **`11.1.0`**)
- **Two** versions of lwIP (**`2.1.2`** linked and `2.2.2` unused)

`cra-stm32` enforces strict 4-tier provenance anchored to the **linked binary**:
`dwarf-macro` → `compile-db-header` → `ioc-metadata` → `source-fallback`.

Across 4 compiled STM32 repos (5 ELFs), **`cra-stm32` resolved 18/18 linked components with zero `unknown` entries**, and every SBOM validates with **0 errors** against the official CycloneDX 1.6 + JSF 0.82 JSON Schema.

---

## 3. Turning `--gc-sections` Into 24-Hour Article 14 Evidence

```bash
cra-stm32 triage \
  --elf SPI_FullDuplex_ComDMA_CM7_boot.elf \
  --map SPI_FullDuplex_ComDMA_CM7_boot.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-49300
```

- `mbedtls_aes_init` → `LINKED` (exact flash address in ELF)
- `mbedtls_aes_xts_init` → `DISCARDED_BY_GC_SECTIONS` (exact `.map` line number, section, and object path)
- `mbedtls_x509_crt_parse` → `NOT_COMPILED`

---

## 4. Three `Communication C/2026/6013` Traps Embedded Teams Miss

1. **Five years is a floor, not a default (Points 126 & 133)**: Industrial controllers operating 10–15 years cannot arbitrarily declare a 60-month support period without justification.
2. **Class I Module A is conditional (Points 147–155)**: Self-assessment requires *full application* of a cited harmonised standard covering all core-functionality risks; otherwise a Notified Body is required.
3. **Substantial modification 4-factor test (Points 107–111)**: Even security updates lose the carve-out (Point 109) if they introduce new external dependencies or expand product boundaries.

---

## 5. Reproduce Locally

```bash
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json        # exits 1 (1/11)
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json               # exits 0 (Ed25519 PASS)
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json       # exits 0 (12/12)
```
