**English** | [简体中文](../zh-CN/05-st-sbom-gap-benchmark.md) | [Docs Index](../README.md)

# 05 — Why Upstream SDK SBOMs (`pre-build`) Cannot Substitute for Firmware Build SBOMs (`post-build`)

> **Engineering readiness tool — not legal advice.**
> All observations, tools, and templates referenced below are engineering readiness artifacts only. They do not constitute legal advice, a Declaration of Conformity, or a Notified Body assessment under Regulation (EU) 2024/2847 (EU Cyber Resilience Act).

---

Teams building on STM32Cube + FreeRTOS often ask whether `sbom_cdx.json` shipped inside STMicroelectronics' firmware package can be placed directly into an EU CRA technical file.

Comparing an upstream SDK SBOM against a `post-build` firmware SBOM on a single scorecard conflates two different lifecycle stages — so it is important to separate **expected lifecycle differences** from **concrete upstream data bugs**.

---

## 1. Expected Lifecycle Differences (`pre-build` SDK vs. `post-build` Product)

STMicroelectronics distributes `STM32CubeF4 v1.29.0` (`2026-10-29`) and `STM32CubeH7 v1.13.1` (`2026-10-01`) as source SDK packages. Even if ST fixed every schema field tomorrow, an upstream SDK SBOM **still cannot satisfy** a downstream manufacturer's product-level Annex VII file because ST cannot know:

- Which libraries or source files your build actually linked versus left unused on disk.
- The SHA-512 hash of your final deployable `.bin` / signed firmware image.
- Your compiler flags, macro guards (`lwipopts.h`, `mbedtls_config.h`, `FreeRTOSConfig.h`), or `--gc-sections` discards.
- Your manufacturer contact details, product distribution license, or JSF/Ed25519 release signature.

| Check (BSI TR-03183-2 v2.1.0 / CISA 2026) | ST SDK `STM32CubeF4 v1.29.0` (`pre-build`) | `cra-stm32` v0.4.0 Showcase (`post-build`) | Category |
| :--- | :---: | :---: | :--- |
| `bsi_spec_version_ge_1_6` | **FAIL** (`1.5`) | **PASS** (`1.6`, 0 schema errs) | Format version |
| `bsi_author_contact_present` | **FAIL** | **PASS** | Downstream owner |
| `bsi_root_sha512_present` | **FAIL** | **PASS** (shipping `.bin`) | Lifecycle stage |
| `bsi_components_supplier_contact` | **FAIL** (`0/140`) | **PASS** (`9/9`) | Metadata completeness |
| `bsi_components_spdx_licenses` | **FAIL** (`76/140`) | **PASS** (`9/9`) | Metadata completeness |
| `bsi_file_properties_present` | **FAIL** | **PASS** | BSI profile |
| `bsi_dependency_graph_complete_refs` | **FAIL** (`7/141`) | **PASS** (`10/10`) | Graph completeness |
| `bsi_compositions_declared` | **FAIL** (`0`) | **PASS** (`incomplete_first_party_only`) | Completeness statement |
| `bsi_no_embedded_vulnerabilities` | **PASS** (`0`) | **PASS** (`0` — separate OpenVEX) | Standards separation |
| `cisa_generation_context_present` | **FAIL** | **PASS** (`post-build`) | Lifecycle stage |
| `quality_no_suspicious_distro_cpes` | **FAIL** (`3` `debian_package:*`) | **PASS** (`0`) | **Upstream data bug** |
| `cisa_author_signature_present` (`--strict`) | *UNSIGNED* | **PASS** (JSF 0.82 Ed25519) | Downstream signature |

---

## 2. Three Concrete Upstream CPE Hygiene Bugs Found

Even judged strictly as upstream SDK inventories, [`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json) documents three factual defects that break downstream NVD/vulnerability scanning:

1. **Linux-distro CPEs on bare-metal libraries**: `STM32CubeF4 v1.29.0` maps `lwIP 2.1.2` to `cpe:2.3:a:debian_package:liblwip-dev:2.1.2:dfsg1-1:*:*:*:*:*:*` and `libjpeg` to `cpe:2.3:a:debian_package:libjpeg-progs:8d:1+deb7u1:*:*:*:*:*:*`.
2. **Misspelled CPE in `STM32CubeH7 v1.13.1`**: both lwIP CPE entries read `cpe:2.3:a:iwip_project:iwip:2.2.1` (`iwip`, not `lwip`), causing automated NVD queries to silently return zero matches.
3. **Missing Mbed TLS identifiers & wrong FreeRTOS CPE type**: both Mbed TLS entries in `CubeF4` and `CubeH7` omit CPE and PURL entirely, while `CubeF4` tags FreeRTOS as `a:amazon:freertos` instead of NVD's OS type `o:amazon:freertos`.

---

## 3. Eliminating Multi-Version Shadow Trees

In `stm32h7-can-sniffer`, one checkout contains:

- Three copies of Mbed TLS (`2.16.2`, `3.0.0`, and **`3.6.5`** actually linked into the bootloader)
- Two copies of FreeRTOS (`10.3.1` and **`11.1.0`** actually linked)
- Two copies of lwIP (**`2.1.2`** linked and `2.2.2` unused)

`cra-stm32` resolves versions strictly via `dwarf-macro` → `compile-db-header` / `dwarf-cu-header` (`-g2`) → `ioc-metadata` → `source-fallback`.

---

## 4. Conservative Article 14 Reachability Triage

```bash
cra-stm32 triage \
  --elf SPI_FullDuplex_ComDMA_CM7_boot.elf \
  --map SPI_FullDuplex_ComDMA_CM7_boot.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-25833
```

- `mbedtls_aes_init` → `LINKED` (exact address in ELF)
- `mbedtls_aes_xts_init` → `DISCARDED_BY_GC_SECTIONS` (exact `.map` line, section, and object)
- `mbedtls_x509_crt_parse` → `NOT_COMPILED`

In `cra-stm32 scan`, bare symbol-table absence alone **never** produces `not_affected` — positive proof (`config_macro_disabled`, `tu_not_compiled`, or non-inline/non-LTO `linker_gc_discarded`) or human `vex_overrides` sign-off is required.

---

## 5. Reproduce Locally

```bash
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json
```
