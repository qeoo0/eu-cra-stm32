**English** | [简体中文](../zh-CN/01-architecture-and-ecosystem.md) | [Docs Index](../README.md)

# 01 — Architecture & Ecosystem Selection

> **Engineering readiness tool — not legal advice.**

## 1. Initial Ecosystem Scope: STM32Cube + FreeRTOS

After evaluating primary silicon-vendor tooling, open-source ecosystem maturity, and EU CRA engineering requirements as of **December 2026**, `cra-stm32` focuses first on **STM32Cube + FreeRTOS** (and core STM32 industrial middlewares including **Eclipse ThreadX**, **NetX Duo**, **lwIP**, **Mbed TLS**, **wolfSSL**, **MCUboot**, **STM32Cube SBSFU**, and **littlefs**):

| Dimension | ESP-IDF (ESP32) | STM32Cube + FreeRTOS *(Primary Focus)* |
| :--- | :--- | :--- |
| **Vendor-supplied SBOM tooling** | Espressif ships `esp-idf-sbom` (v1.5.0+, emitting CycloneDX 1.6 & `--vex-format openvex`), Security Dashboard, and explicit LTS support windows. | ST partners with Black Duck to ship package-level `sbom_cdx.json` inside `STM32Cube` firmware packs, but **STM32CubeMX / STM32CubeIDE provide no project-level post-build SBOM export** for linked firmware images. |
| **Key technical gaps** | `esp-idf-sbom` still omits several BSI TR-03183-2 fields by default (creator contact, SHA-512, firmware `.bin` entry) and `sdkconfig` security checks. | ST's package SBOM describes the entire SDK archive rather than what is actually linked into a customer's `.elf`, fails BSI TR-03183-2 v2.1.0 & CISA 2026 checks (Section 3), and provides no `--gc-sections` symbol reachability proof. |
| **Open-source landscape** | Multiple ESP-IDF SBOM helpers and vendor scripts already exist around `sdkconfig` and `dependencies.lock`. | Industrial STM32 teams face fragmented toolchains (CubeIDE, CMake, Makefile, Keil, IAR) with limited offline-first CLI tooling capable of parsing GNU ld `.map` reachability. |
| **Engineering approach** | Standard `sdkconfig` + lockfile parsing. | **Build-artifact-first pipeline** consuming `.elf`, `.bin`, `.map`, `.ioc`, and `compile_commands.json` directly. |
| **Typical firmware profile** | Connected consumer/edge modules with unified SDK layouts. | Long-lived industrial controllers, meters, EV chargers (OCPP), and gateways on `STM32F4/F7/H5/H7/G4/WB/WL` often carrying vendored `lwIP`, `Mbed TLS`, and `FreeRTOS` trees. |

---

## 2. Build-Artifact-First Architecture (4-Tier Provenance)

Rather than maintaining fragile parsers for every IDE project format, `cra-stm32` analyzes the **post-build outputs** emitted by GCC-based STM32 toolchains:

1. **Linked ELF Binary (`.elf`) & Deployable Images (`.bin`)**:
   - Computes **SHA-512** and **SHA-256** digests on every deployable binary (raw, signed, signed+encrypted).
   - Extracts `.comment` compiler version and `arm-none-eabi-nm` defined symbols proving which libraries are actually linked.
   - Streaming-parses `.debug_macro` sections (when built with `-g3`) as **Tier 1 (`dwarf-macro`)** version provenance.
2. **Compile Database & Active Headers (`compile_commands.json`)**:
   - Extracts active `-I` include directories and hardening flags (`-fstack-protector-*`, `-D_FORTIFY_SOURCE`, `-DNDEBUG`).
   - Reads headers and anchored library manifests strictly from active compile paths as **Tier 2 (`compile-db-header`)**, eliminating shadow-tree false positives.
3. **STM32CubeMX Project File (`.ioc`)**:
   - Parses `ProjectManager.DeviceId`, `ProjectManager.FirmwarePackage`, `Mcu.ContextProject` (TrustZone status), enabled IPs (`IWDG`, `WWDG`, `ETH`), and `X-CUBE-*` expansion packs as **Tier 3 (`ioc-metadata`)**.
4. **Source Directory Fallback**:
   - Whole-tree fallback scan (**Tier 4: `source-fallback`**) executed only when Tiers 1–3 return no version; flags multi-version conflicts explicitly instead of guessing.
5. **GNU Linker Map (`.map`)**:
   - Tracks `Archive member included` and `Discarded input sections` (supporting wrapped lines and single-shot `/tmp/cc*.o` builds) to prove whether vulnerable symbols survived `-ffunction-sections -fdata-sections -Wl,--gc-sections` for Article 14 OpenVEX triage.

---

## 3. Empirical Audit of ST's Official STM32Cube SBOMs

> *Note: ST's newer `STM32CubeF4` (`v1.29.0`, generated `2026-10-29`) and `STM32CubeH7` (`v1.13.1`, generated `2026-10-01`) `sbom_cdx.json` files DO list `FreeRTOS`, `LwIP`, and `MbedTLS` entries (correcting gaps seen in older releases such as `CubeF4 v1.28.3`). However, programmatic auditing against **BSI TR-03183-2 v2.1.0** and **CISA 2026 Minimum Elements** reveals concrete structural and data-quality failures that remain.*

| Check / Metric | `STM32CubeF4` (`v1.29.0`, `2026-10-29`) | `STM32CubeH7` (`v1.13.1`, `2026-10-01`) | BSI TR-03183-2 / CISA 2026 Target |
| :--- | :--- | :--- | :--- |
| CycloneDX `specVersion` | **`1.5`** *(FAIL)* | **`1.5`** *(FAIL)* | `>= 1.6` |
| Generator tools | Black Duck Hub `2026.7.0` + `cyclonedx-core-java 5.0.5` | Black Duck Hub `2026.7.0` + `cyclonedx-core-java 5.0.5` | Build-time tool w/ version |
| Total components (dup names) | `140` (`5` duplicate names) | `122` (`6` duplicate names) | Deduplicated linked components |
| Components w/ `version` | `140 / 140` | `122 / 122` | `100%` (or explicit `unknown`) |
| Components w/ `purl` / `cpe` | **`1` / `7`** | **`3` / `7`** | Verified upstream PURL/CPE |
| Components w/ `licenses` (SPDX ID/expr) | `139` (`76` SPDX ID/expr) | `121` (`76` SPDX ID/expr) | SPDX ID/expression |
| Components w/ any hash / **`SHA-512`** | **`0` / `0`** *(FAIL)* | **`0` / `0`** *(FAIL)* | `SHA-512` on deployable artifact |
| Root package `SHA-512` | **Missing** *(FAIL)* | **Missing** *(FAIL)* | Mandatory (BSI TR-03183-2) |
| Author or Supplier contact (email/URL) | **`0 / 140`** *(FAIL)* | **`0 / 122`** *(FAIL)* | Email or URL required (BSI) |
| BSI file properties (`bsi:component:*`) | **`0`** *(FAIL)* | **`0`** *(FAIL)* | `executable`/`archive`/`structured` |
| Dependency entries (covered refs) | `7` (`7 / 141` refs) | `8` (`8 / 123` refs) | Full graph + completeness statement |
| `compositions` / `lifecycles` / `signature` | **`0` / `0` / `False`** *(FAIL)* | **`0` / `0` / `False`** *(FAIL)* | Declared completeness, `post-build`, signature |
| Embedded `vulnerabilities[]` | `0` *(PASS)* | `0` *(PASS)* | `0` (must be in separate VEX) |
| `MbedTLS` entries missing CPE & PURL | **`2 / 2`** | **`2 / 2`** | Verified identifier for CVE lookup |
| Suspicious OS-distro / typo CPEs | **`3`** (`debian_package:liblwip-dev`, `libjpeg-progs`) | **`1`** `debian_package:libjpeg-progs` + **`2`** `iwip_project:iwip` typo | Upstream embedded CPEs only |
| **`audit_st_sbom.py` checks failed** | **`9 / 10` failed** | **`9 / 10` failed** | `0 / 10` failed |

Source: [`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json) (reproducible via `python3 scripts/audit_st_sbom.py`).

### Key Takeaways
1. ST's SBOM describes the **full SDK download**, not the binary flashed onto your device.
2. ST's latest snapshots use **CycloneDX 1.5**, failing BSI TR-03183-2's `>= 1.6` requirement.
3. Missing **SHA-512 hashes**, missing **supplier/author contacts**, near-zero **PURLs**, `debian_package:*` CPEs, and the `iwip_project:iwip` typo break automated vulnerability tracking.
4. Package SBOMs cannot provide **`--gc-sections` reachability evidence** for Article 14 24h/72h triage.

---

## 4. Primary References

- STMicroelectronics CRA Resource Hub & Wiki:
  - <https://wiki.st.com/stm32mcu/wiki/Security:Deep_dive_on_CRA>
  - <https://wiki.st.com/stm32mcu/wiki/Security:Q%26A_for_CRA>
  - <https://wiki.st.com/stm32mcu/wiki/Security:STM32_Software_security_policies_Q%26A>
- ST Official Package SBOMs:
  - `STMicroelectronics/STM32CubeF4` (`sbom_cdx.json`)
  - `STMicroelectronics/STM32CubeH7` (`sbom_cdx.json`)
- Espressif CRA & SBOM References:
  - <https://developer.espressif.com/blog/2026/09/esp32-cra-obligations-and-deadlines/>
  - <https://github.com/espressif/esp-idf-sbom>
