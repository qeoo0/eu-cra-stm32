**English** | [简体中文](../zh-CN/03-sbom-and-vex-spec.md) | [Docs Index](../README.md)

# 03 — SBOM & VEX Engineering Specification

> **Engineering readiness tool — not legal advice.**
> Primary target formats: **CycloneDX 1.6 JSON** (SBOM) + separate **OpenVEX v0.2.0 JSON** (vulnerability/reachability statements).

The EU CRA text (`Annex I, Part II(1)`) mandates *"a commonly used and machine-readable format covering at the very least the top-level dependencies."* To satisfy EU procurement, German customer audits, and international expectations with **one artifact pipeline**, `cra-stm32` emits the **strict superset** of:

1. **BSI TR-03183-2 v2.1.0** (20 August 2025 — German Federal Office for Information Security technical guideline).
2. **2026 Minimum Elements for a Software Bill of Materials (SBOM)** (29 July 2026 — CISA, NSA, FBI, BSI, ANSSI, ACSC, Cyber Centre, NÚKIB, et al.; replaces NTIA 2021).

---

## 1. Non-Negotiable Architecture Rules

1. **CycloneDX ≥ 1.6 JSON**: Emits `"bomFormat": "CycloneDX"`, `"specVersion": "1.6"`, validated offline against the official `bom-1.6.schema.json` + `jsf-0.82.schema.json` (`0` errors). SWID tags were dropped in CISA 2026.
2. **Strict Separation of SBOM and Vulnerabilities**:
   - **BSI TR-03183-2 forbids embedding `vulnerabilities[]` inside the SBOM**, because SBOM composition is static per build while vulnerability status changes continuously.
   - `cra-stm32` emits `sbom.cdx.json` (zero `vulnerabilities` key) **plus** a standalone `vex.openvex.json` (`@context: "https://openvex.dev/ns/v0.2.0"`).
   - Automatic `"status": "not_affected"` (`"justification": "vulnerable_code_not_present"`) is emitted **only** with positive proof: `config_macro_disabled`, `tu_not_compiled` (`compile_commands.json` or marker-verified DWARF `.debug_info`), or non-inline / non-LTO `linker_gc_discarded` across **all** target symbols (GNU ld, Keil `armlink`, or IAR `ilinkarm` with `--log unused_fragments`). Bare `.symtab` absence remains `"under_investigation"`; human sign-offs live in `cra-stm32.yaml` `vex_overrides`.
3. **Zero License Bleed onto Proprietary Firmware**:
   - `metadata.component` carries **only** the manufacturer's declared distribution license (e.g. `LicenseRef-Proprietary` emitted as SPDX `expression` per CycloneDX 1.6 schema), never a union of linked OSS library licenses.
4. **Explicit `post-build` Context & Honest Unknowns**:
   - Missing data is never fabricated or silently omitted; `compositions[0].aggregate` reports `"incomplete_first_party_only"` when all linked components resolve on an unstripped ELF, `"incomplete"` in `--allow-stripped` degraded mode, or `"unknown"` if any version remains unresolved.

---

## 2. BSI TR-03183-2 v2.1.0 Field Mapping

| Requirement | Mandatory? | CycloneDX 1.6 JSON Field | `cra-stm32` v0.4.0 Implementation |
| :--- | :--- | :--- | :--- |
| Format & version | Required | `bomFormat: "CycloneDX"`, `specVersion: "1.6"` | Validated offline against official JSON Schema |
| Timestamp | Required | `metadata.timestamp` (RFC 3339 UTC) | Generated at scan time |
| SBOM creator contact | Required | `metadata.authors[].email` / `metadata.manufacturer` | From `cra-stm32.yaml` |
| Component name & version | Required | `components[].name`, `.version` | 4-tier provenance (`dwarf-macro` → `compile-db-header` → `ioc-metadata` → `source-fallback`) |
| Supplier contact | Required | `components[].supplier.name` + `.url[]` | Curated upstream catalog (12 HAL families + 15 middlewares) |
| Distribution license | Required | `components[].licenses[]` (SPDX ID or `expression`) | `acknowledgement: "declared"` in schema-compliant location |
| Deployable filename | Required | `bsi:component:filename` | Actual `.bin` / `.elf` filename |
| **SHA-512 hash** | **Required** | `hashes[]: {"alg": "SHA-512", "content": "..."}` | Computed on primary and extra deployable images + ELF |
| File properties | Required | `bsi:component:{executable,archive,structured}` | Present on root and every component |
| Dependency graph & completeness | Required | `dependencies[]` + `compositions[]` | 100% `bom-ref` coverage + completeness aggregate |
| Additional identifiers | Additional | `components[].purl`, `.cpe` | Verified upstream PURL/CPE (zero `debian_package:*` CPEs) |
| **No embedded vulnerabilities** | **Forbidden** | Omit `vulnerabilities` key | Emitted separately in `vex.openvex.json` |

> **Static-Linking Nuance on Monolithic MCUs**: FreeRTOS, lwIP, and Mbed TLS are statically compiled into one `.elf`/`.bin` image with no separate deployable file on the device. `cra-stm32` computes SHA-512 on every deployable `.bin`/`.elf`, marks static source libraries with `cra:deploymentForm: "statically-linked-into-firmware"`, and outputs a clear advisory note to confirm interpretation with your German customer / MSA.

---

## 3. 2026 CISA Minimum Elements (17 Fields + 6 Practices)

Published **29 July 2026** (`CSI_2026_cisa_sbom_minimum_elements_508c.PDF`):

### A. 9 SBOM Metadata Fields

| # | CISA 2026 Field | CycloneDX 1.6 Representation | Status in v0.4.0 |
| :- | :--- | :--- | :--- |
| 1 | **SBOM Author** | `metadata.authors[]` | Implemented |
| 2 | **SBOM Author Signature** *(new)* | `signature` (JSF 0.82 enveloped `Ed25519` + OKP JWK) | **Implemented** (`keygen`, `sign-sbom`, `verify-sbom`, `scan --sign-key`; `cryptography` + `openssl` fallback) |
| 3 | **Data Format Name** | `bomFormat: "CycloneDX"` | Implemented |
| 4 | **Data Format Version** | `specVersion: "1.6"` | Implemented |
| 5 | **SBOM Generation Context** *(new)* | `metadata.lifecycles[].phase = "post-build"` + `cisa:generationContext = "after-build"` | Implemented |
| 6 | **Timestamp** | `metadata.timestamp` | Implemented |
| 7 | **Tool Name** | `metadata.tools.components[].name` (`cra-stm32`) | Implemented |
| 8 | **Tool Version** | `metadata.tools.components[].version` | Implemented |
| 9 | **SBOM Version** | `serialNumber` (`urn:uuid:...`) + `version` | Implemented |

### B. 8 Component Data Fields
10. **Component Producer** (`components[].supplier`)
11. **Component Name** (`components[].name`)
12. **Component Version** (`components[].version`)
13. **Software Identifiers** (`components[].purl` / `components[].cpe`)
14. **Component Hash Value** (`components[].hashes[].content`)
15. **Component Hash Algorithm** (`"SHA-512"` + `"SHA-256"`)
16. **Component License** (`components[].licenses[]`)
17. **Dependency Relationships** (`dependencies[]`)

### C. 6 Practices
1. **Coverage**: Includes statically linked, vendored, and copied C/C++ libraries surviving linking.
2. **Unknown Information Declaration**: Explicit `unknown` rather than silent omission.
3. **Machine-Processable Formats**: CycloneDX 1.6 / SPDX 3.0.1 only (SWID dropped).
4. **Frequency**: Regenerate per build/release in CI.
5. **Distribution & Delivery**: Secure delivery & cryptographic authenticity verification (`verify-sbom`, `check-sbom --strict --public-key`).
6. **Accuracy**: Every component records provenance tier (`dwarf-macro` / `compile-db-header` / `ioc-metadata` / `source-fallback`) and evidence path.

---

## 4. Standalone OpenVEX Output (`vex.openvex.json`)

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.invalid/vex/firmware-1.0.0",
  "author": "security@example.com",
  "timestamp": "2026-12-29T00:00:00Z",
  "version": 1,
  "tooling": "cra-stm32/0.3.0",
  "statements": [
    {
      "vulnerability": { "name": "CVE-2020-22284" },
      "products": [
        {
          "@id": "pkg:generic/vendor/device-fw@1.0.0",
          "identifiers": { "purl": "pkg:generic/vendor/device-fw@1.0.0" },
          "hashes": { "sha-512": "<hex>", "sha-256": "<hex>" }
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "Vulnerable symbol(s) discarded by GNU ld --gc-sections or absent from symbol table."
    }
  ]
}
```

---

## 5. Primary Source URLs

- BSI TR-03183-2 v2.1.0 PDF: <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile&v=6>
- BSI CycloneDX Property Taxonomy: <https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy>
- CISA 2026 Minimum Elements for SBOM: <https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom>
- OpenVEX Specification v0.2.0: <https://github.com/openvex/spec>
