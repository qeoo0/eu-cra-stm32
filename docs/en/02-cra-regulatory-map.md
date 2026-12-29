**English** | [简体中文](../zh-CN/02-cra-regulatory-map.md) | [Docs Index](../README.md)

# 02 — EU CRA Regulatory & Engineering Control Map

> **Engineering readiness tool — not legal advice.**
> This document summarizes primary regulatory texts as of **December 2026** for engineering tool design. Only **Regulation (EU) 2024/2847** is legally binding; authoritative interpretation rests with the Court of Justice of the European Union.

---

## 1. Exact Timeline (Regulation (EU) 2024/2847)

| Date | Milestone | Operational Impact for STM32 Manufacturers |
| :--- | :--- | :--- |
| **10 Dec 2024** | Entry into force | Regulation enacted; transition window began. |
| **11 Jun 2026** | Chapter IV applicable | Notification of conformity assessment bodies (Notified Bodies) begins. |
| **27 Jul 2026** | Commission Guidance `C(2026) 5252 final` adopted | Interpretive guidance (84 pages, 67 worked examples, 257 points). |
| **11 Sep 2026** | **Article 14 reporting obligations ACTIVE** | **Mandatory NOW.** Applies to actively exploited vulnerabilities and severe incidents — **including legacy products already on the EU market** (Article 69(3)). |
| **17 Nov 2026** | Official Journal publication: **`Communication C/2026/6013`** | Published version of `C(2026) 5252` in 24 EU languages (same point numbering & 67 examples). **Cite `C/2026/6013` in technical files.** |
| **11 Dec 2027** | **Full applicability** | Annex I essential requirements, SBOM, declared support period, conformity assessment, and CE marking mandatory for products placed on the EU market from this date. |

> **Note**: Do not frame EU CRA as "starting in December 2027." Connected STM32 products placed on the EU market are **already subject to Article 14 reporting as of 11 September 2026**.

---

## 2. Article 14 — Vulnerability & Incident Reporting Workflow

Submissions go through the **ENISA Single Reporting Platform (SRP)** (notifying the designated national CSIRT coordinator and ENISA simultaneously):

1. **≤ 24 hours — Early warning**: From becoming aware of an *actively exploited vulnerability* or a *severe incident* impacting product security (indicate suspected malicious nature and cross-border impact).
2. **≤ 72 hours — Vulnerability / incident notification**: Product identity, nature of exploit/incident, initial impact/severity assessment, and corrective/mitigating measures taken or available.
3. **Final report**:
   - **≤ 14 days** after a corrective or mitigating measure becomes available (actively exploited vulnerabilities).
   - **≤ 1 month** after the 72h notification (severe incidents).

`cra-stm32 triage` and `cra-stm32 export-dossier` produce immediate linked vs `--gc-sections` discarded symbol evidence and pre-filled `article-14-enisa-srp-template.md` fact sheets.

---

## 3. Annex I Part I — Product Security Properties (13 Requirements)

All 13 items under `Annex I, Part I(2)(a)–(m)` mapped to implemented `cra-stm32` v0.3.0 checks:

| Ref | Requirement Summary | Automation Tier | Implemented `cra-stm32` Check / Evidence |
| :--- | :--- | :--- | :--- |
| `(a)` | No known exploitable vulnerabilities at market placement | **Automated** | Linked component inventory → curated offline DB (+ opt-in `--online` NVD API v2) → `.map` reachability filter → standalone OpenVEX. |
| `(b)` | Secure by default configuration + factory reset capability | **Semi-automated** | Scans app/Core sources for hardcoded passwords/PEM keys, checks `NDEBUG` + `-g3` macro retention, validates `has_factory_reset` in config. |
| `(c)` | Addressable via security updates | **Semi-automated** | Detects `MCUboot` / `STM32Cube SBSFU` symbols and signed binary artifacts (`*-signed.bin`). |
| `(d)` | Protection from unauthorised access | **Manual** | Flags authentication/RBAC policies for product-level Annex VII verification. |
| `(e)` | Confidentiality & state-of-the-art crypto | **Automated (config)** | Checks `mbedtls_config.h` and ELF symbols for weak algorithms (`MD5`, `SHA-1`, `DES`, `RC4`, `TLS<1.2`); recognizes `Mbed TLS`, `wolfSSL`, and encrypted images. |
| `(f)` | Integrity of programs, data & config | **Semi-automated** | Detects signature verification symbols (`boot_go`, `bootutil_verify_image`, `mbedtls_pk_verify`, `SE_VerifyHeaderSignature`, `SFU_BOOT_RunSecureBootService`) or signed images. |
| `(g)` | Data minimisation | **Manual** | Prompts telemetry inventory & retention documentation in Annex VII. |
| `(h)` | Availability & DoS resilience | **Semi-automated** | Checks `HAL_IWDG_*` / `HAL_WWDG_*` symbols or `.ioc` IPs plus FreeRTOS `configCHECK_FOR_STACK_OVERFLOW`. |
| `(i)` | Minimise impact on other devices/networks | **Manual** | Prompts network rate-limiting & fail-safe test evidence. |
| `(j)` | Limit attack surfaces | **Automated (config)** | Flags `TrustZoneDisabled` in `.ioc`, enabled `lwIP` services (`LWIP_HTTPD`/`SNMP`/`TELNET`), linked HTTP servers (`httpd_init`/`mg_http_listen`), `.debug_info`, and `--gc-sections` discarded counts. |
| `(k)` | Exploitation mitigation mechanisms | **Automated (ELF/flags)** | Checks `-fstack-protector-*` / `__stack_chk_fail`, `configENABLE_MPU=1` / `ARM_MPU_*`, and `.map` `--gc-sections` usage. |
| `(l)` | Security-relevant logging with opt-out | **Manual** | Prompts audit logging & user opt-out documentation. |
| `(m)` | Secure permanent deletion & data transfer | **Manual + Heuristic** | Reports whether `mbedtls_platform_zeroize` is linked and prompts flash/key wipe documentation. |

---

## 4. Annex I Part II — Vulnerability Handling (8 Requirements)

| Ref | Requirement Summary | `cra-stm32` v0.3.0 Deliverable |
| :--- | :--- | :--- |
| `(1)` | Identify & document components (**SBOM**) | Post-build **CycloneDX 1.6 JSON** (optional JSF 0.82 Ed25519 signature) stored in Annex VII (retained **≥ 10 years or support period**, whichever is longer; Recital 77: not required to be public). |
| `(2)` | Remediate vulnerabilities without delay | Manual PSIRT SLA + release SBOM/VEX diff workflow. |
| `(3)` | Effective & regular security testing | Manual CI archive guidance (SAST, fuzzing, unit tests, SBOM checks). |
| `(4)` | Public disclosure of fixed vulnerabilities | Advisory workflow reminder (CSAF v2.0 / web advisories). |
| `(5)` | Coordinated Vulnerability Disclosure (CVD) policy | Checks `has_cvd_policy` and exports starter `SECURITY-CVD-template.md`. |
| `(6)` | Vulnerability reporting contact | Checks `security_contact` and generates RFC 9116 `/.well-known/security.txt` block. |
| `(7)` | Secure update distribution mechanism | Checks `MCUboot`, `STM32Cube SBSFU`, or signed binary evidence. |
| `(8)` | Timely, free security updates in support period | Warns when `support_period_months < 60` citing `C/2026/6013` Point 126. |

---

## 5. Commission Guidance `C(2026) 5252 final` / `Communication C/2026/6013`

- **Legal status (Point 8)**: Non-binding interpretive guidance widely referenced by national Market Surveillance Authorities (MSAs) and Notified Bodies. **Cite `C/2026/6013` (OJ 17 Nov 2026) in Annex VII files.**
- **Classification & Module A (Points 147–155, Art. 32)**:
  - *Default*: Internal control (Module A) applies only if the **finished product** (not merely the standalone MCU) sits outside Annex III and Annex IV.
  - *Annex III Class I*: Module A requires **full application** of a cited harmonised standard covering all core-functionality risks; otherwise Notified Body assessment (Module B+C or H) is required.
  - *Class II / Annex IV Critical*: Mandatory third-party conformity assessment / certification scheme.
- **Support Period (Points 126, 130, 133; Art. 13(8), 13(10))**:
  - **60 months (5 years) is a minimum floor, NOT a universal default** (Point 126) for 10–15 year industrial hardware.
  - Substantial modifications trigger **re-evaluating** expected lifetime (Point 133).
- **Substantial Modification — 4-Factor Test (Points 107–111; Art. 3(30))**:
  1. New threat vectors?
  2. New attack scenarios?
  3. Increased likelihood?
  4. Increased potential impact?
  - *Point 109 trap*: Even a security update loses the carve-out if it alters product boundaries or adds new external third-party dependencies.

---

## 6. STMicroelectronics CRA Posture vs. Manufacturer Responsibilities

| Layer | Provided by ST | Manufacturer Responsibility (`cra-stm32` Focus) |
| :--- | :--- | :--- |
| **Hardware Root of Trust** | RDP, WRP, TrustZone (`L5/U5/H5/WBA`), HUK, OTFDEC, AES/PKA/TRNG. | Confirming protections are enabled in production firmware & option bytes. |
| **Boot & Update Building Blocks** | STiRoT, SBSFU, Secure Manager, TF-M, dual-bank flash. | Threat model, key provisioning, signing pipeline, anti-rollback, free updates across support period. |
| **Software SBOM** | Package-level Black Duck `sbom_cdx.json` inside `STM32Cube`. | Post-build CycloneDX 1.6 SBOM (linked libraries only, SHA-512, contacts, verified CPE/PURL, JSF Ed25519 signature) + separate OpenVEX. |
| **Technical Documentation** | Primers & hardware selection guides. | Annex VII items `(1)`–`(8)`, Article 14 reporting pack, `C/2026/6013` support-period rationale. |

---

## 7. Primary Source URLs

- EU CRA Legislative Summary: <https://digital-strategy.ec.europa.eu/en/policies/cra-summary>
- Annex I reference: <https://cvdportal.com/cra/annex-i>
- Annex VII reference: <https://enobyte.com/en/legal/cra/annex-vii/>
- Commission Guidance `C(2026) 5252` / `C/2026/6013`: <https://cvdportal.com/cra-guidance/c-2026-5252>
- ST CRA Deep Dive: <https://wiki.st.com/stm32mcu/wiki/Security:Deep_dive_on_CRA>
