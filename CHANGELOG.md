[English](#english) | [简体中文](#简体中文)

# Changelog / 更新日志

> **Engineering readiness tool — not legal advice.** / **工程合规准备工具 — 非法律建议。**

---

## English

### [0.3.0] — 2026-12-29

#### Added
- **CISA 2026 JSF 0.82 / Ed25519 Author Signatures** (`src/cra_stm32/signing.py`): interoperable `cryptography` and `openssl` CLI fallback backends, `keygen` / `sign-sbom` / `verify-sbom` commands, `scan --sign-key / --key-id`, `check-sbom --public-key`, and mandatory failure on tampered/mismatched signatures (`12/12` under `--strict`).
- **Expanded STM32 Ecosystem Catalog**: 12 STM32 HAL families (`F0`, `F1`, `F4`, `F7`, `G0`, `G4`, `H5`, `H7`, `L4`, `U5`, `WB`, `WL`) plus **Eclipse ThreadX**, **Eclipse NetX Duo**, **littlefs**, **wolfSSL**, and **STM32Cube SBSFU**.
- **Open-Source Release Pack & Bilingual Docs**: Apache-2.0 `LICENSE`, bilingual `README`, `docs/en/` & `docs/zh-CN/`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, issue templates, static landing page (`site/index.html` & `site/zh-CN.html`), and sanitized Ed25519-signed showcase (`examples/sample-output/`).

### [0.2.0] — 2026-12-29
- Official offline **CycloneDX 1.6 JSON Schema** validation (`tests/schemas/cyclonedx-1.6/`).
- **18/18 linked components resolved (0 `unknown`)** across 4 compiled STM32 targets (5 ELFs), adding `LwRB`, `MCUboot` PURL, `FatFs` `R0.15a`, `coreJSON`, `CMSIS-RTOS2`, and `zenoh-pico`.
- Optional stdlib-only **NVD API v2** CPE sync (`sync-cves`, `scan --online / --nvd-cache`) with local JSON cache.
- **Annex VII / Article 14 / CVD Dossier Exporter** (`export-dossier`, `scan --dossier`) citing EU OJ `Communication C/2026/6013`.
- GitHub Actions CI (`.github/workflows/ci.yml`).

### [0.1.0] — 2026-12-29
- Local-first CLI (`init-config`, `scan`, `check-sbom`, `triage`) with 4-tier provenance engine.
- BSI TR-03183-2 v2.1.0 & CISA 2026 SBOM validator (`1/11` ST official vs `11/11` `cra-stm32`).
- Standalone OpenVEX v0.2.0 generator with GNU ld `--gc-sections` symbol reachability evidence.
- Curated 15-CVE offline STM32 advisory database and ST official SBOM audit script (`scripts/audit_st_sbom.py`).

---

## 简体中文

### [0.3.0] — 2026-12-29

#### 新增
- **CISA 2026 JSF 0.82 / Ed25519 作者签名**（`src/cra_stm32/signing.py`）：支持可互操作的 `cryptography` 与 `openssl` CLI 回退双后端，新增 `keygen` / `sign-sbom` / `verify-sbom` 命令、`scan --sign-key / --key-id`、`check-sbom --public-key`；篡改或错公钥强制校验失败，合法签名在 `--strict` 下达 **`12/12`**。
- **扩展 STM32 生态目录**：覆盖 **12 个 HAL 家族**（`F0`、`F1`、`F4`、`F7`、`G0`、`G4`、`H5`、`H7`、`L4`、`U5`、`WB`、`WL`），新增 **Eclipse ThreadX**、**Eclipse NetX Duo**、**littlefs**、**wolfSSL** 与 **STM32Cube SBSFU**。
- **开源发布包与中英文双语文档**：Apache-2.0 `LICENSE`、双语 `README`、`docs/en/` 与 `docs/zh-CN/`、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`、Issue 模板、双语静态落地页（`site/index.html` & `site/zh-CN.html`）以及脱敏 Ed25519 签名样例（`examples/sample-output/`）。

### [0.2.0] — 2026-12-29
- 离线官方 **CycloneDX 1.6 JSON Schema** 校验（`tests/schemas/cyclonedx-1.6/`）。
- 4 个真实编译 STM32 靶场（5 个 ELF）**18/18 链接组件全部解析（0 个 `unknown`）**。
- 可选纯标准库 **NVD API v2** CPE 同步（`sync-cves`、`scan --online / --nvd-cache`）。
- **Annex VII / Article 14 / CVD 文档包导出器**（`export-dossier`、`scan --dossier`，引用 `Communication C/2026/6013`）。
- GitHub Actions CI 工作流（`.github/workflows/ci.yml`）。

### [0.1.0] — 2026-12-29
- 本地优先 CLI（`init-config`、`scan`、`check-sbom`、`triage`）与 4 级版本溯源引擎。
- BSI TR-03183-2 v2.1.0 与 CISA 2026 校验器（ST 官方 `1/11` vs `cra-stm32` `11/11`）。
- 基于 GNU ld `--gc-sections` 证据的独立 OpenVEX v0.2.0 生成器。
- 15 条核验的离线 STM32 CVE-符号数据库及 ST 官方 SBOM 审计脚本（`scripts/audit_st_sbom.py`）。
