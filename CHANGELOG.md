[English](#english) | [简体中文](#简体中文)

# Changelog / 更新日志

> **Engineering readiness tool — not legal advice.** / **工程合规准备工具 — 非法律建议。**

---

## English

### [0.4.1] — 2026-12-30

#### Fixed
- **Eliminated 12× same-family HAL false positives (`src/cra_stm32/analyzer.py`, `catalog.py`)**: `_infer_hal_family_id()` now checks DWARF `.debug_macro`, CubeMX `.ioc`, linker `.map` (linked + discarded objects), DWARF `.debug_info` compile units (`-g2`), `compile_commands.json` paths, and unique header hits. If the exact STM32 family still cannot be resolved, at most **one** `stm32_hal_generic` entry is emitted instead of fanning out across all 12 families.
- **Prevented missed components & silent high-severity CVE drops (`catalog.py`, `analyzer.py`)**: Expanded `symbol_probes` and `symbol_prefixes` for `lwIP` (covering `mqtt_*`, `snmpv3_*`, `snmp_parse_*`, `mdns_*`, `lowpan6_*`, `icmp6_*`, `zepif_*`, exact `tcpip_*` without colliding with Mongoose's `tcpip_mapip`), `FreeRTOS-Kernel`, `Mbed TLS`, and `MCUboot`, plus unambiguous `deep-vex` `.map`/CU object-path fallback. Added an **unconditional orphan / unknown-version vulnerable symbol sweep** so any linked CVE symbol emits `under_investigation` (and surfaces missing components as `version="unknown"`) even if version resolution fails.
- **Removed aggressive macro-guard heuristics (`analyzer.py`)**: Removed the `is_standalone` "undefined in header ⇒ disabled" assumption. Header exclusions require explicit `#define MACRO 0` or `#undef MACRO` cross-checked against `compile_commands.json` `-D` flags. `.debug_macro` absence proofs now require the component's own version macro to be present in `.debug_macro` (proving that library itself was built with `-g3`).
- **Automatic RFC 7638 Ed25519 `keyId` thumbprint (`signing.py`)**: Signatures without an explicit `--key-id` now embed a deterministic RFC 7638 OKP/Ed25519 thumbprint (`ed25519:<sha256_b64url[:16]>`) instead of omitting `keyId` (`unspecified`).
- **Real ARM Cortex-M GCC tests in CI (`tests/test_arm_gcc_regressions.py`, `.github/workflows/ci.yml`)**: CI now installs `gcc-arm-none-eabi` + `binutils-arm-none-eabi` and compiles freestanding Cortex-M4 fixtures on every push to test Bugs A/B/C/D end-to-end with zero external testbed needed.

### [0.4.0] — 2026-12-29

#### Added & Hardened
- **Conservative OpenVEX `not_affected` Proof Engine**: Bare `.symtab` absence no longer emits `not_affected`. Automatic exclusions require positive evidence (`config_macro_disabled`, `tu_not_compiled` from `compile_commands.json` or marker-verified DWARF `.debug_info`, or non-inline/non-LTO `linker_gc_discarded` covering all target symbols).
- **Human-in-the-Loop `vex_overrides` & Policy Controls**: Added validated `vex_overrides` and `vex_auto_not_affected` in `cra-stm32.yaml`, plus `--no-auto-not-affected` CLI flag.
- **Stripped-ELF Guard & `-g2` DWARF CU Support**: Default `scan` refuses stripped ELFs; `--allow-stripped` enters degraded mode (`compositions[].aggregate = "incomplete"`, zero auto `not_affected`). Added streaming `readelf -wi --dwarf-depth=1` CU extraction for standard `-g2` builds without `-g3`, plus LTO detection and `.rodata` banner fallback.
- **Multi-Toolchain Linker `.map` Parser**: Added **Keil MDK `armlink`** (ARMCC v5 `i.fn` & ARMClang v6 `.text.fn`) and **IAR EWARM `ilinkarm`** (`*** MODULE SUMMARY`, `*** ENTRY LIST` with `'`-separated hex addresses, optional `--log unused_fragments`) alongside GNU ld.
- **MITRE-Verified Core-Stack Rulebook v2.0**: Expanded and focused `stm32_cves.json` onto **35 `PUBLISHED` CVEs** verified live against `cveawg.mitre.org` (`FreeRTOS-Kernel`: 9, `lwIP`: 8, `Mbed TLS`: 12, `MCUboot`: 6) with `source_files`, `config_guards`, and `may_inline` flags. Removed two unverified legacy Mbed TLS placeholder entries from v0.1–v0.3. Marked non-core libraries explicitly as `sbom-only`.
- **De-fluffed Annex I Checks & Docs**: Organizational YAML booleans (`has_factory_reset`, `has_cvd_policy`) stay `MANUAL` unless concrete files exist; docs/landing page reframed around `pre-build` SDK vs `post-build` product lifecycle stages with an explicit **Known Limitations** section.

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

### [0.4.1] — 2026-12-30

#### 修复
- **彻底消除 12 个同族 HAL 大规模误报（`src/cra_stm32/analyzer.py`、`catalog.py`）**：新增 `_infer_hal_family_id()`，依次综合 DWARF `.debug_macro`、`.ioc`、`.map`（链接及裁剪对象）、DWARF `.debug_info` 编译单元（`-g2`）、`compile_commands.json` 路径及唯一头文件命中；即便所有线索都无法确定具体型号，最多只输出 **1 个** `stm32_hal_generic`（家族未解析），不再一次吐出 12 个假 HAL。
- **堵住关键组件漏检导致高危 CVE 静默消失（`catalog.py`、`analyzer.py`）**：大幅扩充 `lwIP`（补齐 `mqtt_*`、`snmpv3_*`、`snmp_parse_*`、`mdns_*`、`lowpan6_*`、`icmp6_*`、`zepif_*` 及精确 `tcpip_*` 探针，避开 Mongoose 的 `tcpip_mapip` 误撞）、`FreeRTOS-Kernel`、`Mbed TLS`、`MCUboot` 的符号探针与前缀，并新增 **无条件孤儿/未知版本漏洞符号兜底扫描**——只要规则库中的漏洞符号被链接进固件，即便组件漏检或版本号为 `unknown`，也强制产出 `under_investigation` 并把该组件补录进 SBOM。
- **移除启发式宏排除推断（`analyzer.py`）**：删除 `is_standalone`“头文件未定义即视为禁用”的启发式判断；头文件排除仅认显式 `#define MACRO 0` 或 `#undef MACRO`，并与 `compile_commands.json` 中的 `-D` 参数交叉校验（`-DLWIP_DNS=1` 强制覆写头文件）。`.debug_macro` 缺失证明仅在该组件自身的版本宏也出现在 `.debug_macro` 时才生效（确认该库本身开启了 `-g3`）。
- **自动 RFC 7638 Ed25519 `keyId` 指纹（`signing.py`）**：未显式传入 `--key-id` 时自动写入确定的 RFC 7638 OKP/Ed25519 公钥指纹（`ed25519:<sha256_b64url[:16]>`），告别 `unspecified`。
- **CI 内置真实 ARM Cortex-M GCC 回归测试（`tests/test_arm_gcc_regressions.py`、`.github/workflows/ci.yml`）**：CI 安装 `gcc-arm-none-eabi` + `binutils-arm-none-eabi`，每次推送现场编译 Cortex-M4 固件夹具，直接回归验证 A/B/C/D 全部用例。

### [0.4.0] — 2026-12-29

#### 新增与加固
- **保守 OpenVEX `not_affected` 正向证明引擎**：单纯 `.symtab` 缺失不再自动判定 `not_affected`。自动排除必须具备正向证据（`config_macro_disabled`、来自 `compile_commands.json` 或含核心标记校验的 DWARF `.debug_info` 的 `tu_not_compiled`，或无内联且非 LTO 下的全部符号 `linker_gc_discarded`）。
- **人工复核 `vex_overrides` 与策略开关**：在 `cra-stm32.yaml` 新增经校验的 `vex_overrides` 与 `vex_auto_not_affected`，CLI 新增 `--no-auto-not-affected`。
- **Stripped ELF 拦截与 `-g2` DWARF CU 支持**：默认 `scan` 拒绝已剥离符号表的 ELF；显式 `--allow-stripped` 进入降级模式（`compositions[].aggregate = "incomplete"` 且关闭全部自动 `not_affected`）。新增流式 `readelf -wi --dwarf-depth=1` 编译单元路径提取、LTO 检测与 `.rodata` 横幅回退。
- **三大工具链 `.map` 解析器**：在 GNU ld 之外新增 **Keil MDK `armlink`**（ARMCC v5 `i.fn` 与 ARMClang v6 `.text.fn`）与 **IAR EWARM `ilinkarm`**（`*** MODULE SUMMARY`、`*** ENTRY LIST` 单引号十六进制地址、可选 `--log unused_fragments`）。
- **MITRE 核验的核心栈规则库 v2.0**：`stm32_cves.json` 收窄聚焦至经 `cveawg.mitre.org` 实时校验的 **35 条 `PUBLISHED` CVE**（`FreeRTOS-Kernel`：9、`lwIP`：8、`Mbed TLS`：12、`MCUboot`：6），附 `source_files`、`config_guards`、`may_inline`；彻底移除 v0.1–v0.3 中两条未经核验的旧版 Mbed TLS 占位条目。非核心库显式标记为 `sbom-only`。
- **去水分 Annex I 检查与文档重写**：YAML 布尔项（`has_factory_reset`、`has_cvd_policy`）无实际文件证据时保持 `MANUAL`；README、基准报告与展示页改为客观区分 `pre-build` SDK 与 `post-build` 出货固件，并新增**已知局限与适用边界**章节。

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
