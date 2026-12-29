[English](#english) | [简体中文](#简体中文)

# Contributing / 贡献指南

> **Engineering readiness tool — not legal advice.** / **工程合规准备工具 — 非法律建议。**

---

## English

Contributions improving STM32Cube + FreeRTOS component coverage, verified CVE-to-symbol mappings, parser accuracy, or documentation are welcome.

### Standing Rules
1. **Minimal runtime dependencies**: Keep `[project].dependencies` strictly `click` and `PyYAML`.
2. **Offline-first default**: `scan`, `check-sbom`, `triage`, `sign-sbom`, `verify-sbom`, and `pytest` must work offline.
3. **Preserve the disclaimer**: Retain `Engineering readiness tool — not legal advice.` on CLI outputs, docs, and templates.
4. **No secrets or binaries**: Never commit `.pem`, `.key`, `.elf`, `.bin`, `.hex`, `.map`, `.ioc`, or cloned repos under `testbed/repos/`.
5. **No Linux-distro CPEs**: Never add `debian_package:*` CPEs for bare-metal libraries.

### Common Workflows
- **Add STM32 HAL / middleware**: Add `ComponentSpec` in `src/cra_stm32/catalog.py`, Tier-1 macro extraction in `src/cra_stm32/parsers/elf_parser.py`, Tier-2/Tier-4 extraction in `src/cra_stm32/parsers/source_scanner.py`, and synthetic unit tests in `tests/`.
- **Add CVE-to-symbol rule**: Verify CVE ID, version range, fixed version, and C symbol(s) against NVD/CVE.org/vendor PSIRT, update `src/cra_stm32/data/stm32_cves.json`, and add a test.
- **Run tests**: `pip install -e ".[dev]" && pytest -v` (see [docs/en/04-testbed-inventory.md](docs/en/04-testbed-inventory.md) to build the optional local testbed).

---

## 简体中文

欢迎贡献更多 STM32Cube + FreeRTOS 组件规则、经过核验的 CVE-符号映射、解析器修复或双语文档改进。

### 基本约定
1. **极简运行时依赖**：`[project].dependencies` 仅保留 `click` 与 `PyYAML`。
2. **默认纯离线**：`scan`、`check-sbom`、`triage`、`sign-sbom`、`verify-sbom` 与 `pytest` 必须在断网环境通过。
3. **保留免责声明**：所有 CLI 输出、文档与模板须保留 `Engineering readiness tool — not legal advice.`。
4. **严禁提交密钥与二进制**：切勿提交 `.pem`、`.key`、`.elf`、`.bin`、`.hex`、`.map`、`.ioc` 或 `testbed/repos/` 克隆源码。
5. **禁用 Linux 发行版 CPE**：不要为裸机固件库添加 `debian_package:*` 类 CPE。

### 常见贡献流程
- **新增 STM32 HAL / 中间件**：在 `src/cra_stm32/catalog.py` 新增 `ComponentSpec`，在 `elf_parser.py` 补充 Tier-1 宏提取，在 `source_scanner.py` 补充 Tier-2/Tier-4 头文件提取，并在 `tests/` 添加合成单测。
- **新增 CVE-符号规则**：对照 NVD / CVE.org / 原厂 PSIRT 核实 CVE 编号、影响范围、修复版本与 C 函数符号，写入 `src/cra_stm32/data/stm32_cves.json` 并补充测试。
- **运行测试**：`pip install -e ".[dev]" && pytest -v`（构建可选本地真实靶场见 [docs/zh-CN/04-testbed-inventory.md](docs/zh-CN/04-testbed-inventory.md)）。
