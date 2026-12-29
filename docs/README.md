# Documentation Index / 文档索引

> **Engineering readiness tool — not legal advice.** / **工程合规准备工具 — 非法律建议。**

All technical documentation in this repository is maintained in both **English** and **Simplified Chinese (简体中文)** with identical structure.

本仓库所有技术文档均同步维护 **英文** 与 **简体中文** 双版本，结构完全对应。

| # | English (`docs/en/`) | 简体中文 (`docs/zh-CN/`) | Topic / 主题 |
| :-: | :--- | :--- | :--- |
| 01 | [Architecture & Ecosystem](en/01-architecture-and-ecosystem.md) | [架构设计与生态选型](zh-CN/01-architecture-and-ecosystem.md) | STM32Cube + FreeRTOS vs ESP-IDF, 4-tier build-artifact architecture, ST official SBOM audit |
| 02 | [EU CRA Regulatory Map](en/02-cra-regulatory-map.md) | [欧盟 CRA 法规与工程控制映射](zh-CN/02-cra-regulatory-map.md) | Regulation (EU) 2024/2847 timeline, Article 14, Annex I (13+8), `C/2026/6013`, ST gaps |
| 03 | [SBOM & VEX Specification](en/03-sbom-and-vex-spec.md) | [SBOM 与 VEX 工程规范](zh-CN/03-sbom-and-vex-spec.md) | BSI TR-03183-2 v2.1.0, CISA 2026 (17 fields + 6 practices), JSF 0.82 Ed25519, OpenVEX |
| 04 | [Testbed Inventory](en/04-testbed-inventory.md) | [STM32 真实固件测试靶场清单](zh-CN/04-testbed-inventory.md) | 4 compiled STM32 targets (5 ELFs, 18/18 resolved), reproduction commands, 5 parser traps |
| 05 | [Upstream SDK SBOM vs. Post-Build Firmware SBOM](en/05-st-sbom-gap-benchmark.md) | [上游 SDK SBOM 与构建后固件 SBOM 的差异](zh-CN/05-st-sbom-gap-benchmark.md) | `pre-build` SDK vs. `post-build` firmware lifecycle, upstream CPE hygiene (`iwip_project:iwip`), conservative OpenVEX triage |

## Other Bilingual Documents / 其他双语文档

- Project Overview / 项目首页：[README.md](../README.md) | [README.zh-CN.md](../README.zh-CN.md)
- Sample Outputs / 输出样例：[examples/sample-output/README.md](../examples/sample-output/README.md)
- Governance / 项目治理：[SECURITY.md](../SECURITY.md) | [CONTRIBUTING.md](../CONTRIBUTING.md) | [CHANGELOG.md](../CHANGELOG.md)
- Static Landing Page / 静态展示页：[site/index.html](../site/index.html) | [site/zh-CN.html](../site/zh-CN.html)
