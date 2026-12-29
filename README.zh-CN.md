[English](README.md) | **简体中文** | [文档索引](docs/README.md)

# eu-cra-stm32

[![CI](https://github.com/qeoo0/eu-cra-stm32/actions/workflows/ci.yml/badge.svg)](https://github.com/qeoo0/eu-cra-stm32/actions/workflows/ci.yml)
[![Pages](https://img.shields.io/badge/Site-GitHub%20Pages-0f4c81.svg)](https://qeoo0.github.io/eu-cra-stm32/zh-CN.html)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6%20%2B%20JSF%20Ed25519-0f4c81.svg)](docs/zh-CN/03-sbom-and-vex-spec.md)

> **免责声明：工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 本仓库与 `cra-stm32` CLI 仅生成工程准备产物（CycloneDX 1.6 SBOM、JSF 0.82 Ed25519 签名、独立 OpenVEX v0.2.0 文档、安全配置检查结果及 Annex VII / Article 14 草稿）。它们**不**构成法律建议、监管认证、符合性声明或 Regulation (EU) 2024/2847（欧盟网络弹性法案 EU CRA）项下的合规推定。

面向使用 **STM32CubeIDE**、**STM32CubeMX**、**CMake** 或 **Make** 构建的**裸机 ARM Cortex-M（bare-metal）**固件项目（`STM32Cube` + `FreeRTOS`、`Eclipse ThreadX`、`NetX Duo`、`lwIP`、`Mbed TLS`、`wolfSSL`、`MCUboot`、`STM32Cube SBSFU`、`littlefs`）的**本地优先、默认纯离线** EU CRA（Regulation (EU) 2024/2847）工程就绪 CLI 工具。可生成对齐 **BSI TR-03183-2 v2.1.0** 与 **CISA 2026** 的 CycloneDX 1.6 SBOM、基于 **GNU ld linker map**（`--gc-sections`）裁剪段的独立 OpenVEX 可达性证据及 **Article 14** / Annex VII 草稿。

- **在线展示页 / Live Website**：<https://qeoo0.github.io/eu-cra-stm32/zh-CN.html>（[English](https://qeoo0.github.io/eu-cra-stm32/)）
- **Article 14 强制漏洞报告义务已于 2026 年 9 月 11 日生效**（包含存量老产品，Article 69(3)）。
- **欧盟委员会指南公报引用号**：`Communication C/2026/6013`（2026-11-17，原 `C(2026) 5252 final`）。
- **全面强制生效日**：2027 年 12 月 11 日。

---

## 核心对比：`1/11` vs `12/12 --strict`

使用 `cra-stm32 check-sbom` 实测 ST 官方 `STM32CubeF4 v1.29.0` 软件包 SBOM 与本仓库脱敏、JSF Ed25519 签名样例 [`examples/sample-output/sbom.cdx.json`](examples/sample-output/sbom.cdx.json)（`stm32h7-can-sniffer` CM7 应用：3 个 `.bin` + `.elf` + 6 个实际链接库）：

| BSI TR-03183-2 v2.1.0 / CISA 2026 检查项 | ST `stm32cubef4_sbom_cdx.json` | `examples/sample-output/sbom.cdx.json` |
| :--- | :---: | :---: |
| `bsi_spec_version_ge_1_6` | **FAIL**（`1.5`） | **PASS**（`1.6`，官方 Schema 0 报错） |
| `bsi_author_contact_present` | **FAIL** | **PASS** |
| `bsi_root_sha512_present` | **FAIL** | **PASS** |
| `bsi_components_supplier_contact` | **FAIL**（`0/140`） | **PASS**（`9/9`） |
| `bsi_components_spdx_licenses` | **FAIL**（`76/140`） | **PASS**（`9/9`） |
| `bsi_file_properties_present` | **FAIL** | **PASS** |
| `bsi_dependency_graph_complete_refs` | **FAIL**（`7/141`） | **PASS**（`10/10`） |
| `bsi_compositions_declared` | **FAIL**（`0`） | **PASS**（`incomplete_first_party_only`） |
| `bsi_no_embedded_vulnerabilities` | **PASS**（`0`） | **PASS**（`0`） |
| `cisa_generation_context_present` | **FAIL** | **PASS**（`post-build`） |
| `quality_no_suspicious_distro_cpes` | **FAIL**（`3` 条 `debian_package:*`） | **PASS**（`0`） |
| `cisa_author_signature_present`（`--strict`） | *未签名* | **PASS**（JSF 0.82 Ed25519） |
| **必检项通过数** | **`1 / 11`**（退出码 `1`） | **`12 / 12`**（`--strict`，退出码 `0`） |

---

## 快速上手（`cra-stm32` v0.3.0）

### 安装

```bash
git clone https://github.com/qeoo0/eu-cra-stm32.git
cd eu-cra-stm32
pip install -e ".[sign]"    # 运行时仅依赖 click + PyYAML；签名可选 cryptography（内置 openssl 回退）
cra-stm32 --version
```

需要安装 `arm-none-eabi-readelf` 与 `arm-none-eabi-nm`（Ubuntu/Debian 包 `binutils-arm-none-eabi`）。

### 1. 生成项目配置与 Ed25519 签名密钥

```bash
cra-stm32 init-config --out cra-stm32.yaml
cra-stm32 keygen --out-dir .keys --name sbom-ed25519   # 严禁提交 .keys/ 或 *.priv.pem
```

### 2. 离线扫描 STM32 构建产物、签名 SBOM 并导出文档包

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

### 3. 验签与校验 CycloneDX 1.6 SBOM

```bash
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json
```

### 4. Article 14 瞬时符号 / CVE 可达性分诊

```bash
cra-stm32 triage \
  --elf path/to/bootloader.elf \
  --map path/to/bootloader.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-49300
```

### 5. 可选在线 NVD API v2 同步（仅显式启用）

```bash
cra-stm32 sync-cves --sbom cra-out/sbom.cdx.json
cra-stm32 scan --elf firmware.elf --map firmware.map --online --out-dir cra-out
```

---

## 已支持的 STM32 生态（v0.3.0）

- **12 个 STM32 HAL 家族**：`F0`、`F1`、`F4`、`F7`、`G0`、`G4`、`H5`、`H7`、`L4`、`U5`、`WB`、`WL`
- **15 个 RTOS / 网络 / TLS / 引导 / 存储组件**：`FreeRTOS-Kernel`、`CMSIS-RTOS2`、`Eclipse ThreadX`、`Eclipse NetX Duo`、`lwIP`、`Mbed TLS`、`wolfSSL`、`Mongoose`、`MCUboot`、`STM32Cube SBSFU`、`zenoh-pico`、`coreJSON`、`FatFs`、`littlefs`、`LwRB`
- **真实靶场验证**：4 个真实编译的 STM32 仓库（5 个 ELF），**18/18 链接组件全部解析（0 个 `unknown`）**

## 工程设计原则

1. **默认纯离线、本地运行**：可在本地或内网 CI 运行，不上传客户专有固件；仅在显式指定 `--online` 或 `sync-cves` 时联网。
2. **极简运行时依赖**：仅 `click` + `PyYAML`；HTTP 使用标准库 `urllib`，Ed25519 签名自带 `openssl` CLI 回退。
3. **严格标准分离**：CycloneDX 1.6 SBOM 不内嵌 `vulnerabilities[]`，可达性证据独立输出至 OpenVEX v0.2.0。
4. **明确免责边界**：全部命令行输出、文档与报告均标明 **`Engineering readiness tool — not legal advice.`**（工程合规准备工具 — 非法律建议）。

---

## 文档导航（`docs/en/` 与 `docs/zh-CN/`）

完整双语目录见 [docs/README.md](docs/README.md)：

- [01 — 架构设计与生态选型](docs/zh-CN/01-architecture-and-ecosystem.md)（[English](docs/en/01-architecture-and-ecosystem.md)）
- [02 — 欧盟 CRA 法规与工程控制映射](docs/zh-CN/02-cra-regulatory-map.md)（[English](docs/en/02-cra-regulatory-map.md)）
- [03 — SBOM 与 VEX 工程规范](docs/zh-CN/03-sbom-and-vex-spec.md)（[English](docs/en/03-sbom-and-vex-spec.md)）
- [04 — STM32 真实固件测试靶场清单](docs/zh-CN/04-testbed-inventory.md)（[English](docs/en/04-testbed-inventory.md)）
- [05 — ST 官方 SBOM 缺口实测报告](docs/zh-CN/05-st-sbom-gap-benchmark.md)（[English](docs/en/05-st-sbom-gap-benchmark.md)）
- [脱敏签名输出样例](examples/sample-output/README.md) · [静态展示页](site/zh-CN.html)（[English](site/index.html)）

---

## 仓库目录结构

```text
eu-cra-stm32/
├── README.md / README.zh-CN.md           # 中英文项目简介
├── LICENSE                               # Apache License 2.0
├── SECURITY.md                           # 中英文安全漏洞披露政策
├── CONTRIBUTING.md                       # 中英文贡献指南
├── CHANGELOG.md                          # 中英文版本更新日志
├── pyproject.toml                        # 包配置（v0.3.0）
├── .github/
│   ├── workflows/ci.yml                  # Python 3.10/3.12 CI + 签名样例严格校验
│   └── ISSUE_TEMPLATE/                   # 中英文 Issue 模板
├── docs/
│   ├── README.md                         # 双语文档总索引
│   ├── en/                               # 英文文档（01–05）
│   └── zh-CN/                            # 简体中文文档（01–05）
├── examples/sample-output/               # 脱敏 JSF Ed25519 签名样例（12/12）
├── site/                                 # 零外部 CDN 双语静态落地页（EN & zh-CN）
├── src/cra_stm32/                        # CLI、解析器、组件库、签名、SBOM/VEX 与报告
├── tests/                                # 离线 CycloneDX 1.6/JSF Schema 与测试集
├── scripts/                              # ST SBOM 审计与靶场检测脚本
└── testbed/                              # 官方 SBOM 快照与靶场真值 JSON
```

## 运行测试

```bash
pip install -e ".[dev]"
pytest -v
```

采用 [Apache-2.0](LICENSE) 许可证开源。
