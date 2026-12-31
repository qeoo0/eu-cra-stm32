[English](README.md) | **简体中文** | [文档索引](docs/README.md)

# eu-cra-stm32

[![CI](https://github.com/mcutrust/eu-cra-stm32/actions/workflows/ci.yml/badge.svg)](https://github.com/mcutrust/eu-cra-stm32/actions/workflows/ci.yml)
[![Pages](https://img.shields.io/badge/Site-GitHub%20Pages-0f4c81.svg)](https://mcutrust.github.io/eu-cra-stm32/zh-CN.html)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6%20%2B%20JSF%20Ed25519-0f4c81.svg)](docs/zh-CN/03-sbom-and-vex-spec.md)

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 本仓库与 `cra-stm32` CLI 仅生成技术草稿产物（CycloneDX 1.6 SBOM、JSF 0.82 Ed25519 签名、独立 OpenVEX v0.2.0 声明、静态配置检查结果及 Annex VII / Article 14 草稿）。它们**不**构成法律建议、符合性声明（DoC）、公告机构评定或 Regulation (EU) 2024/2847 项下的合规推定。

面向 **STM32Cube** 裸机 Cortex-M 固件项目的默认离线 CLI，支持 **GCC（`arm-none-eabi`）** 构建分析以及 **Keil MDK（`armlink`）** 和 **IAR EWARM（`ilinkarm`）** 链接 `.map` 解析。输出对齐 BSI TR-03183-2 v2.1.0 / CISA 2026 的构建后（`post-build`）CycloneDX 1.6 SBOM、基于**正向排除证据**的保守 OpenVEX v0.2.0 声明以及 Annex VII / Article 14 草稿模板。

- **在线展示页**：<https://mcutrust.github.io/eu-cra-stm32/zh-CN.html>（[English](https://mcutrust.github.io/eu-cra-stm32/)）
- **关键时间节点**：Article 14 漏洞报告义务已于 **2026 年 9 月 11 日**生效（含存量老产品，Article 69(3)）；CRA 全面生效日为 **2027 年 12 月 11 日**。
- **欧盟委员会指南公报引用号**：`Communication C/2026/6013`（2026-11-17，原 `C(2026) 5252 final`）。

---

## 为什么原厂 SDK 的 SBOM 不能直接替代出货固件 SBOM？

ST 随 `STM32Cube` 发布的 `sbom_cdx.json` 属于**上游源码包级（`pre-build` SDK SBOM）**，而不是下游硬件厂最终出货的**产品固件级（`post-build` Product SBOM）**。直接用同一套满分表对比两者会混淆生命周期阶段——ST 在发布 SDK 时不可能知道你最终烧录 `.bin` 的 SHA-512 哈希、发布签名或裁剪掉哪些模块。

实际落地中需要区分两类差异：

1. **生命周期阶段差异（客观必然）**：`STM32CubeF4 v1.29.0`（`2026-10-29`）为 CycloneDX `1.5`，不含部署镜像哈希、不含 `post-build` 生命周期、不含厂商联系邮箱，描述的是整个 SDK 包而非实际链接进固件的子集。
2. **上游数据质量缺陷（需清洗，否则影响 NVD 匹配）**：
   - `STM32CubeH7 v1.13.1` 将两条 lwIP CPE 拼错为 `cpe:2.3:a:iwip_project:iwip:2.2.1`（`iwip` 而非 `lwip`），会导致自动 NVD 查询静默漏报。
   - `STM32CubeF4 v1.29.0` 为裸机库分配了 Linux 发行版 CPE（`debian_package:liblwip-dev`、`debian_package:libjpeg-progs`）。
   - CubeF4 与 CubeH7 中的 Mbed TLS 均缺失 CPE 与 PURL；CubeF4 将 FreeRTOS 写成 `a:amazon:freertos` 而非 NVD 实际使用的 OS 类型 `o:amazon:freertos`。

完整说明见 [docs/zh-CN/05-st-sbom-gap-benchmark.md](docs/zh-CN/05-st-sbom-gap-benchmark.md)。

---

## 核心能力（`v0.4.1`）

- **构建后 CycloneDX 1.6 SBOM**：不包含内嵌 `vulnerabilities[]`，含 `post-build` 生命周期、部署镜像 SHA-512、独立组件 SPDX 许可证、完整 `dependencies[]` 与 `compositions[]`；支持 JSF 0.82 / Ed25519 签名并自动生成 RFC 7638 `keyId` 指纹（`cryptography` 或内置 `openssl` 回退）。
- **抗影子目录误报的 4 级版本溯源**：`dwarf-macro (.debug_macro)` → `compile-db-header` / `dwarf-cu-header (.debug_info，支持标准 -g2)` → `ioc-metadata` → `source-fallback`。
- **三大工业工具链 `.map` 解析**：
  - **GNU ld**（`arm-none-eabi-gcc`）：归档成员、单行与换行 `--gc-sections` 裁剪段、`/tmp/cc*.o` 单步编译对象、链接对象路径与全局符号。
  - **Keil MDK `armlink`**：ARMCC v5（`i.fn`）与 ARMClang v6（`.text.fn`）的 `Removing Unused input sections from the image`、`Image Symbol Table` 与 `Memory Map`。
  - **IAR EWARM `ilinkarm`**：`*** MODULE SUMMARY`、`*** ENTRY LIST`（自动清洗 `0x0800'0241` 单引号分隔符）及可选 `--log unused_fragments`。
- **保守 OpenVEX v0.2.0 判定策略（Article 14）**：
  - 仅在具备**正向排除证据**时自动给出 `not_affected`：
    1. `config_macro_disabled` — 前置宏显式定义为 `0`、`#undef`、独立配置文件未定义，或在 `-g3` `.debug_macro` 中不存在；
    2. `tu_not_compiled` — 漏洞 `.c` 源文件未出现在 `compile_commands.json`（或未开启 LTO 且已确认组件核心 `.c` 在 `.debug_info` 中存在）；
    3. `linker_gc_discarded` — 该 CVE 全部目标符号均在 `.map` 裁剪记录中，且 `may_inline: false`、未开启 LTO。
  - 单纯 `.symtab` 缺失、头文件内联漏洞（`may_inline: true`）、LTO 构建以及 stripped 固件一律保持 **`under_investigation`**。
  - 人工复核结果写入 `cra-stm32.yaml` 的 `vex_overrides`，优先级永远高于自动判定。
- **收窄并经 MITRE 实时核验的核心规则库（`stm32_cves.json` v2.0）**：
  - 共 **35 条 `PUBLISHED` CVE**（全部经 `cveawg.mitre.org` 实时校验，附 `source_files`、`config_guards`、`may_inline`、CVSS 与上游补丁/公告链接）：
    - `FreeRTOS-Kernel`（9）· `lwIP`（8）· `Mbed TLS`（12）· `MCUboot`（6）
  - 其余目录组件在离线模式下显式标记为 **`sbom-only`**，需配合 `--online`（NVD API v2 CPE 同步）或厂商 PSIRT 公告使用。

---

## 已知局限与适用边界（Known Limitations）

1. **默认要求保留构建侧未 strip 的 ELF**：STM32 量产烧录芯片的是 `.bin`/`.hex` 而非 `.elf`，CI 应在保留未 strip `.elf`/`.axf`/`.out` 的同时对出货 `.bin` 算哈希。若直接传入 stripped ELF，默认会非零退出报错；如需降级扫描须显式加 `--allow-stripped`（此时 `compositions[].aggregate` 降级为 `incomplete`，且关闭全部自动 `not_affected`）。
2. **内置规则库并非完整漏洞库**：`stm32_cves.json` 仅包含 4 个核心联网组件上的 35 条深度规则（符号/源文件/宏开关），生产环境必须配合 `--online` NVD API v2、ST PSIRT 与内部漏洞跟踪流程使用。
3. **无 `-g` 的静态库与 LTO 构建**：若第三方静态库（例如 `FetchContent` 引入且以 `-O3 -DNDEBUG` 编译的 `libfreertos_kernel.a`）不含 `-g` 调试信息，仅靠 DWARF `.debug_info` 看不到它的 `.c` 文件；因此应提供 `compile_commands.json`（缺失时工具会拒绝针对该组件触发 `tu_not_compiled` 误判）。检测到 `-flto` 时自动禁用链接裁剪排除。
4. **不做反汇编或控制流图分析**：工具仅基于符号表、编译单元列表、链接裁剪记录和 `#define` 配置宏进行证据归档，无法替代人工可利用性分析或函数指针调用链审查。
5. **默认 IAR `.map` 不输出未引用裁剪段**：除非 IAR 链接参数包含 `--log unused_fragments`，否则 `ilinkarm` `.map` 仅提供符号和模块清单，不会产出裁剪证明。
6. **组织级 CRA 条目不靠 YAML 布尔值自动判 `PASS`**：`has_factory_reset`、`has_cvd_policy` 仅在 `source_dir` 实际存在对应文件（如 `SECURITY.md` / `.well-known/security.txt`）时才标为 `PASS`，否则保留为 `MANUAL`。

---

## 快速上手（`cra-stm32` v0.4.0）

```bash
git clone https://github.com/mcutrust/eu-cra-stm32.git
cd eu-cra-stm32
pip install -e ".[sign]"    # 运行时仅依赖 click + PyYAML；签名可选 cryptography（内置 openssl 回退）
cra-stm32 --version         # cra-stm32, version 0.4.0
```

需要安装 `arm-none-eabi-readelf` 与 `arm-none-eabi-nm`（Ubuntu/Debian 包 `binutils-arm-none-eabi`）。

```bash
# 1. 生成项目清单（含 vex_auto_not_affected 与 vex_overrides）及 Ed25519 签名密钥
cra-stm32 init-config --out cra-stm32.yaml
cra-stm32 keygen --out-dir .keys --name sbom-ed25519   # 严禁提交 .keys/

# 2. 扫描构建侧未 strip ELF + 出货 .bin + .map（默认纯离线）
cra-stm32 scan \
  --elf build/firmware.elf \
  --bin build/firmware-signed.bin \
  --map build/firmware.map \
  --compile-db build/compile_commands.json \
  --source-dir . \
  --config cra-stm32.yaml \
  --sign-key .keys/sbom-ed25519.priv.pem \
  --dossier \
  --out-dir cra-out

# 可选降级/严格参数：
#   --no-auto-not-affected   仅人工 vex_overrides 允许输出 not_affected
#   --allow-stripped         允许扫描 stripped ELF（aggregate=incomplete，关闭自动排除）
#   --online                 合并 NVD API v2 CPE 匹配（默认全部为 under_investigation）

# 3. 验签与 BSI/CISA SBOM 检查
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json

# 4. Article 14 符号/CVE 分诊（示例使用已核验规则 CVE-2026-25833）
cra-stm32 triage \
  --elf path/to/bootloader.elf \
  --map path/to/bootloader.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-25833
```

---

## 文档导航（`docs/en/` 与 `docs/zh-CN/`）

- [01 — 架构设计与生态选型](docs/zh-CN/01-architecture-and-ecosystem.md)（[English](docs/en/01-architecture-and-ecosystem.md)）
- [02 — 欧盟 CRA 法规与工程控制映射](docs/zh-CN/02-cra-regulatory-map.md)（[English](docs/en/02-cra-regulatory-map.md)）
- [03 — SBOM 与 VEX 工程规范](docs/zh-CN/03-sbom-and-vex-spec.md)（[English](docs/en/03-sbom-and-vex-spec.md)）
- [04 — STM32 真实固件测试靶场清单](docs/zh-CN/04-testbed-inventory.md)（[English](docs/en/04-testbed-inventory.md)）
- [05 — 上游 SDK SBOM 与构建后固件 SBOM 的差异](docs/zh-CN/05-st-sbom-gap-benchmark.md)（[English](docs/en/05-st-sbom-gap-benchmark.md)）
- [输出样例（`v0.4.0`）](examples/sample-output/README.md) · [更新日志](CHANGELOG.md)

## 运行测试

```bash
pip install -e ".[dev]"
pytest -v
```

采用 [Apache-2.0](LICENSE) 许可证开源。
