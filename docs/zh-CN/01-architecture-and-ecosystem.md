[English](../en/01-architecture-and-ecosystem.md) | **简体中文** | [文档索引](../README.md)

# 01 — 架构设计与生态选型

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）

## 1. 首发技术生态：STM32Cube + FreeRTOS

基于截至 **2026 年 12 月** 对芯片原厂工具、开源生态现状与 EU CRA 工程要求的核查，`cra-stm32` 优先深耕 **STM32Cube + FreeRTOS** 生态（并扩展支持 **Eclipse ThreadX**、**NetX Duo**、**lwIP**、**Mbed TLS**、**wolfSSL**、**MCUboot**、**STM32Cube SBSFU** 与 **littlefs** 等主流工业中间件）：

| 维度 | ESP-IDF (ESP32) | STM32Cube + FreeRTOS *（当前聚焦）* |
| :--- | :--- | :--- |
| **原厂官方 SBOM 工具** | 乐鑫已提供 `esp-idf-sbom`（v1.5.0+，支持 CycloneDX 1.6 与 `--vex-format openvex`）、Security Dashboard 及明确 LTS 支持周期。 | ST 与 Black Duck 合作在 `STM32Cube` 软件包内提供包级 `sbom_cdx.json`，但 **STM32CubeMX / STM32CubeIDE 尚不导出项目级构建后 SBOM**。 |
| **核心工程缺口** | 默认仍缺少部分 BSI TR-03183-2 字段（作者联系方式、SHA-512、固件 `.bin` 条目）与 `sdkconfig` 安全审计。 | ST 官方 SBOM 描述的是整个 SDK 压缩包而非最终链接进 `.elf` 的代码，未通过 BSI TR-03183-2 v2.1.0 与 CISA 2026 必检项（见第 3 节），且缺少 `--gc-sections` 符号可达性举证。 |
| **开源工具生态** | 围绕 `sdkconfig` 与 `dependencies.lock` 已有多个开源脚本与插件。 | 工业 STM32 团队工具链分散（CubeIDE、CMake、Makefile、Keil、IAR），能解析 GNU ld `.map` 丢弃段且纯离线运行的轻量 CLI 稀缺。 |
| **工程实现策略** | 解析 `sdkconfig` + 依赖锁文件。 | **构建产物优先（Build-Artifact-First）**：直接解析 `.elf`、`.bin`、`.map`、`.ioc` 与 `compile_commands.json`。 |
| **典型固件特征** | 统一 SDK 目录结构的消费/边缘联网模组。 | 长生命周期工业控制器、电表、充电桩（OCPP）与网关（`STM32F4/F7/H5/H7/G4/WB/WL`），常见多版本并存的 `lwIP`/`Mbed TLS`/`FreeRTOS`。 |

---

## 2. 构建产物优先架构（4 级版本溯源）

为避免在早期维护多套 IDE 工程文件解析器，`cra-stm32` 直接读取 GCC 工具链的 **构建后产物（post-build artifacts）**：

1. **链接后 ELF（`.elf`）与可部署镜像（`.bin`）**：
   - 计算每个可部署二进制文件（原始、签名、签名+加密）的 **SHA-512** 与 **SHA-256** 摘要。
   - 提取 `.comment` 编译器版本及 `arm-none-eabi-nm` 已定义符号，确认实际链接的组件集合。
   - 当使用 `-g3` 编译时，流式读取 `.debug_macro` 作为 **Tier 1（`dwarf-macro`）** 最高优先级版本来源。
2. **编译数据库与活跃头文件（`compile_commands.json`）**：
   - 提取实际生效的 `-I` 头文件目录与加固编译参数（`-fstack-protector-*`、`-D_FORTIFY_SOURCE`、`-DNDEBUG`）。
   - 仅从活跃编译路径读取头文件与锚定的库清单作为 **Tier 2（`compile-db-header`）**，消除影子目录误报。
3. **STM32CubeMX 工程文件（`.ioc`）**：
   - 解析 `ProjectManager.DeviceId`、`ProjectManager.FirmwarePackage`、`Mcu.ContextProject`（TrustZone 状态）、已启用外设（`IWDG`/`WWDG`/`ETH`）及 `X-CUBE-*` 扩展包作为 **Tier 3（`ioc-metadata`）**。
4. **源码目录回退扫描**：
   - 仅当 Tier 1–3 未能解析版本时执行 **Tier 4（`source-fallback`）** 全目录回退；若发现多版本冲突，显式标记冲突而不盲目猜测。
5. **GNU 链接映射文件（`.map`）**：
   - 解析 `Archive member included` 与 `Discarded input sections`（支持超长换行与单条命令构建产生的 `/tmp/cc*.o`），证实漏洞函数是否被 `-ffunction-sections -fdata-sections -Wl,--gc-sections` 裁剪，为 Article 14 OpenVEX 判定提供行级证据。

---

## 3. ST 官方 STM32Cube SBOM 实测审计

> *说明：ST 较新的 `STM32CubeF4`（`v1.29.0`，生成于 `2026-10-29`）与 `STM32CubeH7`（`v1.13.1`，生成于 `2026-10-01`）已包含 `FreeRTOS`、`LwIP` 与 `MbedTLS` 条目（修复了旧版本如 `v1.28.3` 的遗漏）。但通过脚本对照 **BSI TR-03183-2 v2.1.0** 与 **CISA 2026 最小要素** 核查，仍存在多项明确的结构与数据质量缺陷。*

| 审计项 / 指标 | `STM32CubeF4`（`v1.29.0`, `2026-10-29`） | `STM32CubeH7`（`v1.13.1`, `2026-10-01`） | BSI TR-03183-2 / CISA 2026 要求 |
| :--- | :--- | :--- | :--- |
| CycloneDX `specVersion` | **`1.5`** *（不通过）* | **`1.5`** *（不通过）* | `>= 1.6` |
| 生成工具 | Black Duck Hub `2026.7.0` + `cyclonedx-core-java 5.0.5` | Black Duck Hub `2026.7.0` + `cyclonedx-core-java 5.0.5` | 含版本号的生成工具 |
| 组件总数（重名数） | `140`（`5` 组重名） | `122`（`6` 组重名） | 去重后的实际链接组件 |
| 含 `version` 组件数 | `140 / 140` | `122 / 122` | `100%`（或显式 `unknown`） |
| 含 `purl` / `cpe` 组件数 | **`1` / `7`** | **`3` / `7`** | 经核验的上游 PURL/CPE |
| 含许可证（SPDX ID/表达式） | `139`（`76` 条有效 SPDX） | `121`（`76` 条有效 SPDX） | SPDX ID 或表达式 |
| 含任意哈希 / **`SHA-512`** | **`0` / `0`** *（不通过）* | **`0` / `0`** *（不通过）* | 可部署产物须含 `SHA-512` |
| 根产物 `SHA-512` | **缺失** *（不通过）* | **缺失** *（不通过）* | BSI TR-03183-2 必选 |
| 作者或供应商联系方式（邮箱/URL） | **`0 / 140`** *（不通过）* | **`0 / 122`** *（不通过）* | 必填邮箱或 URL |
| BSI 文件属性（`bsi:component:*`） | **`0`** *（不通过）* | **`0`** *（不通过）* | `executable`/`archive`/`structured` |
| 依赖条目（引用覆盖率） | `7`（`7 / 141` 引用） | `8`（`8 / 123` 引用） | 完整依赖图 + 完整性声明 |
| `compositions` / `lifecycles` / `signature` | **`0` / `0` / `False`** *（不通过）* | **`0` / `0` / `False`** *（不通过）* | 完整性声明、`post-build`、作者签名 |
| 内嵌 `vulnerabilities[]` | `0` *（通过）* | `0` *（通过）* | `0`（必须与 SBOM 分离至 VEX） |
| `MbedTLS` 缺失 CPE 与 PURL | **`2 / 2`** | **`2 / 2`** | 需有效标识用于 CVE 检索 |
| 可疑发行版 / 拼写错误 CPE | **`3`** 条（`debian_package:liblwip-dev`, `libjpeg-progs`） | **`1`** 条 `debian_package:libjpeg-progs` + **`2`** 条 `iwip_project:iwip` 拼写错误 | 仅使用上游嵌入式 CPE |
| **`audit_st_sbom.py` 失败项** | **`9 / 10` 失败** | **`9 / 10` 失败** | `0 / 10` 失败 |

数据来源：[`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json)（可通过 `python3 scripts/audit_st_sbom.py` 复现）。

### 核心工程结论
1. ST 官方 SBOM 描述的是**完整 SDK 下载包**，而非实际烧录进设备的二进制固件。
2. 最新快照仍停留在 **CycloneDX 1.5**，不满足 BSI TR-03183-2 的 `>= 1.6` 要求。
3. 缺少 **SHA-512**、缺少**供应商联系方式**、`debian_package:*` CPE 与 **`iwip_project:iwip`** 拼写错误会导致自动化漏洞监测漏报或误报。
4. 包级 SBOM 无法为 Article 14 24h/72h 响应提供 **`--gc-sections` 可达性证据**。

---

## 4. 一手参考资料

- STMicroelectronics CRA 官方资料库与 Wiki：
  - <https://wiki.st.com/stm32mcu/wiki/Security:Deep_dive_on_CRA>
  - <https://wiki.st.com/stm32mcu/wiki/Security:Q%26A_for_CRA>
  - <https://wiki.st.com/stm32mcu/wiki/Security:STM32_Software_security_policies_Q%26A>
- ST 官方软件包 SBOM：
  - `STMicroelectronics/STM32CubeF4` (`sbom_cdx.json`)
  - `STMicroelectronics/STM32CubeH7` (`sbom_cdx.json`)
- Espressif CRA 与 SBOM 参考（生态对比基线）：
  - <https://developer.espressif.com/blog/2026/09/esp32-cra-obligations-and-deadlines/>
  - <https://github.com/espressif/esp-idf-sbom>
