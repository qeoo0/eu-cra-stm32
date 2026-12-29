[English](../en/05-st-sbom-gap-benchmark.md) | **简体中文** | [文档索引](../README.md)

# 05 — 为什么 ST 官方 STM32Cube SBOM 在欧盟 CRA 检查中 11 项挂了 10 项

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 本文中的全部基准测试、工具与模板均为工程就绪产物，不构成 Regulation (EU) 2024/2847（欧盟网络弹性法案 EU CRA）项下的法律建议、符合性声明或公告机构评定。

---

许多基于 STM32Cube + FreeRTOS 开发的嵌入式团队默认以为：只要把 STMicroelectronics 官方软件包里的 `sbom_cdx.json` 放进 EU CRA 技术文档就万事大吉。

但当我们用 **BSI TR-03183-2 v2.1.0** 与 **2026 CISA SBOM 最小要素** 自动化审计 ST 最新官方快照（`STM32CubeF4 v1.29.0`，生成于 `2026-10-29`；`STM32CubeH7 v1.13.1`，生成于 `2026-10-01`）时：

**`STM32CubeF4 v1.29.0` 仅得 `1 / 11`。**

更紧迫的是：**Article 14 漏洞与事件强制报告义务已于 2026 年 9 月 11 日正式生效**（含存量老产品，Article 69(3)），远早于 **2027 年 12 月 11 日** 的全面强制生效日。

---

## 1. 实测对比：ST 官方 SBOM vs. `cra-stm32` v0.3.0 签名输出

使用 `cra-stm32 check-sbom` 对比 ST `STM32CubeF4 v1.29.0` 官方 SBOM 与仓库中脱敏、JSF Ed25519 签名样例 [`examples/sample-output/sbom.cdx.json`](../../examples/sample-output/sbom.cdx.json)：

| BSI TR-03183-2 v2.1.0 / CISA 2026 检查项 | ST `STM32CubeF4 v1.29.0` | `cra-stm32` v0.3.0 签名输出 |
| :--- | :---: | :---: |
| `bsi_spec_version_ge_1_6` | **FAIL**（`1.5`） | **PASS**（`1.6`，官方 Schema 0 报错） |
| `bsi_author_contact_present` | **FAIL**（无邮箱/URL） | **PASS** |
| `bsi_root_sha512_present` | **FAIL**（0 哈希） | **PASS**（可部署 `.bin` 含 SHA-512） |
| `bsi_components_supplier_contact` | **FAIL**（`0/140`） | **PASS**（`9/9`） |
| `bsi_components_spdx_licenses` | **FAIL**（`76/140`） | **PASS**（`9/9`） |
| `bsi_file_properties_present` | **FAIL**（缺失 `bsi:component:*`） | **PASS** |
| `bsi_dependency_graph_complete_refs` | **FAIL**（`7/141`） | **PASS**（`10/10`） |
| `bsi_compositions_declared` | **FAIL**（`0`） | **PASS**（`incomplete_first_party_only`） |
| `bsi_no_embedded_vulnerabilities` | **PASS**（`0`） | **PASS**（`0` — 独立 OpenVEX） |
| `cisa_generation_context_present` | **FAIL**（缺失生命周期） | **PASS**（`post-build`） |
| `quality_no_suspicious_distro_cpes` | **FAIL**（`3` 条 `debian_package:*` CPE） | **PASS**（`0`） |
| `cisa_author_signature_present`（`--strict`） | *未签名* | **PASS**（JSF 0.82 Ed25519） |
| **必检项通过数** | **`1 / 11`**（退出码 `1`） | **`12 / 12`**（`--strict`，退出码 `0`） |

原始审计结果 [`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json) 中还暴露出 3 个具体数据缺陷：

1. **裸机固件混入 Linux 发行版 CPE**：`STM32CubeF4 v1.29.0` 将 `lwIP 2.1.2` 标为 `cpe:2.3:a:debian_package:liblwip-dev:2.1.2:dfsg1-1:*:*:*:*:*:*`，将 `libjpeg` 标为 `debian_package:libjpeg-progs`。
2. **`STM32CubeH7 v1.13.1` 出现拼写错误**：两条 lwIP CPE 均写作 `cpe:2.3:a:iwip_project:iwip:2.2.1`（`iwip` 而非 `lwip`），会导致自动 NVD 匹配静默漏报所有 CVE。
3. **Mbed TLS 缺失标识与 FreeRTOS CPE 类型错误**：`CubeF4` 与 `CubeH7` 中的 Mbed TLS 均缺失 CPE 与 PURL；`CubeF4` 将 FreeRTOS 写成 `a:amazon:freertos` 而非 NVD 实际使用的 OS 类型 `o:amazon:freertos`。

---

## 2. 消除同仓库多版本「影子目录」干扰

在真实开源工程 `stm32h7-can-sniffer` 中，同一个 git 仓库同时存在：

- **3 个** Mbed TLS 版本（CubeH7 中的 `2.16.2`、`mcuboot/ext` 中的 `3.0.0`，以及实际链接进 Bootloader 的 **`3.6.5`**）
- **2 个** FreeRTOS 版本（`10.3.1` 与实际链接的 **`11.1.0`**）
- **2 个** lwIP 版本（实际链接的 **`2.1.2`** 与未使用的 `2.2.2`）

`cra-stm32` 通过绑定**已链接二进制**的 4 级溯源消除误报：`dwarf-macro` → `compile-db-header` → `ioc-metadata` → `source-fallback`。

在 4 个真实编译的 STM32 仓库（5 个 ELF）上，**18/18 个实际链接组件全部准确解析（0 个 `unknown`）**，所有 SBOM 均通过官方 CycloneDX 1.6 + JSF 0.82 JSON Schema（`0` 报错）。

---

## 3. 将 `--gc-sections` 转化为 Article 14 的 24 小时举证材料

```bash
cra-stm32 triage \
  --elf SPI_FullDuplex_ComDMA_CM7_boot.elf \
  --map SPI_FullDuplex_ComDMA_CM7_boot.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-49300
```

- `mbedtls_aes_init` → `LINKED`（给出 ELF 中精确 Flash 地址）
- `mbedtls_aes_xts_init` → `DISCARDED_BY_GC_SECTIONS`（给出 `.map` 行号、节名与对象路径）
- `mbedtls_x509_crt_parse` → `NOT_COMPILED`

---

## 4. 嵌入式团队最易踩的 3 个 `Communication C/2026/6013` 陷阱

1. **5 年是最低底线而非默认上限（第 126、133 点）**：预期服役 10–15 年的工业控制器不能无依据地申报 60 个月支持期。
2. **Class I 走 Module A 有严格前提（第 147–155 点）**：自我评估须**完整应用**官方公报引用的协调标准并覆盖全部核心功能风险，否则需走公告机构评审。
3. **重大变更 4 要素测试（第 107–111 点）**：即使安全补丁，若新增外部依赖或扩展产品边界，也可能失去豁免（第 109 点）。

---

## 5. 本地复现命令

```bash
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json        # 退出码 1（1/11）
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json               # 退出码 0（Ed25519 通过）
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json       # 退出码 0（12/12）
```
