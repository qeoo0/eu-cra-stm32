[English](../en/03-sbom-and-vex-spec.md) | **简体中文** | [文档索引](../README.md)

# 03 — SBOM 与 VEX 工程规范

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 主目标格式：**CycloneDX 1.6 JSON**（SBOM）+ 独立 **OpenVEX v0.2.0 JSON**（漏洞可达性声明）。

欧盟 CRA（`Annex I, Part II(1)`）仅要求「通用、机器可读且至少覆盖顶级依赖的格式」。为以**单一产物流水线**同时满足欧盟采购、德国客户审计与国际标准，`cra-stm32` 对齐以下两套规范的**严格超集**：

1. **BSI TR-03183-2 v2.1.0**（2025-08-20，德国联邦信息安全办公室技术指南）。
2. **2026 CISA SBOM 最小要素**（2026-07-29，CISA / NSA / FBI / BSI / ANSSI 等联合发布，替代 NTIA 2021）。

---

## 1. 核心架构硬规则

1. **CycloneDX ≥ 1.6 JSON**：固定输出 `"bomFormat": "CycloneDX"`、`"specVersion": "1.6"`，离线通过官方 `bom-1.6.schema.json` + `jsf-0.82.schema.json` 校验（`0` 报错）。CISA 2026 已移除 SWID。
2. **SBOM 与漏洞信息严格分离**：
   - **BSI TR-03183-2 禁止在 SBOM 内嵌 `vulnerabilities[]` 字段**（构建组成静态不变，漏洞状态持续演变）。
   - `cra-stm32` 输出零 `vulnerabilities` 的 `sbom.cdx.json`，并在独立的 `vex.openvex.json` 中记录可达性判定。
   - 自动标记 `"status": "not_affected"`（`"justification": "vulnerable_code_not_present"`）**仅**在具备正向排除证据时触发：`config_macro_disabled`、`tu_not_compiled`（`compile_commands.json` 或经核心标记校验的 DWARF `.debug_info`），或无内联且非 LTO 下的全部目标符号 `linker_gc_discarded`（支持 GNU ld、Keil `armlink` 及带 `--log unused_fragments` 的 IAR `ilinkarm`）。单纯 `.symtab` 缺失一律保持 `"under_investigation"`；人工签字复核写入 `cra-stm32.yaml` 的 `vex_overrides`。
3. **禁止向专有固件自动传染开源许可证**：
   - `metadata.component` 仅携带厂商声明的发布许可证（如 `LicenseRef-Proprietary`，按 CycloneDX 1.6 规范以 SPDX `expression` 输出）。
4. **显式声明 `post-build` 上下文与未知信息**：
   - 不伪造、不静默省略缺失数据；未 strip ELF 全部解析成功时 `compositions[0].aggregate` 设为 `"incomplete_first_party_only"`，`--allow-stripped` 降级模式下设为 `"incomplete"`，存在未知版本时诚实标记 `"unknown"`。

---

## 2. BSI TR-03183-2 v2.1.0 字段映射

| 要求项 | 是否必选 | CycloneDX 1.6 字段 | `cra-stm32` v0.4.0 实现 |
| :--- | :--- | :--- | :--- |
| 格式与版本 | 必选 | `bomFormat: "CycloneDX"`, `specVersion: "1.6"` | 离线对照官方 JSON Schema 校验 |
| 时间戳 | 必选 | `metadata.timestamp` (RFC 3339 UTC) | 扫描时生成 |
| 创建者联系方式 | 必选 | `metadata.authors[].email` / `metadata.manufacturer` | 来自 `cra-stm32.yaml` |
| 组件名称与版本 | 必选 | `components[].name`, `.version` | 4 级版本溯源（`dwarf-macro` → `compile-db-header` → `ioc-metadata` → `source-fallback`） |
| 供应商联系方式 | 必选 | `components[].supplier.name` + `.url[]` | 内置核验目录（12 个 HAL 家族 + 15 个中间件） |
| 发布许可证 | 必选 | `components[].licenses[]`（SPDX ID 或 `expression`） | 合规位置携带 `acknowledgement: "declared"` |
| 可部署文件名 | 必选 | `bsi:component:filename` | 实际 `.bin` / `.elf` 文件名 |
| **SHA-512 哈希** | **必选** | `hashes[]: {"alg": "SHA-512", "content": "..."}` | 对主镜像、附加镜像及 ELF 计算 SHA-512 |
| 文件属性 | 必选 | `bsi:component:{executable,archive,structured}` | 根组件与全部子组件齐全 |
| 依赖图与完整性 | 必选 | `dependencies[]` + `compositions[]` | 100% `bom-ref` 覆盖 + 完整性声明 |
| 附加标识符 | 建议 | `components[].purl`, `.cpe` | 仅使用核验过的上游 PURL/CPE（拒绝 `debian_package:*`） |
| **禁止内嵌漏洞** | **禁止** | 不含 `vulnerabilities` 键 | 全部输出至独立 `vex.openvex.json` |

> **单体 MCU 静态链接说明**：FreeRTOS、lwIP、Mbed TLS 等源码库被静态编译进单个 `.elf`/`.bin`，设备上不存在独立库文件。`cra-stm32` 为每个可部署镜像计算 SHA-512，对静态链接库标注 `cra:deploymentForm: "statically-linked-into-firmware"`，并输出提示供厂商与德国客户/市场监督机构确认解释口径。

---

## 3. 2026 CISA 最小要素（17 项字段 + 6 项实践）

发布于 **2026-07-29**（`CSI_2026_cisa_sbom_minimum_elements_508c.PDF`）：

### A. 9 项 SBOM 元数据字段

| # | CISA 2026 字段 | CycloneDX 1.6 字段 | v0.4.0 状态 |
| :- | :--- | :--- | :--- |
| 1 | **SBOM 作者** | `metadata.authors[]` | 已实现 |
| 2 | **SBOM 作者签名** *（新增）* | `signature`（JSF 0.82 内嵌 `Ed25519` + OKP JWK） | **已实现**（`keygen` / `sign-sbom` / `verify-sbom` / `scan --sign-key`；支持 `cryptography` 与 `openssl` 双后端） |
| 3 | **数据格式名** | `bomFormat: "CycloneDX"` | 已实现 |
| 4 | **格式版本号** | `specVersion: "1.6"` | 已实现 |
| 5 | **生成上下文** *（新增）* | `metadata.lifecycles[].phase = "post-build"` + `cisa:generationContext = "after-build"` | 已实现 |
| 6 | **时间戳** | `metadata.timestamp` | 已实现 |
| 7 | **工具名称** | `metadata.tools.components[].name`（`cra-stm32`） | 已实现 |
| 8 | **工具版本** | `metadata.tools.components[].version` | 已实现 |
| 9 | **SBOM 版本** | `serialNumber`（`urn:uuid:...`）+ `version` | 已实现 |

### B. 8 项组件数据字段
10. **组件生产者**（`components[].supplier`）
11. **组件名称**（`components[].name`）
12. **组件版本**（`components[].version`）
13. **软件标识符**（`components[].purl` / `components[].cpe`）
14. **组件哈希值**（`components[].hashes[].content`）
15. **哈希算法**（`"SHA-512"` 与 `"SHA-256"`）
16. **组件许可证**（`components[].licenses[]`）
17. **依赖关系**（`dependencies[]`）

### C. 6 项流程实践
1. **覆盖度（Coverage）**：覆盖静态链接、vendored 与复制引入的 C/C++ 代码。
2. **未知信息声明**：显式标注 `unknown`，不静默遗漏。
3. **机器可处理格式**：仅保留 CycloneDX 与 SPDX（已弃用 SWID）。
4. **更新频率**：CI 中每次发版/构建重新生成。
5. **分发与访问控制**：支持密码学签名验真（`verify-sbom`、`check-sbom --strict --public-key`）。
6. **准确性与可溯源**：每个组件记录溯源层级与具体文件证据路径。

---

## 4. 独立 OpenVEX 输出格式（`vex.openvex.json`）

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

## 5. 一手规范链接

- BSI TR-03183-2 v2.1.0 PDF：<https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile&v=6>
- BSI CycloneDX 属性分类法：<https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy>
- CISA 2026 SBOM 最小要素：<https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom>
- OpenVEX v0.2.0 规范：<https://github.com/openvex/spec>
