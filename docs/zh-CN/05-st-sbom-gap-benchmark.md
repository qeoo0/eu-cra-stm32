[English](../en/05-st-sbom-gap-benchmark.md) | **简体中文** | [文档索引](../README.md)

# 05 — 为什么上游 SDK SBOM（`pre-build`）不能替代出货固件 SBOM（`post-build`）

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 本文中的全部审计结果、工具与模板均为工程准备产物，不构成 Regulation (EU) 2024/2847（欧盟网络弹性法案 EU CRA）项下的法律建议、符合性声明或公告机构评定。

---

许多基于 STM32Cube + FreeRTOS 开发的嵌入式团队会问：能不能直接把 ST 官方软件包里的 `sbom_cdx.json` 放进欧盟 CRA 技术文档？

直接把 ST 上游 SDK SBOM 和下游产品构建后 SBOM 放在一张满分表上打分，实际上混淆了两个不同的生命周期阶段。更严谨的工程视角应当把**客观阶段差异**与**上游数据缺陷**分开看。

---

## 1. 客观生命周期差异（`pre-build` SDK vs. `post-build` 出货固件）

ST 发布的 `STM32CubeF4 v1.29.0`（`2026-10-29`）与 `STM32CubeH7 v1.13.1`（`2026-10-01`）是源码 SDK 包清单。即便 ST 把所有格式字段全部升级到 CycloneDX 1.6，上游 SDK SBOM **依然无法替代**下游硬件厂的 Annex VII 产品级 SBOM，因为原厂无法获知：

- 你的固件实际链接了哪些库、排除了哪些目录；
- 你最终出货 `.bin` / 签名镜像的 SHA-512 哈希；
- 你的编译选项、宏开关（`lwipopts.h`、`mbedtls_config.h`、`FreeRTOSConfig.h`）以及 `--gc-sections` 裁剪结果；
- 你的制造商联系信息、固件分发许可证以及 Ed25519 发布签名。

| 检查项（BSI TR-03183-2 v2.1.0 / CISA 2026） | ST SDK `STM32CubeF4 v1.29.0`（`pre-build`） | `cra-stm32` v0.4.0 样例（`post-build`） | 差异性质 |
| :--- | :---: | :---: | :--- |
| `bsi_spec_version_ge_1_6` | **FAIL**（`1.5`） | **PASS**（`1.6`，0 报错） | 格式版本 |
| `bsi_author_contact_present` | **FAIL** | **PASS** | 下游主体信息 |
| `bsi_root_sha512_present` | **FAIL** | **PASS**（出货 `.bin`） | 生命周期阶段 |
| `bsi_components_supplier_contact` | **FAIL**（`0/140`） | **PASS**（`9/9`） | 元数据完整性 |
| `bsi_components_spdx_licenses` | **FAIL**（`76/140`） | **PASS**（`9/9`） | 元数据完整性 |
| `bsi_file_properties_present` | **FAIL** | **PASS** | BSI 扩展字段 |
| `bsi_dependency_graph_complete_refs` | **FAIL**（`7/141`） | **PASS**（`10/10`） | 依赖图完整性 |
| `bsi_compositions_declared` | **FAIL**（`0`） | **PASS**（`incomplete_first_party_only`） | 完整性声明 |
| `bsi_no_embedded_vulnerabilities` | **PASS**（`0`） | **PASS**（`0` — 独立 OpenVEX） | 标准分离 |
| `cisa_generation_context_present` | **FAIL** | **PASS**（`post-build`） | 生命周期阶段 |
| `quality_no_suspicious_distro_cpes` | **FAIL**（`3` 条 `debian_package:*`） | **PASS**（`0`） | **上游数据硬伤** |
| `cisa_author_signature_present`（`--strict`） | *未签名* | **PASS**（JSF 0.82 Ed25519） | 下游签名 |

---

## 2. 实测发现的 3 个上游 CPE 数据缺陷

即便仅作为上游 SDK 清单看待，[`testbed/reference/st_sbom_audit.json`](../../testbed/reference/st_sbom_audit.json) 仍暴露出 3 个会直接导致下游 NVD 扫描漏报的硬伤：

1. **裸机固件混入 Linux 发行版 CPE**：`STM32CubeF4 v1.29.0` 将 `lwIP 2.1.2` 标为 `cpe:2.3:a:debian_package:liblwip-dev:2.1.2:dfsg1-1:*:*:*:*:*:*`，将 `libjpeg` 标为 `debian_package:libjpeg-progs:8d:1+deb7u1:*:*:*:*:*:*`。
2. **`STM32CubeH7 v1.13.1` 拼写错误**：两条 lwIP CPE 均写作 `cpe:2.3:a:iwip_project:iwip:2.2.1`（`iwip` 而非 `lwip`），会导致自动 NVD 匹配静默返回 0 条结果。
3. **Mbed TLS 缺失标识与 FreeRTOS CPE 类型错误**：`CubeF4` 与 `CubeH7` 中的 Mbed TLS 均缺失 CPE 与 PURL；`CubeF4` 将 FreeRTOS 写成 `a:amazon:freertos` 而非 NVD 实际使用的 OS 类型 `o:amazon:freertos`。

---

## 3. 消除同仓库多版本「影子目录」干扰

在 `stm32h7-can-sniffer` 单一仓库中同时存在：

- 3 个 Mbed TLS 版本（`2.16.2`、`3.0.0` 及实际链接进 Bootloader 的 **`3.6.5`**）
- 2 个 FreeRTOS 版本（`10.3.1` 及实际链接的 **`11.1.0`**）
- 2 个 lwIP 版本（实际链接的 **`2.1.2`** 与未使用的 `2.2.2`）

`cra-stm32` 按 `dwarf-macro` → `compile-db-header` / `dwarf-cu-header`（支持标准 `-g2`）→ `ioc-metadata` → `source-fallback` 优先级解析。

---

## 4. 保守的 Article 14 可达性证据

```bash
cra-stm32 triage \
  --elf SPI_FullDuplex_ComDMA_CM7_boot.elf \
  --map SPI_FullDuplex_ComDMA_CM7_boot.map \
  --symbol mbedtls_aes_init \
  --symbol mbedtls_aes_xts_init \
  --cve CVE-2026-25833
```

- `mbedtls_aes_init` → `LINKED`（给出 ELF 精确地址）
- `mbedtls_aes_xts_init` → `DISCARDED_BY_GC_SECTIONS`（给出 `.map` 行号、节名与对象路径）
- `mbedtls_x509_crt_parse` → `NOT_COMPILED`

在 `cra-stm32 scan` 中，单纯 `.symtab` 缺失**绝不**自动判定 `not_affected`；必须具备正向证明（`config_macro_disabled`、`tu_not_compiled`、或无内联且非 LTO 的 `linker_gc_discarded`）或人工 `vex_overrides` 签字确认。

---

## 5. 本地复现命令

```bash
cra-stm32 check-sbom testbed/reference/stm32cubef4_sbom_cdx.json
cra-stm32 verify-sbom examples/sample-output/sbom.cdx.json
cra-stm32 check-sbom --strict examples/sample-output/sbom.cdx.json
```
