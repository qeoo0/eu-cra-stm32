[English](../en/02-cra-regulatory-map.md) | **简体中文** | [文档索引](../README.md)

# 02 — 欧盟 CRA 法规与工程控制映射

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）
> 本文汇总截至 **2026 年 12 月** 的一手法规与实施指南，仅用于工程工具设计参考。仅 **Regulation (EU) 2024/2847** 具有法律约束力，权威解释权归属欧盟法院（CJEU）。

---

## 1. 关键时间轴（Regulation (EU) 2024/2847）

| 日期 | 里程碑 | 对 STM32 厂商的实际影响 |
| :--- | :--- | :--- |
| **2024-12-10** | 法规正式生效 | 进入过渡期。 |
| **2026-06-11** | 第四章生效 | 符合性评定机构（公告机构 Notified Bodies）启动指定程序。 |
| **2026-07-27** | 欧盟委员会发布 `C(2026) 5252 final` | 实施指南初版（84 页、67 个示例、257 个要点）。 |
| **2026-09-11** | **Article 14 报告义务正式生效** | **当前已强制执行。** 适用于正被积极利用的漏洞与严重事件——**含已投放欧盟市场的存量老产品**（Article 69(3)）。 |
| **2026-11-17** | 欧盟官方公报发布：**`Communication C/2026/6013`** | `C(2026) 5252` 的 24 种欧盟官方语言公报版本（编号与示例一致）。**技术文档应引用 `C/2026/6013`。** |
| **2027-12-11** | **全面强制适用** | 自该日起投放欧盟市场的产品须全面满足 Annex I、SBOM、支持期声明、合格评定及 CE 标志要求。 |

> **重要提示**：切勿将 CRA 误读为「2027 年 12 月才开始」。在欧盟销售联网 STM32 设备的厂商**自 2026 年 9 月 11 日起已负有 Article 14 法定报告义务**。

---

## 2. Article 14 — 漏洞与事件报告流程

报告通过 **ENISA 单一报告平台（SRP）** 提交（同步通知所在国 CSIRT 协调员与 ENISA）：

1. **≤ 24 小时 — 早期预警（Early Warning）**：自知悉*正被积极利用的漏洞*或*影响产品安全的严重事件*起 24 小时内提交（注明是否疑似恶意行为及跨境影响）。
2. **≤ 72 小时 — 正式通报（Notification）**：补充产品标识、漏洞/事件性质、初步影响与严重度评估，以及已采取或可用的修复/缓解措施。
3. **最终报告（Final Report）**：
   - 正被积极利用的漏洞：修复或缓解措施可用后 **≤ 14 天**。
   - 严重事件：72 小时通报后 **≤ 1 个月**。

`cra-stm32 triage` 与 `cra-stm32 export-dossier` 可快速生成「已链接 vs 被 `--gc-sections` 丢弃」的符号级证据及预填 `article-14-enisa-srp-template.md` 事实表。

---

## 3. Annex I Part I — 产品安全属性（13 项要求）

`Annex I, Part I(2)(a)–(m)` 全部 13 项要求与 `cra-stm32` v0.3.0 检查项的映射：

| 条款 | 要求摘要 | 自动化程度 | `cra-stm32` 已实现检查 / 证据 |
| :--- | :--- | :--- | :--- |
| `(a)` | 投放市场时无已知可利用漏洞 | **自动化** | 链接组件清单 → 离线精选库（+ 可选 `--online` NVD API v2）→ `.map` 可达性过滤 → 独立 OpenVEX。 |
| `(b)` | 默认安全配置与恢复出厂设置 | **半自动化** | 扫描应用源码硬编码密钥/密码、检查 `NDEBUG` 与 `-g3` 宏残留、核验 `has_factory_reset`。 |
| `(c)` | 支持安全更新 | **半自动化** | 检测 `MCUboot` / `STM32Cube SBSFU` 符号及签名镜像（`*-signed.bin`）。 |
| `(d)` | 防止未授权访问 | **人工** | 提示在 Annex VII 中核验认证与 RBAC 策略。 |
| `(e)` | 数据机密性与现代密码学 | **自动化（配置）** | 检查 `mbedtls_config.h` 与 ELF 符号中的弱算法（`MD5`/`SHA-1`/`DES`/`RC4`/`TLS<1.2`）；识别 `Mbed TLS`、`wolfSSL` 与加密镜像。 |
| `(f)` | 程序、数据与配置完整性 | **半自动化** | 检测验签符号（`boot_go`、`bootutil_verify_image`、`mbedtls_pk_verify`、`SE_VerifyHeaderSignature`、`SFU_BOOT_RunSecureBootService`）或签名镜像。 |
| `(g)` | 数据最小化 | **人工** | 提示在 Annex VII 记录遥测字段与留存周期。 |
| `(h)` | 可用性与抗 DoS 能力 | **半自动化** | 检查 `HAL_IWDG_*` / `HAL_WWDG_*` 符号或 `.ioc` 外设及 FreeRTOS `configCHECK_FOR_STACK_OVERFLOW`。 |
| `(i)` | 最小化对其他设备/网络的影响 | **人工** | 提示补充限流与故障安全测试记录。 |
| `(j)` | 限制攻击面 | **自动化（配置）** | 标记 `.ioc` 中 `TrustZoneDisabled`、已启用 `lwIP` 服务（`HTTPD`/`SNMP`/`TELNET`）、HTTP 服务符号、`.debug_info` 及 `--gc-sections` 裁剪数量。 |
| `(k)` | 漏洞利用缓解机制 | **自动化（ELF/参数）** | 检查 `-fstack-protector-*` / `__stack_chk_fail`、`configENABLE_MPU=1` / `ARM_MPU_*` 及 `.map` `--gc-sections`。 |
| `(l)` | 安全日志与用户选择退出 | **人工** | 提示补充日志范围与关闭机制说明。 |
| `(m)` | 安全永久删除与数据迁移 | **人工 + 启发式** | 报告是否链接 `mbedtls_platform_zeroize`，并提示核验 Flash/密钥擦除流程。 |

---

## 4. Annex I Part II — 漏洞处理要求（8 项要求）

| 条款 | 要求摘要 | `cra-stm32` v0.3.0 交付物 |
| :--- | :--- | :--- |
| `(1)` | 识别并记录组件（**SBOM**） | 构建后 **CycloneDX 1.6 JSON**（可选 JSF 0.82 Ed25519 签名），存入 Annex VII（留存 **≥ 10 年或支持期较长者**；Recital 77：不强制公开）。 |
| `(2)` | 及时修复漏洞 | 提示维护 PSIRT SLA 与版本间 SBOM/VEX 差异日志。 |
| `(3)` | 有效且定期的安全测试 | 提示归档 CI 报告（SAST、模糊测试、单测、SBOM 回归）。 |
| `(4)` | 修复后公开披露漏洞信息 | 提示发布安全通告流程（CSAF v2.0 / 网页通告）。 |
| `(5)` | 协调漏洞披露（CVD）政策 | 检查 `has_cvd_policy` 并导出 `SECURITY-CVD-template.md`。 |
| `(6)` | 漏洞报告联系方式 | 检查 `security_contact` 并生成 RFC 9116 `/.well-known/security.txt` 配置块。 |
| `(7)` | 安全更新分发机制 | 核验 `MCUboot`、`STM32Cube SBSFU` 或签名镜像证据。 |
| `(8)` | 支持期内及时、免费的安全更新 | 若 `support_period_months < 60` 则告警并引用 `C/2026/6013` 第 126 点。 |

---

## 5. 欧盟委员会指南 `C(2026) 5252 final` / `Communication C/2026/6013`

- **法律地位（第 8 点）**：非约束性解释指南，但实务中被各国市场监督机构（MSA）与公告机构广泛参考。**建议在 Annex VII 技术文档中直接引用 `C/2026/6013`（2026-11-17 公报版）。**
- **产品分类与 Module A 自我评估（第 147–155 点，Article 32）**：
  - *默认类别（Default）*：仅当**最终整机产品**（而非单独的 MCU 芯片）不属于 Annex III 与 Annex IV 时才适用 Module A 自我评估。
  - *重要产品 Class I*：仅当**完整应用**了已于官方公报引用的协调标准并覆盖全部核心功能风险时，才允许走 Module A；否则须经公告机构评审（Module B+C 或 H）。
  - *Class II / Annex IV 关键产品*：强制第三方合格评定或认证方案。
- **支持期（第 126、130、133 点，Article 13(8)/(10)）**：
  - **60 个月（5 年）是最低底线，而非通用默认值**（第 126 点），预期寿命 10–15 年的工业设备不得随意申报 5 年。
  - 发生重大变更（substantial modification）时须**重新评估**预期寿命（第 133 点）。
- **重大变更 4 要素测试（第 107–111 点，Article 3(30)）**：
  1. 是否引入新的威胁向量？
  2. 是否产生新的攻击场景？
  3. 是否提高已知场景的利用概率？
  4. 是否放大潜在安全影响？
  - *第 109 点陷阱*：即使是安全更新，只要改变了产品边界或新增了外部第三方依赖，也可能失去豁免资格。

---

## 6. ST 官方 CRA 能力边界 vs 厂商自有职责

| 层级 | ST 提供内容 | 厂商仍须自备内容（`cra-stm32` 覆盖） |
| :--- | :--- | :--- |
| **硬件信任根** | RDP、WRP、TrustZone（`L5/U5/H5/WBA`）、HUK、OTFDEC、AES/PKA/TRNG。 | 核验量产固件与选项字节中确实启用了这些硬件保护。 |
| **启动与更新组件** | STiRoT、SBSFU、Secure Manager、TF-M、双 Bank Flash。 | 威胁建模、密钥灌装、签名流水线、防回滚策略及支持期内免费更新分发。 |
| **软件 SBOM** | `STM32Cube` 包级 Black Duck `sbom_cdx.json`。 | 仅含实际链接库的构建后 CycloneDX 1.6 SBOM（SHA-512、联系方式、核验过的 CPE/PURL、JSF Ed25519 签名）+ 独立 OpenVEX。 |
| **技术文档** | 指南文章与芯片选型文档。 | Annex VII 第 `(1)`–`(8)` 项、Article 14 报告包、`C/2026/6013` 支持期论证。 |

---

## 7. 一手参考链接

- EU CRA 官方立法摘要：<https://digital-strategy.ec.europa.eu/en/policies/cra-summary>
- Annex I 原文参考：<https://cvdportal.com/cra/annex-i>
- Annex VII 技术文档参考：<https://enobyte.com/en/legal/cra/annex-vii/>
- `C(2026) 5252` / `C/2026/6013` 指南拆解：<https://cvdportal.com/cra-guidance/c-2026-5252>
- ST CRA 深度指南：<https://wiki.st.com/stm32mcu/wiki/Security:Deep_dive_on_CRA>
