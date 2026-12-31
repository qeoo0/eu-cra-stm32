[English](#english) | [简体中文](#简体中文)

# Security Policy / 安全政策

> **Engineering readiness tool — not legal advice.** / **工程合规准备工具 — 非法律建议。**

---

## English

### Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.3.x` | Yes |
| `< 0.3.0` | No (upgrade to latest) |

### Reporting a Vulnerability

If you discover a security vulnerability in `cra-stm32` (such as path traversal during artifact parsing, command injection in `readelf`/`nm`/`openssl` invocations, cryptographic flaws in `signing.py`, or unsafe cache handling in `nvd_client.py`):

1. **Do NOT open a public issue** for exploitable vulnerabilities.
2. Open a private **GitHub Security Advisory** on <https://github.com/mcutrust/eu-cra-stm32/security/advisories>.
3. Include affected version, Python version, minimal synthetic reproduction input (never confidential customer firmware), and observed vs. expected behavior.

### Response Targets
- Initial acknowledgement: within 3 business days
- Triage and severity assessment: within 7 business days
- Fix & advisory: coordinated upon patch verification

---

## 简体中文

### 支持版本

| 版本 | 是否支持 |
| :--- | :---: |
| `0.3.x` | 是 |
| `< 0.3.0` | 否（请升级至最新版本） |

### 漏洞上报方式

如您发现 `cra-stm32` 本身存在安全漏洞（例如产物解析路径穿越、`readelf`/`nm`/`openssl` 调用命令注入、`signing.py` 密码学缺陷或 `nvd_client.py` 缓存安全问题）：

1. **请勿针对可利用漏洞直接提交公开 Issue**。
2. 请通过私密 **GitHub Security Advisory** 提交：<https://github.com/mcutrust/eu-cra-stm32/security/advisories>。
3. 请附上受影响版本、Python 版本、最小化合成复现样例（请勿上传保密客户固件），以及实际/预期行为与潜在影响。

### 响应目标
- 初步确认：3 个工作日内
- 分诊与严重度评估：7 个工作日内
- 修复发布与通告：补丁验证完成后协调公开
