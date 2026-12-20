# TomcatVulnToolkit

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Requests](https://img.shields.io/badge/requests-2.32.3-green)
![PyYAML](https://img.shields.io/badge/PyYAML-6.0.2-orange)
![License](https://img.shields.io/badge/License-Apache%202.0-yellow)

**基于 Python 的 Apache Tomcat 漏洞检测与弱口令利用工具**

[快速开始](#-快速开始) • [项目结构](#-项目结构) • [功能概览](#-功能概览) • [配置说明](#-配置说明) • [文档索引](#-文档索引)

</div>

---

## 📋 项目简介

`TomcatVulnToolkit`（入口 `TomcatScan.py`）是一个面向**授权安全测试与本地靶场**的 Apache Tomcat 漏洞检测工具，支持检测 CVE-2017-12615、CVE-2020-1938 / CNVD-2020-10487（AJP 文件包含）、CVE-2024-50379（条件竞争致 RCE）三类漏洞，并内置 Tomcat Manager 弱口令检测与 WAR 包部署获取 Webshell 流程。

> ⚠️ 本项目仅限**已获授权的安全测试、本地靶场与学习研究**使用，严禁用于未授权目标。

### ✨ 核心特性

- 🎯 **多漏洞覆盖**：CVE-2017-12615（PUT 上传 3 种绕过）、AJP 文件包含（CVE-2020-1938 / CNVD-2020-10487）、CVE-2024-50379 条件竞争
- 🔑 **弱口令检测 + WAR 部署**：Tomcat Manager Basic Auth 字典检测，成功后自动生成并上传 WAR 获取 Webshell
- 🎲 **随机 8 位十六进制文件名**：WAR、Context 与 JSP 文件名均由 `secrets.token_hex` 生成，即时输出到日志
- 🧵 **动态线程池**：按账号密码组合数计算并发，受 `max_workers_limit` 限制且不超过 URL 数量
- ⚙️ **YAML 配置驱动**：线程池、重试、AJP 端口/文件/判定特征、CVE-2024-50379 开关与端口均可配置
- 🌐 **AJP 协议自实现**：`model/` 封装 AJP Forward / Body 请求与响应解析，socket 带超时与关闭处理
- 🔐 **统一载荷入口**：`common.get_shell_content()` 统一读取 `config.yaml` 内嵌载荷并做非空校验
- 📝 **线程安全输出**：日志与 `success.txt` 结果追加写入加锁
- 🖥️ **命令行友好**：支持 `-c/--config`、`--proxy`、`--no-proxy`，非交互环境默认不使用代理

### 🛠️ 技术栈

| 分类 | 技术 |
|------|------|
| **语言/运行** | Python 3.8+ |
| **网络请求** | requests 2.32.3、urllib3 2.3.0 |
| **协议实现** | AJP（socket + struct 自实现） |
| **配置/解析** | PyYAML 6.0.2、beautifulsoup4 4.12.3 |
| **CLI/日志** | argparse、logging、colorama 0.4.6 |
| **随机生成** | secrets（随机文件名、随机 User-Agent） |

---

## 🚀 快速开始

### ⚡ 前置要求

- Python 3.8+
- 可访问的目标（建议使用本地 Tomcat 靶场）

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

`requirements.txt` 已锁定版本：`requests`、`PyYAML`、`beautifulsoup4`、`colorama`、`urllib3` 及其传递依赖。

### 2. 准备数据文件

在 `data/` 目录准备以下字典文件（每行一条，空行与 `#` 开头的注释行会被自动跳过）：

| 文件 | 用途 | 示例 |
|---|---|---|
| `data/urls.txt` | 目标 URL 列表 | `http://127.0.0.1:8080` |
| `data/user.txt` | 用户名字典 | `admin` |
| `data/passwd.txt` | 密码字典 | `tomcat` |

### 3. 修改配置

编辑根目录 `config.yaml`，默认配置已包含文件路径、线程池、重试、AJP 与 CVE-2024-50379 检测参数，Shell 载荷内嵌于 `files.shell_file_content`（必填且非空）。

### 4. 运行

```bash
python TomcatScan.py                      # 使用默认 config.yaml
python TomcatScan.py --no-proxy           # 禁用代理
python TomcatScan.py --proxy              # 使用 config.yaml 中启用的 proxies
python TomcatScan.py -c custom.yaml       # 指定配置文件
```

未传入 `--proxy/--no-proxy` 时：交互终端会询问 `是否使用代理？(Y/N)`；非交互环境默认不使用代理。

### 5. 查看结果

- 终端日志实时输出各漏洞检测过程、随机 WAR/JSP 文件名与完整访问地址；
- 成功记录追加写入 `files.output_file`（默认 `success.txt`）。

📖 详细使用说明：[docs/usage.md](docs/usage.md)  
⚙️ 配置项与命令行参数详解：[docs/configuration.md](docs/configuration.md)

---

## 📁 项目结构

```
TomcatVulnToolkit/
├── 📄 README.md                       # 项目说明（本文件）
├── 📄 config.yaml                     # 全局配置（线程池/重试/AJP/CVE-2024/文件路径/内嵌载荷）
├── 📄 requirements.txt                # Python 依赖清单（UTF-8）
├── 📄 LICENSE                         # Apache License 2.0
├── 📄 TomcatScan.py                   # 主入口：配置加载、检测编排、弱口令 + WAR 部署、CLI
├── 📂 common/
│   ├── __init__.py
│   └── common.py                      # AJP 字符串编解码、随机 UA、统一载荷读取
├── 📂 model/
│   ├── __init__.py
│   ├── ajp_forward_request.py         # AJP Forward 请求序列化/解析/收发
│   ├── ajp_response.py                # AJP 响应解析
│   ├── ajp_body_request.py            # AJP Body 请求（当前未被主流程引用）
│   ├── not_found_exception.py         # 自定义异常（当前未被引用）
│   └── 📂 Tomcat/
│       ├── __init__.py
│       ├── Tomcat.py                  # AJP 连接与 perform_request
│       └── constants.py               # AJP 常量与 Forward 请求模板
├── 📂 pocs/
│   ├── __init__.py
│   └── cve_2024_50379.py              # CVE-2024-50379 条件竞争检测
├── 📂 data/
│   ├── urls.txt                       # 目标 URL 字典
│   ├── user.txt                       # 用户名字典
│   └── passwd.txt                     # 密码字典
└── 📂 docs/
    ├── usage.md                       # 使用说明与功能详解
    ├── configuration.md               # 配置项与命令行参数详解
    ├── code_status.md                 # 当前代码状态分析
    ├── code_audit_report.md           # 白盒代码审计与质量评价报告
    └── shell_payload_audit.md         # Shell 载荷统一读取与校验排查
```

---

## 🧭 功能概览

| 模块 | 代码入口 | 核心行为 | 可配置项 |
|---|---|---|---|
| CVE-2017-12615 | `TomcatScan.check_cve_2017_12615_and_cnvd_2020_10487` | PUT 上传 JSP（`/xxx.jsp/`、`/xxx.jsp%20`、`/xxx.jsp::$DATA`）后 GET 访问验证 | `files.shell_file_content` |
| CVE-2020-1938 / CNVD-2020-10487 | 同上（AJP 分支） | 连接 AJP 端口发送 include 属性读取 `WEB-INF/web.xml`，匹配 `lfi_check` 特征 | `cnvd_2020_10487.port / file_path / lfi_check` |
| CVE-2024-50379 | `pocs.cve_2024_50379.check_cve_2024_50379` | 64 线程并发 PUT/GET 条件竞争，每轮随机 2 个 `.Jsp` 文件名，GET 命中即成功 | `CVE-2024-50379.enabled / port`；`RACE_ROUNDS`、`MAX_WORKERS`、`REQUEST_TIMEOUT` 为模块常量 |
| 弱口令检测 + WAR 部署 | `TomcatScan.check_weak_password` / `deploy_godzilla_war` | Manager `/manager/html` Basic Auth 字典检测；成功后生成 WAR 上传并访问随机 shell 地址 | `files.*`、`retry.*`、`thread_pool.*` |
| 结果记录 | `TomcatScan.append_output` | 线程安全追加写入 `success.txt` | `files.output_file` |

📖 每个模块的详细逻辑、影响版本与注意事项：[docs/usage.md](docs/usage.md)  
⚠️ 当前检测判定的已知局限（状态码误判、TLS 校验关闭、代理覆盖范围等）：[docs/code_status.md](docs/code_status.md)

---

## ⚙️ 配置说明

配置文件默认 `config.yaml`，顶层配置段如下：

| 配置段 | 关键字段 | 说明 |
|---|---|---|
| `files` | `url_file` / `user_file` / `passwd_file` / `output_file` / `shell_file_content` | 字典与结果文件路径、内嵌 JSP 载荷（必填且非空） |
| `thread_pool` | `max_workers_limit` / `min_workers` / `combination_per_thread` | 线程数上限、下限与组合换算比例 |
| `retry` | `check_weak_password` / `deploy_godzilla_war` | 各自 `max_retries` 与 `retry_delay`（秒） |
| `cnvd_2020_10487` | `port` / `file_path` / `lfi_check` | AJP 端口（默认 8009）、读取文件、命中特征串 |
| `CVE-2024-50379` | `enabled` / `port` | 检测开关；URL 未显式带端口时使用的默认端口 |
| `proxies` | `http` / `https` | 默认注释，按需取消注释并填写 |

常用命令行参数：

| 参数 | 说明 |
|---|---|
| `-c`, `--config` | 指定配置文件路径，默认 `config.yaml` |
| `--proxy` | 使用配置文件中的 `proxies` |
| `--no-proxy` | 禁用代理 |

📖 配置项逐项说明、校验规则与注意事项：[docs/configuration.md](docs/configuration.md)

---

## 📚 文档索引

| 文档 | 内容 |
|---|---|
| [docs/usage.md](docs/usage.md) | 使用方法、检测功能详解、支持漏洞、免杀说明、详细 FAQ 与已知限制 |
| [docs/configuration.md](docs/configuration.md) | `config.yaml` 各字段与命令行参数详解、代理启用方式、配置校验规则 |
| [docs/code_status.md](docs/code_status.md) | 当前代码状态分析：模块清单、运行链路、已具备的质量措施、遗留问题与验证记录 |
| [docs/code_audit_report.md](docs/code_audit_report.md) | 白盒代码审计与质量评价报告（AUD-01 ~ AUD-10） |
| [docs/shell_payload_audit.md](docs/shell_payload_audit.md) | Shell 载荷统一读取与校验排查记录 |

---

## ❓ 常见问题

### 1. 启动报 `ModuleNotFoundError`

请先执行 `pip install -r requirements.txt`，确认当前解释器已安装 `PyYAML` 与 `requests`。

### 2. Shell 载荷为空 / 上传被跳过

检查 `config.yaml` 的 `files.shell_file_content` 是否配置且非空；为空时配置校验会失败，WAR 生成、CVE-2017-12615 与 CVE-2024-50379 上传会被跳过并输出错误日志。详见 [docs/shell_payload_audit.md](docs/shell_payload_audit.md)。

### 3. HTTPS 证书验证失败 / 如何开启校验

当前代码所有 HTTP 请求使用 `verify=False`，且 `pocs/cve_2024_50379.py` 覆盖了进程级 SSL 上下文；`README` 旧版建议的“移除 `verify=False`”并不能通过配置项完成。详见 [docs/usage.md](docs/usage.md#常见问题) 与 [docs/code_status.md](docs/code_status.md)。

### 4. 使用代理后仍有请求直连

当前 `proxies` 仅传入弱口令检测的登录请求，其他检测与上传请求未使用代理。详见 [docs/configuration.md](docs/configuration.md)。

更多 FAQ 与排错：[docs/usage.md](docs/usage.md#常见问题)

---

## 🛡️ 安全与合规提示

- 仅对**自有或已获得明确书面授权**的目标执行检测与利用；
- `config.yaml` 内嵌了完整 JSP 载荷，请勿将本项目直接公开部署或用于未授权场景；
- 当前代码中已确认但尚未修复的安全与检测问题（TLS 校验关闭、状态码误判、明文凭据落盘、线程嵌套等），详见 [docs/code_status.md](docs/code_status.md) 与 [docs/code_audit_report.md](docs/code_audit_report.md)。

---

## 🤝 贡献指南

1. Fork 本仓库
2. 创建特性分支：`git checkout -b feature/AmazingFeature`
3. 提交更改：`git commit -m 'Add some AmazingFeature'`
4. 推送分支：`git push origin feature/AmazingFeature`
5. 提交 Pull Request

---

## 📄 许可证

仓库根目录 `LICENSE` 采用 Apache License 2.0；本项目仅供学习交流与授权安全测试使用。

---

## 📌 其他功能and 作者语

1. 引入配置文件，使得调整参数更加灵活。
2. 弱口令检测遇到目标无法访问时按 `retry.check_weak_password` 重试（默认 5 次，每次间隔 5 秒）；达到上限后记录日志并停止该 URL 的弱口令检测与后续 Webshell 部署。
3. 临时 JSP 在打包 WAR 后立即删除；WAR 在部署流程结束（登录失败、上传成功或失败）后删除，避免磁盘空间浪费。
4. WAR 部署上传发生网络异常或 HTTP 错误时按 `retry.deploy_godzilla_war` 重试（默认 10 次，每次间隔 5 秒），避免网络问题或服务器偶尔响应慢导致上传失败。
5. 使用随机生成的文件名（`secrets.token_hex` 生成的 8 位十六进制，每次不同，并在生成时输出日志）增加脚本的灵活性和隐蔽性。
6. 自定义 WebShell 默认使用 Godzilla 马，连接密码 `pass`，加密密钥 `xc`。
7. 动态调整线程池大小：按 URL × 用户名 × 密码的组合总数计算（每 `combination_per_thread` 个组合分配 1 个线程，下限 `min_workers`、上限 `max_workers_limit`），实际并发按 URL 数量封顶。
8. 使用的 Tomcat 版本为 apache-tomcat-8.5.31，哥斯拉为最新版 [godzilla（v4.0.1-godzilla）](https://github.com/BeichenDream/Godzilla/releases/tag/v4.0.1-godzilla)。
9. 项目中的字典较为简单，各位可以自行配置。
10. CNVD-2020-10487 和 CVE-2020-1938 是同一个安全漏洞的不同命名。

---

*最后更新时间：2026-12-20*
