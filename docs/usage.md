# TomcatVulnToolkit 使用说明与功能详解

> 本文档承接原 `README.md` 中的详细内容：环境要求、使用方法、各检测功能原理、支持漏洞、免杀说明与常见问题，并结合当前代码状态做补充说明。

## 目录

1. [环境配置](#1-环境配置)
2. [使用方法](#2-使用方法)
3. [检测功能详解](#3-检测功能详解)
4. [支持漏洞](#4-支持漏洞)
5. [免杀](#5-免杀)
6. [已知限制与注意事项](#6-已知限制与注意事项)
7. [常见问题](#7-常见问题)
8. [程序行为与日志说明](#8-程序行为与日志说明)

---

## 1. 环境配置

- Python 3.8 及以上（开发与验证环境为 Python 3.13）；
- 安装依赖：

```bash
pip install -r requirements.txt
```

依赖清单（`requirements.txt`，UTF-8 编码）：

| 依赖 | 版本 | 用途 |
|---|---|---|
| requests | 2.32.3 | HTTP 请求（检测、弱口令、WAR 上传） |
| urllib3 | 2.3.0 | 底层 HTTP，禁用 InsecureRequestWarning 警告 |
| PyYAML | 6.0.2 | 读取 `config.yaml`（`yaml.safe_load`） |
| beautifulsoup4 | 4.12.3 | 解析 Tomcat Manager 页面，提取上传字段名 |
| colorama | 0.4.6 | 终端彩色日志 |
| certifi / charset-normalizer / idna / soupsieve | 随 requests / bs4 安装 | 传递依赖 |

---

## 2. 使用方法

1. 准备包含 URL、用户名和密码的文本文件，分别命名为 `urls.txt`、`user.txt`、`passwd.txt`，放在 `data/` 目录下；
2. `data/urls.txt` 保存格式：`http://127.0.0.1:8080` 或 `http://127.0.0.1:8080/manager/html`，脚本会自行清理 `/manager/html` 后缀；
3. 在 `config.yaml` 中配置文件路径和其他设置（Shell 载荷内嵌于 `files.shell_file_content`，必填且不能为空）；
4. 运行脚本，结果会追加写入 `success.txt`（由 `files.output_file` 指定）。

```bash
python TomcatScan.py
```

常用命令行参数：

```bash
python TomcatScan.py -c config.yaml --no-proxy   # 禁用代理
python TomcatScan.py -c config.yaml --proxy      # 使用配置文件中的 proxies
```

未传入 `--proxy/--no-proxy` 时：交互终端会询问是否使用代理；非交互环境默认不使用代理。详细配置见 [configuration.md](configuration.md)。

---

## 3. 检测功能详解

每个 URL 由 `detect_and_check()` 依次执行：

```
check_cve_2017_12615_and_cnvd_2020_10487(url, config)   # CVE-2017-12615 + AJP 文件包含
  └─ check_cve_2024_50379(url, config)                  # CVE-2024-50379 条件竞争
       └─ check_weak_password(...)                      # 弱口令 + WAR 部署 getshell
```

> 注意：`proxies` 目前仅在 `check_weak_password` 的登录请求中传入，其余检测与上传请求未使用代理，详见 [configuration.md](configuration.md#4-代理行为说明)。

### 3.1 CVE-2017-12615

- 工具支持三种利用方式：

  `PUT /1.jsp/`

  `PUT /1.jsp%20`

  `PUT /1.jsp::$DATA`

- 每次检测随机生成 8 位十六进制 `.jsp` 文件名（如 `98f5ff52.jsp`），并在上传前输出完整地址；
- 上传内容为 `config.yaml` 中内嵌的 JSP 载荷（`common.get_shell_content()` 读取）；
- 成功上传后（PUT 返回 `201/204`），工具会尝试 GET 访问上传的 JSP 文件（返回 `200` 即判成功），判断是否能远程执行代码；
- 对每种利用方式的结果分别记录成功或失败状态；
- 载荷为空时跳过本项 PUT 上传检测，AJP 检测继续执行。

> 当前实现仅凭状态码判定成功，未校验响应正文内容，存在将普通 200 页面误判成功的风险，详见 [code_status.md](code_status.md)。

### 3.2 CVE-2020-1938 / CNVD-2020-10487（AJP 协议本地文件包含）

- 工具利用 AJP 协议（默认端口 `8009`）进行本地文件包含（LFI）检测，默认读取 `WEB-INF/web.xml` 文件，文件路径和判断条件可通过 `config.yaml` 的 `cnvd_2020_10487` 段灵活调整；
- 支持对目标文件中的关键字（默认 `Welcome to Tomcat`）进行自定义判断，以确定文件读取成功与否；
- 检测到文件包含成功后，记录目标与读取到的敏感文件路径（`ajp://host:port/WEB-INF/web.xml`）；
- AJP 连接带 5 秒超时，结束后在 `finally` 中关闭 socket；
- 响应用 `utf-8` 容错解码（`errors='replace'`），非 UTF-8 字节不会中断判断。

### 3.3 弱口令检测

- 使用 `data/user.txt` 与 `data/passwd.txt` 的全部组合，对 `{url}/manager/html` 发起带 Basic Auth 的 GET 请求；
- 若登录成功（当前实现为 HTTP 返回 `200`），记录 `{url} {username}:{password}` 到日志并追加写入 `success.txt`；
- 登录成功后自动生成随机 WAR 包并尝试上传获取 Webshell；
- URL 无法访问（`RequestException`）时按 `retry.check_weak_password` 配置重试（默认最多 5 次、间隔 5 秒），达到上限后将该 URL 从检测中移除。

> 当前实现未禁止重定向、未校验 Manager 页面特征，302 跳转到普通 200 页面也会被判成功；日志与 `success.txt` 以明文记录口令。详见 [code_status.md](code_status.md)。

### 3.4 后台上传 WAR 包 getshell

- 在弱口令检测成功后，工具通过 Tomcat 管理后台上传 WAR 包，以获取远程代码执行权限；
- 部署的 WAR 包会自动在服务器上解压并生成 JSP Shell 文件，访问该文件后便可以获取 Shell 权限；
- 随机命名：WAR 文件名、部署 context 路径与 WAR 内 JSP 文件名均为每次随机生成的 8 位十六进制字符串（如 `8968ede8.war` / `513a24cd.jsp`），扩展名保持 `.war` / `.jsp`；
- 流程：
  1. `generate_war(config)`：在当前目录创建临时 JSP 并打包为 WAR，`finally` 中删除临时 JSP；失败或缺载荷时报错并返回 `(None, None, None)`；
  2. `get_jsessionid_and_csrf_nonce()`：使用 Basic Auth 登录 `/manager/html`，提取 `JSESSIONID`、`CSRF_NONCE` 与文件上传字段名；
  3. `deploy_godzilla_war()`：POST 上传到 `/manager/html/upload`，再 GET 访问 `{url}/{随机context}/{随机JSP}`；返回 `200` 即记录 `成功获取 Webshell` 并写入 `success.txt`；
  4. 支持按 `retry.deploy_godzilla_war` 配置重试（默认最多 10 次、间隔 5 秒），结束后删除本地 WAR 文件；
- Shell 内容可通过 `config.yaml` 的 `files.shell_file_content` 自定义（当前为 Godzilla 载荷）。

> 当前实现访问 shell URL 仅看状态码 200，未做挑战响应验证；若 ZIP 写入失败，`.war` 可能残留在当前目录。详见 [code_status.md](code_status.md)。

### 3.5 Apache-Tomcat 条件竞争致远程代码执行漏洞（CVE-2024-50379）

- 由于 Apache Tomcat 在路径校验逻辑中存在缺陷，当在不区分大小写的系统（如 Windows）上启用了 default servlet 的写入功能（默认关闭）时，攻击者可构造恶意请求绕过路径一致性检查，从而可能上传 webshell 并造成远程代码执行。漏洞利用需要条件竞争，对网络以及机器性能环境等有一定要求；
- 利用成功后 Windows 主机可能执行指定命令或访问上传的 JSP 文件；
- 当前版本直接写入内嵌的 JSP Shell（Godzilla），不执行命令验证；
- 影响版本:
  - Apache Tomcat 11.0.0-M1 到 11.0.1
  - Apache Tomcat 10.1.1.0-M1 到 10.1.33
  - Apache Tomcat 9.0.0.M1 到 9.0.97
- 当前实现要点：
  - 由 `CVE-2024-50379.enabled` 开关控制，`false` 时跳过；
  - URL 未显式指定端口时使用 `CVE-2024-50379.port`（默认 8080）；
  - 每轮对 2 个随机生成的 8 位十六进制 `.Jsp` 文件名并发执行 PUT 与 GET；
  - 默认 `RACE_ROUNDS = 100` 轮/协议、`MAX_WORKERS = 64` 线程、`REQUEST_TIMEOUT = 3` 秒，均为 `pocs/cve_2024_50379.py` 模块常量（不在 `config.yaml` 中）；
  - 任意 GET 返回 `200` 或 `201` 即判定利用成功并返回对应 URL（未校验响应正文）。

---

## 4. 支持漏洞

1. CNVD-2020-10487（AJP 协议本地文件包含）漏洞检测，支持灵活配置目标文件路径与判断条件；
2. CVE-2017-12615 文件上传漏洞的不同利用方式的检测；
3. CVE-2024-50379 条件竞争致远程代码执行漏洞检测（可在配置中开关）；
4. 弱口令爆破成功后自动配置 WAR 进行 getshell。

---

## 5. 免杀

* 在配置文件中使用的免杀 JSP 代码使用了混淆代码、加密与解密、动态加载、环境检测四种方法来进行免杀。

---

## 6. 已知限制与注意事项

以下均为当前代码实况，详细证据与修复建议见 [code_audit_report.md](code_audit_report.md)：

| 项目 | 当前状态 |
|---|---|
| 检测判定 | 弱口令、CVE-2017-12615、CVE-2024-50379、Webshell 部署均仅凭 HTTP 状态码判定，存在误报 |
| TLS 校验 | 所有请求 `verify=False`；`pocs/cve_2024_50379.py` 覆盖进程级 SSL 上下文，Basic 凭据存在中间人风险 |
| 代理范围 | 仅弱口令登录 GET 传入 `proxies`，其余检测/上传/shell 访问直连 |
| 凭据输出 | 失败尝试日志与 `success.txt` 明文记录 `username:password`；仓库 README/文档包含默认 Webshell 口令与密钥 |
| 并发模型 | 外层按 URL 并发，内层每个 URL 再开 64 线程；无速率限制，多 URL 场景线程数会放大 |
| 配置校验 | 未校验 `cnvd_2020_10487`、嵌套 `retry` 字段与数值范围；`combination_per_thread=0` 会除零；单任务异常会中断扫描 |
| 临时文件 | WAR 与临时 JSP 在当前工作目录创建；ZIP 写入失败时 `.war` 残留 |
| AJP 编解码 | `pack_string` 按字符数声明长度、`unpack_string` 使用有符号长度、body chunk 含尾 NUL、POST 空实现、`assert` 校验 |
| 工程化 | 无自动化测试、无类型标注；存在未被引用的模块与重复常量 |
| 合规 | 仅限自有或已明确书面授权的目标；仓库内嵌完整 JSP 载荷，禁止公开分发或未授权使用 |

---

## 7. 常见问题

### Q: 如何解决 SSL 证书验证失败的问题？

A: 在 `TomcatScan.py` 中，部分 HTTP 请求设置了 `verify=False` 来忽略 SSL 证书验证。如果需要启用 SSL 验证，请移除该参数或设置为 `True`。

> 当前版本实况：`verify=False` 硬编码在 `TomcatScan.py` 的 6 处请求（179、261、267、334、481、484 行）以及 `pocs/cve_2024_50379.py` 的 2 处请求（98、106 行），且 `pocs/cve_2024_50379.py:18` 全局设置了 `ssl._create_default_https_context = ssl._create_unverified_context`。仅改配置无法开启校验，需要修改代码（建议参考审计报告 AUD-01 的修复方案）。

### Q: 如何提高检测效率？

A: 可以通过调整 `config.yaml` 中的 `thread_pool` 和 `retry` 配置来优化线程池大小和重试策略，从而提高检测效率。

> 补充说明：`check_cve_2024_50379` 的轮数 `RACE_ROUNDS=100`、并发 `MAX_WORKERS=64` 为模块常量，需改代码才能调整；多 URL 并发时内层线程池会叠加，建议先评估线程总量。实际并发还会被 `min(workers, len(urls))` 封顶，单 URL 时并发为 1。

### Q: 如何调试日志？

A: 日志级别默认为 `INFO`，可以在 `TomcatScan.py` 中调整 `logging.basicConfig` 的 `level` 参数来控制日志级别。例如：

```python
logging.basicConfig(level=logging.DEBUG, format='%(message)s')
```

### Q: 启动时报 `ModuleNotFoundError: No module named 'yaml'` 或 `'requests'`？

A: 当前使用的 Python 解释器未安装依赖，执行 `pip install -r requirements.txt` 后重试。

### Q: 为什么提示“shell 载荷为空”并被跳过？

A: `config.yaml` 的 `files.shell_file_content` 缺失或为空字符串时，`common.get_shell_content()` 会输出错误日志并返回空字符串；`validate_config` 返回 `False` 停止运行，单独的检测函数也会输出跳过提示。空载荷时会重复打印两条相关错误（common 一条 + 调用方一条），属于当前预期行为。详见 [shell_payload_audit.md](shell_payload_audit.md)。

### Q: 为什么用 `--proxy` 后目标侧仍看到真实 IP？

A: 当前 `proxies` 只传入弱口令检测的登录 GET，CVE 检测、WAR 上传与 Webshell 访问均未使用代理。详见 [configuration.md](configuration.md#4-代理行为说明)。

### Q: 字典文件里的空行和注释会被读取吗？

A: 不会。`load_file()` 使用 `utf-8-sig` 读取，自动跳过空行与以 `#` 开头的注释行，并去除首尾空白。

### Q: 运行后怎么找到随机生成的 JSP 文件名？

A: 随机名在生成时立即打印到日志，包括 WAR 生成、部署前、CVE-2017-12615 上传前与 CVE-2024-50379 每轮竞争前，详见下一节。

---

## 8. 程序行为与日志说明

### 8.1 随机文件名日志输出

| 时机 | 输出内容 |
|---|---|
| `generate_war` 生成后 | `[*] 生成随机 WAR 文件名: {8位hex}.war，随机 JSP 文件名: {8位hex}.jsp` |
| `deploy_godzilla_war` 开始前 | `[*] 待部署随机 WAR: {8位hex}.war，随机 JSP 地址: {url}/{8位hex}/{8位hex}.jsp` |
| CVE-2017-12615 上传前 | `[*] CVE-2017-12615 随机 JSP 文件地址: {url}/{8位hex}.jsp` |
| CVE-2024-50379 每轮竞争前 | `[*] CVE-2024-50379 随机上传文件名: {8位hex}.Jsp, {8位hex}.Jsp，目标地址: {base_url}` |

### 8.2 结果文件 `success.txt`

多线程下通过 `_OUTPUT_LOCK` 互斥追加写入，记录格式包括：

- 漏洞利用成功：`{host} - {vuln_type} Exploited: {exploit_url}`
- 弱口令成功：`{url}/manager/html {username}:{password}`
- Webshell 部署成功：`{url} {username}:{password} - Webshell: {shell_url}`

> 当前结果文件与日志包含明文账号密码，请妥善保管输出文件并在共享前脱敏。
