# TomcatVulnToolkit 使用说明与功能详解

> 本文档说明环境要求、使用方法、各检测功能原理、支持漏洞、免杀说明、已知限制与常见问题，内容与当前代码实现保持一致。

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
| requests | 2.32.3 | HTTP 请求（检测、弱口令、WAR 上传，统一封装于 `common/http_client.py`） |
| urllib3 | 2.3.0 | 底层 HTTP；仅在显式关闭证书校验时屏蔽 `InsecureRequestWarning` |
| PyYAML | 6.0.2 | 读取 `config.yaml`（`yaml.safe_load`） |
| beautifulsoup4 | 4.12.3 | 解析 Tomcat Manager 页面，提取上传字段名 |
| colorama | 0.4.6 | 终端彩色日志 |
| certifi / charset-normalizer / idna / soupsieve | 随 requests / bs4 安装 | 传递依赖 |

---

## 2. 使用方法

1. 准备包含 URL、用户名和密码的文本文件，分别命名为 `urls.txt`、`user.txt`、`passwd.txt`，放在 `data/` 目录下；
2. `data/urls.txt` 保存格式：`http://127.0.0.1:8080` 或 `http://127.0.0.1:8080/manager/html`，脚本会自行清理 `/manager/html` 后缀；缺少协议时会补全 `http://`，明显非法的 URL 会被跳过并输出警告；
3. 在 `config.yaml` 中配置文件路径和其他设置（Shell 载荷内嵌于 `files.shell_file_content`，必填且不能为空）；
4. 运行脚本，结果会追加写入 `success.txt`（由 `files.output_file` 指定，文件以 0600 权限创建）。

```bash
python TomcatScan.py
```

常用命令行参数：

```bash
python TomcatScan.py -c config.yaml --no-proxy   # 禁用代理
python TomcatScan.py -c config.yaml --proxy      # 使用配置文件中的 proxies
python TomcatScan.py --insecure                  # 显式关闭 HTTPS 证书校验（自签名靶场用）
```

未传入 `--proxy/--no-proxy` 时：交互终端会询问是否使用代理；非交互环境默认不使用代理。详细配置见 [configuration.md](configuration.md)。

运行单元测试（不访问外部目标）：

```bash
python -m unittest discover -s tests -v
```

---

## 3. 检测功能详解

每个 URL 由 `detect_and_check()` 依次执行，各检测阶段互相隔离，任一阶段异常只记录日志并继续后续检测：

```
check_cve_2017_12615_and_cnvd_2020_10487(url, config, client)   # CVE-2017-12615 + AJP 文件包含
  └─ check_cve_2024_50379(url, config, client, race_executor)   # CVE-2024-50379 条件竞争
       └─ check_weak_password(..., client)                      # 弱口令 + WAR 部署 getshell
```

> 所有 HTTP 请求统一经过 `common.http_client.HttpClient`，代理、TLS 校验与超时配置对所有阶段生效；AJP 检测使用原始 socket，不走 HTTP 代理。

### 3.1 CVE-2017-12615

- 工具支持三种利用方式：

  `PUT /{随机探针}.jsp/`

  `PUT /{随机探针}.jsp%20`

  `PUT /{随机探针}.jsp::$DATA`

- 每次检测生成两个不同的随机 8 位十六进制 `.jsp` 文件名：探针文件与最终 Webshell 文件，并在上传前输出两个完整地址；
- 验证方式（唯一标记探针）：
  1. 先 PUT 一个仅输出随机标记的 JSP 探针：`<%out.print("wbtok-{16位hex}");%>`；
  2. PUT 返回 `201/204` 后 GET 探针地址，仅当 HTTP `200` 且正文包含该随机标记时才确认漏洞存在（不再仅凭 200 判定，拒绝普通错误页误报）；
  3. 确认后使用同一绕过方式上传 `config.yaml` 内嵌的实际 Shell 载荷（`common.get_shell_content()` 读取），上传成功（`201/204`）时返回 Shell 地址；否则记录警告并返回已验证的探针地址；
- 载荷为空时跳过本项 PUT 上传检测，AJP 检测继续执行。

### 3.2 CVE-2020-1938 / CNVD-2020-10487（AJP 协议本地文件包含）

- 工具利用 AJP 协议（默认端口 `8009`）进行本地文件包含（LFI）检测，默认读取 `WEB-INF/web.xml` 文件，文件路径和判断条件可通过 `config.yaml` 的 `cnvd_2020_10487` 段灵活调整；
- 支持对目标文件中的关键字（默认 `Welcome to Tomcat`）进行自定义判断，以确定文件读取成功与否；
- 检测到文件包含成功后，记录目标与读取到的敏感文件路径（`ajp://host:port/WEB-INF/web.xml`）；
- AJP 连接带 5 秒超时，结束后在 `finally` 中关闭 socket；
- 响应用 `utf-8` 容错解码（`errors='replace'`），非 UTF-8 字节不会中断判断；
- AJP 字符串编解码已修复：长度按 UTF-8 字节数计算、使用无符号 16 位长度并支持 `0xFFFF` null 字符串、body chunk 不再混入尾 NUL；未实现的 POST 请求体发送会显式抛出 `NotImplementedError`。

### 3.3 弱口令检测

- 使用 `data/user.txt` 与 `data/passwd.txt` 的全部组合，对 `{url}/manager/html` 发起带 Basic Auth 的 GET 请求；
- 成功判定（同时满足，避免 302 跳转到普通 200 页面造成误报）：
  1. `allow_redirects=False` 时响应状态码为 `200`；
  2. 响应包含 `JSESSIONID` Cookie；
  3. 响应正文包含 Tomcat Manager 页面特征（`Tomcat Web Application Manager` 或 `org.apache.catalina.filters.CSRF_NONCE`）；
- 登录成功后终端日志输出脱敏凭据（`admin:***`），完整凭据 `{url} {username}:{password}` 追加写入 `success.txt`（0600 权限）；
- 登录成功后自动生成含探针的随机 WAR 包并尝试上传获取 Webshell；
- 单个凭据请求出现网络异常（`RequestException`）时按 `retry.check_weak_password` 配置重试（默认最多 5 次、间隔 5 秒），仅重试当前凭据，不重跑整组字典；达到上限后跳过该 URL 的弱口令检测与后续 Webshell 部署。

### 3.4 后台上传 WAR 包 getshell

- 在弱口令检测成功后，工具通过 Tomcat 管理后台上传 WAR 包，以获取远程代码执行权限；
- 部署的 WAR 包会自动在服务器上解压并生成 JSP Shell 文件，访问该文件后便可以获取 Shell 权限；
- 随机命名：WAR 文件名、部署 context 路径、WAR 内 Shell JSP 与探针 JSP 均为每次随机生成的 8 位十六进制字符串（如 `8968ede8.war` / `513a24cd.jsp` / `p8968ede8.jsp`），扩展名保持 `.war` / `.jsp`；
- 流程：
  1. `common.war.generate_war(config)`：在 `tempfile` 创建的受限临时目录（`tomcatscan_*`，权限 0700）中，以 `O_EXCL + 0600` 创建临时 JSP 并打包 WAR；WAR 内含 Shell JSP 与一个输出随机标记 `wbtok-{context}` 的探针 JSP；`finally` 中删除临时 JSP；失败时清理整个临时目录并返回 `(None, None, None)`；
  2. `get_jsessionid_and_csrf_nonce()`：使用 Basic Auth 登录 `/manager/html`（禁止重定向并校验 Manager 页面特征），提取 `JSESSIONID`、`CSRF_NONCE` 与文件上传字段名；
  3. `deploy_godzilla_war()`：POST 上传到 `/manager/html/upload`，随后 GET `{url}/{随机context}/p{随机context}.jsp` 探针；仅当探针返回 `200` 且正文回显 `wbtok-{context}` 时才记录 `成功获取 Webshell（探针验证通过）` 并写入 `success.txt`；
  4. 支持按 `retry.deploy_godzilla_war` 配置重试（默认最多 10 次、间隔 5 秒）；无论成功、失败或登录失败，`finally` 中都会删除 WAR 文件及临时目录；
- Shell 内容可通过 `config.yaml` 的 `files.shell_file_content` 自定义（当前为 Godzilla 载荷）。

### 3.5 Apache-Tomcat 条件竞争致远程代码执行漏洞（CVE-2024-50379）

- 由于 Apache Tomcat 在路径校验逻辑中存在缺陷，当在不区分大小写的系统（如 Windows）上启用了 default servlet 的写入功能（默认关闭）时，攻击者可构造恶意请求绕过路径一致性检查，从而可能上传 webshell 并造成远程代码执行。漏洞利用需要条件竞争，对网络以及机器性能环境等有一定要求；
- 影响版本:
  - Apache Tomcat 11.0.0-M1 到 11.0.1
  - Apache Tomcat 10.1.1.0-M1 到 10.1.33
  - Apache Tomcat 9.0.0.M1 到 9.0.97
- 当前实现要点：
  - 由 `CVE-2024-50379.enabled` 开关控制，`false` 时跳过；
  - URL 未显式指定端口时使用 `CVE-2024-50379.port`（默认 8080）；
  - 检测使用带随机唯一标记的 JSP 探针（`<%out.print("wbtok-{16位hex}");%>`），每轮对 2 个随机生成的 8 位十六进制 `.Jsp` 文件名并发执行 PUT 与 GET；
  - **仅当 GET 返回 `200` 且正文回显随机探针标记时才判定成功**并返回该探针地址（不再把任意 200/201 页面当作利用成功）；返回地址为已验证可执行 JSP 的探针地址，如需部署完整 Webshell 请通过弱口令 + WAR 流程或人工利用；
  - 配置项：`workers`（全局共享请求线程池大小，默认 16，最大 64）、`race_rounds`（默认 100）、`request_timeout`（默认 3 秒）、`round_delay`（默认 0 秒）；
  - 由 `main()` 创建统一共享的竞争请求线程池并传入各 URL 任务，任务内部不再创建嵌套线程池；
  - 仍需配置非空 `files.shell_file_content`（与其他检测共用配置校验入口）。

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

以下为当前代码实况；AUD-01 ~ AUD-08 与 AUD-10 的主体问题已修复，详见 [code_status.md](code_status.md)：

| 项目 | 当前状态 |
|---|---|
| 检测判定 | 弱口令、CVE-2017-12615、CVE-2024-50379、Webshell 部署均改为页面特征或随机探针回显验证，已通过本地误报用例验证 |
| TLS 校验 | 默认 `verify=True`，可用 `http.verify_tls` / `http.ca_bundle` / `--insecure` 控制；已移除全局 SSL 上下文覆盖 |
| 代理范围 | 所有 HTTP 请求统一经 `HttpClient` 走代理；AJP 原始 socket 不走 HTTP 代理 |
| 凭据输出 | 终端日志密码脱敏为 `***`；`success.txt` 保留完整命中凭据（0600 权限），共享前请脱敏 |
| 并发模型 | 外层 URL 线程池 + 全局共享 CVE-2024 请求线程池（默认 16，最大 64），可通过 `round_delay` 降速 |
| 配置校验 | 已覆盖全部 section、嵌套字段、类型与取值范围；单检测阶段与单 URL 任务异常均隔离 |
| 临时文件 | WAR 与临时 JSP 位于 `tempfile` 创建的 `tomcatscan_*` 目录，`O_EXCL + 0600`；成功或异常均清理，ZIP 失败不再残留 WAR |
| AJP 编解码 | 已修复 UTF-8 字节长度、无符号长度、body chunk 尾 NUL、POST 显式 `NotImplementedError`、响应校验异常替代 `assert`、未知方法抛 `ValueError` |
| 工程化 | 已新增 `tests/`（27 个 unittest 用例）；`TomcatScan.py` 拆分至 437 行；未被引用模块与 `model/Tomcat/Tomcat.py` 的 PascalCase 命名、类型标注覆盖范围经确认维持现状 |
| 已确认维持现状 | 以下 7 项经用户确认暂不处理：Git 历史保留早期代理 IP 与 `data/shell.jsp` 对象；README 作者语第 6 条保留默认 Webshell 口令/密钥；死代码 `model/ajp_body_request.py`、`model/not_found_exception.py` 保留；`model/Tomcat/Tomcat.py` 不改名；随机文件名保持 8 位十六进制；`success.txt` 保留完整凭据（0600）；CVE-2024-50379 命中返回探针 JSP 地址、不再自动上传 Shell。详见 [code_status.md](code_status.md) 第 8 节 |
| 合规 | 仅限自有或已明确书面授权的目标；仓库内嵌完整 JSP 载荷，禁止公开分发或未授权使用 |

---

## 7. 常见问题

### Q: 如何解决 SSL 证书验证失败的问题？

A: 默认已开启证书校验（`http.verify_tls: true`）。对自签名靶场有三种处理方式：

1. 推荐：在 `http.ca_bundle` 填写 CA 证书路径；
2. 本次运行临时关闭：`python TomcatScan.py --insecure`；
3. 修改配置：`http.verify_tls: false`。

### Q: 如何提高检测效率？

A: 调整 `config.yaml` 中的 `thread_pool`、`retry` 与 `CVE-2024-50379` 参数：

- `CVE-2024-50379.workers` / `race_rounds` / `request_timeout` / `round_delay` 直接控制竞争请求并发、轮数、超时与速率；
- 外层 URL 并发仍受 `min(workers, len(urls))` 限制，单 URL 时外层并发为 1；
- 并发请求由全局共享线程池承担，不再为每个 URL 创建内层线程池。

### Q: 如何调试日志？

A: 日志只在 `main()` 入口通过 `common.scan_utils.configure_logging()` 初始化（import 模块不会修改调用方日志配置）。需要更详细日志时，可在自己的入口调用：

```python
import logging
from common.scan_utils import configure_logging
configure_logging(level=logging.DEBUG)
```

### Q: 启动时报 `ModuleNotFoundError: No module named 'yaml'` 或 `'requests'`？

A: 当前使用的 Python 解释器未安装依赖，执行 `pip install -r requirements.txt` 后重试。

### Q: 为什么提示“shell 载荷为空”并被跳过？

A: `config.yaml` 的 `files.shell_file_content` 缺失或为空字符串时，`common.get_shell_content()` 会输出错误日志并返回空字符串；`validate_config` 返回 `False` 停止运行，单独的检测函数也会输出跳过提示（common 与调用方各一条错误日志）。

### Q: 为什么用 `--proxy` 后目标侧仍看到真实 IP？

A: 所有 HTTP 请求都会走代理；但 AJP 文件包含检测使用原始 socket，不经过 HTTP 代理。若发现其他直连情况，请检查是否新增了绕过 `HttpClient` 的请求代码。

### Q: 字典文件里的空行和注释会被读取吗？

A: 不会。`load_file()` 使用 `utf-8-sig` 读取，自动跳过空行与以 `#` 开头的注释行，并去除首尾空白。

### Q: 运行后怎么找到随机生成的 JSP 文件名？

A: 随机名在生成时立即打印到日志，包括 WAR 生成、部署前、CVE-2017-12615 上传前与 CVE-2024-50379 每轮竞争前，详见下一节。

---

## 8. 程序行为与日志说明

### 8.1 随机文件名日志输出

| 时机 | 输出内容 |
|---|---|
| `generate_war` 生成后 | `[*] 生成随机 WAR 文件名: {8位hex}.war，随机 JSP 文件名: {8位hex}.jsp，验证探针: p{8位hex}.jsp` |
| `deploy_godzilla_war` 开始前 | `[*] 待部署随机 WAR: {8位hex}.war，随机 JSP 地址: {url}/{8位hex}/{8位hex}.jsp，验证探针: {url}/{8位hex}/p{8位hex}.jsp` |
| CVE-2017-12615 上传前 | `[*] CVE-2017-12615 随机探针地址: {url}/{8位hex}.jsp，随机 Webshell 地址: {url}/{8位hex}.jsp` |
| CVE-2024-50379 每轮竞争前 | `[*] CVE-2024-50379 随机上传文件名: {8位hex}.Jsp, {8位hex}.Jsp，目标地址: {base_url}` |

### 8.2 结果文件 `success.txt`

多线程下通过互斥追加写入，文件以 `0600` 权限创建，记录格式包括：

- 漏洞利用成功：`{host} - {vuln_type} Exploited: {exploit_url}`
- 弱口令成功：`{url}/manager/html {username}:{password}`
- Webshell 部署成功：`{url} {username}:{password} - Webshell: {shell_url}`

> 终端日志中的密码已脱敏为 `***`；`success.txt` 仍包含明文账号密码用于后续利用，请妥善保管输出文件并在共享前脱敏。
