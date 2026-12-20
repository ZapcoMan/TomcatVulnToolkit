# TomcatVulnToolkit 代码审计与质量评价报告

- 日期：2026-12-20
- 审计对象：`E:/python/Python_project/TomcatVulnToolkit`（HEAD `baf1cbc`）
- 审计范围：仓库内全部 Python 源码（13 个 `.py`，约 1,430 行）、`config.yaml`、`README.md`、`.gitignore`、Git 历史
- 审计方式：白盒静态审计 + 本地回环模拟动态验证（未访问任何外部目标）
- 使用技能：`code-audit`、`Y-渗透 / SRC漏洞挖掘-全流程`（白盒 Phase 0～6）、`Y-软件开发 / 代码规范化-六维`、`web-injection`、`crypto`、`recon`

## 1. 总体结论

| 维度 | 评分 | 说明 |
|---|---|---|
| 安全性（工具自身） | 4/10 | TLS 校验全局关闭、明文凭据落盘、默认 Webshell 口令/密钥公开 |
| 检测正确性 | 4/10 | 四处检测仅凭 HTTP 状态码判定，已用本地模拟复现稳定误报 |
| 稳定性与性能 | 4/10 | 嵌套线程池最坏可达约 32,000 线程；配置校验缺口可致除零/任务中断 |
| 代码规范与可维护性 | 6/10 | 模块拆分与注释较好，但主文件 697 行、存在死代码/重复常量/命名不一致 |
| 工程化与测试 | 3/10 | 仓库无自动化测试、无类型标注、无 lint/CI 配置 |
| 合规与分发风险 | 3/10 | 仓库内嵌完整 Webshell 载荷与默认口令，Git 历史保留已移除的代理 IP |

**综合评价：C-（约 55～60 / 100）**。作为授权环境下的本地靶场/自测工具可以运行，主要功能链路完整且有若干已修复项；但**不具备生产化或对外服务条件**。当前最突出的问题不是"缺少功能"，而是：
1. 检测判定过于宽松导致误报（把普通 200 页面当成漏洞成功）；
2. 工具自身安全基线不足（`verify=False` 全局化、凭据明文落盘）；
3. 并发模型缺乏总量控制（嵌套线程池放大线程数）。

## 2. 信任边界与数据流

- **信任边界**：本工具是单机 CLI 扫描器。`config.yaml`、`data/*.txt`、命令行参数视为本地操作者可信输入；**目标服务器响应视为不可信输入**（响应正文、状态码、AJP 响应包、重定向）。
- **主要数据流**：
  - 配置/字典文件 → `load_config` / `load_file` → `detect_and_check` → 各检测函数；
  - 内嵌载荷 `config.yaml::files.shell_file_content`（56781 字符）→ `common.get_shell_content()`（已做非空校验）→ `generate_war` / CVE-2017-12615 / CVE-2024-50379；
  - 凭据 `data/user.txt` + `data/passwd.txt` → `HTTPBasicAuth` → `/manager/html` 登录检测 → 成功则写入 `success.txt` 并上传 WAR；
  - 目标响应 → `requests` / AJP socket → `AjpResponse` 解析 → 仅状态码或特征子串判定。
- **外部依赖边界**：`requests 2.32.3`、`urllib3 2.3.0`、`PyYAML 6.0.2`、`beautifulsoup4 4.12.3`、`colorama 0.4.6`（`requirements.txt` 已固定版本，未提供哈希锁文件）。

## 3. 确认发现清单

> 分类原则：`已确认` 均有代码行号与本地复现证据；`不适用/未发现` 在后续章节说明，不混入漏洞清单。

| ID | 级别 | 标题 | 位置 |
|---|---|---|---|
| AUD-01 | 高 | HTTPS 证书校验全局关闭，Basic 凭据可能被中间人截获 | `TomcatScan.py:179,261,267,334,481,484`；`pocs/cve_2024_50379.py:18,99,107` |
| AUD-02 | 高 | 弱口令/漏洞/Webshell 判定仅依赖 HTTP 状态码，可稳定误报（已复现） | `TomcatScan.py:268,336,482-486`；`pocs/cve_2024_50379.py:118-124` |
| AUD-03 | 高 | 外层线程池 × 内层 64 线程嵌套，最坏约 32,000 线程，存在资源耗尽风险 | `TomcatScan.py:673-689`；`pocs/cve_2024_50379.py:27-30,112-124` |
| AUD-04 | 中 | 代理仅作用于弱口令登录请求，其余检测与上传绕过代理泄露源 IP | `TomcatScan.py:179,260,266,333-334,481,484`；`pocs/cve_2024_50379.py:98,106` |
| AUD-05 | 中 | 口令明文写入日志与 `success.txt`；README 公开 Webshell 默认口令与密钥 | `TomcatScan.py:271,338-341,357`；`README.md:194` |
| AUD-06 | 中 | 配置校验不足与任务异常未隔离：缺校验项、除零、`future.result()` 中断全扫描（已复现） | `TomcatScan.py:405-439,396,574-575,692-693` |
| AUD-07 | 中 | 临时载荷文件在 CWD 以普通方式创建；ZIP 写入失败时残留 `.war`（已复现） | `TomcatScan.py:137-161` |
| AUD-08 | 低 | AJP 编解码健壮性缺陷：UTF-8 长度、有符号长度、尾 NUL、POST 空实现、`assert` 校验 | `common/common.py:30-61`；`model/ajp_forward_request.py:157-175`；`model/ajp_response.py:59-64` |
| AUD-09 | 低 | Git 历史残留已移除的第三方代理 IP 与 `data/shell.jsp` 对象 | 提交 `5fbd92c`/`1329cd4`、`7565fc4`/`0613d38` |
| AUD-10 | 低 | 工程规范问题：死代码、重复常量、命名不一致、`config.yaml:7` 注释字面量 `\n`、文档与实现漂移、无自动化测试 | 见第 7 节 |

### AUD-01 [高] HTTPS 证书校验全局关闭

- **类型**：传输安全 / 凭据泄露（CWE-295、CWE-522）
- **数据流**：`data/user.txt` + `data/passwd.txt` → `HTTPBasicAuth` → `requests.get/post/put(..., verify=False)`；同进程 HTTPS 默认上下文被全局替换为不校验证书。
- **证据**：
  - `pocs/cve_2024_50379.py:18`：`ssl._create_default_https_context = ssl._create_unverified_context`（模块导入即生效，影响整个进程内所有 HTTPS 请求）；
  - `TomcatScan.py` 的 6 处请求与 `pocs/cve_2024_50379.py` 的 2 处请求全部 `verify=False`；
  - `README.md:160` 仅把它作为常见问题说明，没有默认安全选项。
- **影响**：在不可信网络或存在代理的环境中对 HTTPS 目标进行弱口令尝试、WAR 上传时，攻击者可替换证书实施中间人攻击，直接获取 Tomcat Manager 的 Basic 认证明文账号密码与 JSESSIONID。
- **修复建议**：默认 `verify=True`，通过配置项指定 `ca_bundle`；移除对 `ssl._create_default_https_context` 的全局赋值；如需兼容自签名证书，使用显式 `--insecure` 开关并在每次请求时单独传入，禁止做成库级副作用。

### AUD-02 [高] 仅凭 HTTP 状态码判定成功，存在稳定误报（已本地复现）

- **类型**：检测逻辑缺陷 / 误报（安全评估工具可信度问题）
- **四个子点**：
  1. **弱口令检测**：`TomcatScan.py:333-336` 以 `requests.get` 默认跟随重定向后的 `status_code == 200` 判登录成功。任意将 `/manager/html` 302 跳转到普通 200 登录页/首页的应用都会被判为弱口令成功。
  2. **CVE-2017-12615**：`TomcatScan.py:481-489` PUT 返回 201/204 且 GET 返回 200 即判远程代码执行成功，未校验响应正文是否包含上传的 JSP 内容/唯一标记。
  3. **CVE-2024-50379**：`pocs/cve_2024_50379.py:118-124` 只要 GET 返回 200 或 201 即判利用成功，未校验响应正文，GET 甚至允许 201。
  4. **WAR 部署 Webshell**：`TomcatScan.py:266-271` 只检查 shell URL `status_code == 200`，未做任何挑战-响应验证，错误页面/自定义 200 页也会被写入 "成功获取 Webshell"。
- **本地复现证据**（127.0.0.1 临时服务，未访问外部目标）：
  - 302→200 登录页场景：`check_weak_password` 返回 `('.../manager/html', 'admin', 'wrongpass')`，错误口令被判成功；
  - 任意路径 GET 均 200 场景：`check_cve_2024_50379` 返回 `True`，命中随机地址 `/9d7d0b5b.Jsp`；
  - PUT 201 + GET 200 返回 `error page` 场景：`check_cve_2017_12615...` 返回 `(True, 'CVE-2017-12615', ...)`。
- **影响**：漏洞报告/成功记录可信度受损，可能把不存在的漏洞报送客户或误以为已 getshell。
- **修复建议**：
  - 弱口令：`allow_redirects=False`；同时验证响应正文包含 Tomcat Manager 特征（如 `Tomcat Web Application Manager`、CSRF 表单）并确认获得有效 `JSESSIONID`；
  - CVE-2017-12615 / CVE-2024-50379：在载荷或文件名中加入每次随机的唯一标记（如随机注释/字符串），GET 响应必须是 200 且正文包含该标记才判成功；
  - Webshell 部署：对上传播放的文件执行一次带随机 token 的挑战请求（例如 Godzilla 协议或追加的一次性探针），以响应中回显 token 判定成功；失败时不得写成功记录。

### AUD-03 [高] 嵌套线程池导致线程数失控

- **类型**：资源管理 / 可用性风险（CWE-400）
- **证据**：
  - 外层：`TomcatScan.py:686-689` 每个 URL 一个线程，`workers = max(1, min(workers, len(urls)))`，配置 `max_workers_limit: 500`（`config.yaml:3`）；
  - 内层：每个 URL 任务调用 `check_cve_2024_50379` → `_race_rounds` 内新建 `ThreadPoolExecutor(max_workers=64)`（`pocs/cve_2024_50379.py:27-30,112`），且 `RACE_ROUNDS=100` 轮、每个协议 2 个随机文件名 × PUT/GET；
  - 极端计算：500 个 URL 同时并行时，仅 CVE-2024-50379 子池最坏约 `500 × 64 = 32,000` 线程（尚未计外层 500 线程），远高于单机可用调度能力。
- **影响**：本地 CPU/内存/文件描述符耗尽，`RuntimeError: can't start new thread`；同时无速率限制、无抖动地向目标发送大量 PUT/GET 请求，可能造成目标服务拒绝服务并触发 WAF/封禁。
- **修复建议**：全局只维护一个共享线程池/`requests.Session`，禁止在任务内部再创建线程池；线程总量、每目标并发、RACE_ROUNDS、请求速率统一放到 `config.yaml` 并设置安全上限；必要时增加随机延迟与退避。

### AUD-04 [中] 代理仅覆盖弱口令登录，其他请求直连泄露源 IP

- **类型**：隐私/操作安全（代理绕过）
- **证据**：`check_weak_password` 仅在 `TomcatScan.py:333-334` 的登录 GET 传入 `proxies`；以下路径未传：
  - `get_jsessionid_and_csrf_nonce`（`TomcatScan.py:179`）
  - `deploy_godzilla_war` 上传与 shell 访问（`TomcatScan.py:260-267`）
  - `check_cve_2017_12615...` PUT/GET（`TomcatScan.py:481,484`）
  - `pocs/cve_2024_50379.py:98,106`
- **影响**：以 `--proxy` 运行时，CVE 探测、WAR 上传和 Webshell 访问仍以真实源 IP 直连目标；与操作者预期相反，也容易暴露扫描源。
- **修复建议**：统一封装 HTTP 客户端/会话工厂，将 `proxies`、超时、`verify` 等参数集中注入所有请求；`TomcatScan` 与 `pocs` 间共享同一客户端配置。

### AUD-05 [中] 明文凭据落盘/入日志与默认 Webshell 密钥公开

- **类型**：敏感信息泄露（CWE-532、CWE-798）
- **证据**：
  - `TomcatScan.py:357` 失败尝试日志输出 `username:password`；
  - `TomcatScan.py:338-341` 成功登录信息原样写入 `success.txt`；
  - `TomcatScan.py:271` Webshell 成功记录同样包含账号密码明文；
  - `README.md:194` 明确写出 Godzilla Webshell 默认连接密码 `pass`、密钥 `xc`，`config.yaml:36` 内嵌完整载荷。
- **影响**：`success.txt` 或终端日志一旦被共享、收集，等同于泄露目标后台账号密码；仓库公开后默认后门口令尽人皆知，触发代码托管审计/AV/供应链告警。
- **修复建议**：日志中对密码做屏蔽（如 `admin:***`）；`success.txt` 只记录目标与命中 URL，或单独用加密/受限文件保存凭据并 `chmod 600`；README 删除默认连接密码与密钥说明（移至受控内部文档）；载荷按用户已确认的方案保持内嵌，但发布时控制仓库私有/打包隔离，避免公开分发。

### AUD-06 [中] 配置校验缺口与任务异常传播

- **类型**：输入验证 / 可靠性（CWE-20）
- **证据**：
  - `validate_config`（`TomcatScan.py:405-439`）只检查 `files`、`retry`、`thread_pool` 顶层 section 存在及字段名存在，**未校验**：
    - `cnvd_2020_10487` 整段缺失仍返回 `True`；
    - `retry.check_weak_password.max_retries/retry_delay`、`retry.deploy_godzilla_war.max_retries/retry_delay` 内部键缺失仍返回 `True`，运行到 `TomcatScan.py:574-575` 时抛 `KeyError`；
    - 数值类型与取值范围：`combination_per_thread: 0` 仍返回 `True`，`adjust_thread_pool_size`（`TomcatScan.py:396`）出现除零；
  - `main()` 中 `future.result()`（`TomcatScan.py:693`）未包裹异常处理，单个 URL 任务抛出非 `RequestException` 异常会导致整个扫描中断，其余 URL 结果未汇总；
  - `load_file` 未校验 URL 格式/协议，`output_file` 路径可直接来自配置。
- **本地复现证据**：缺少 `cnvd_2020_10487` 时 `validate_config` 返回 `True`；`combination_per_thread=0` 时 `adjust_thread_pool_size(10,500,100,0)` 抛 `ZeroDivisionError`。
- **修复建议**：使用 schema 校验（如 Pydantic/dataclass 校验函数）覆盖所有 section、嵌套键、类型、范围（如 `workers>=1`、`combination_per_thread>=1`、`max_retries>=1`）；`detect_and_check` 外层捕获异常并记录单 URL 失败，`main` 对每个 future 使用 `try/except` 并继续处理其余任务。

### AUD-07 [中] 临时文件创建方式不安全且失败残留 WAR

- **类型**：本地文件竞态 / 清理缺陷（CWE-377）
- **证据**：
  - `TomcatScan.py:137-161`：在**当前工作目录**用 `open(shell_file_name, 'w')` 创建临时 JSP，再写入同目录的 `{random}.war`；未使用 `tempfile.TemporaryDirectory`、未设 `0o600` 权限、未使用 `O_EXCL` 防符号链接抢占；随机名 8 位十六进制（32 bit）且提前写入日志；
  - `finally` 仅删除临时 JSP；若 `zipfile.ZipFile.write` 抛 `OSError`，返回 `(None, None, None)` 但 `.war` 文件留在磁盘；
  - 本地复现：模拟 `ZipFile.write` 抛 `OSError` 后目录残留 `f250376b.war`（22 字节）。
- **影响**：多用户主机上本地用户可争抢 32 bit 随机名/预置符号链接覆盖任意可写文件；异常时残留含 Webshell 的 WAR 文件扩大暴露面。
- **修复建议**：使用 `tempfile.TemporaryDirectory()` 或 `NamedTemporaryFile(delete=False, dir=..., mode='wb')` 并设置 `0o600`；WAR 在 `finally` 中一并删除；避免在 CWD 生成载荷文件；随机名可提高到 16 位十六进制（64 bit）降低碰撞概率。

### AUD-08 [低] AJP 编解码健壮性缺陷与未完成实现

- **类型**：协议解析缺陷
- **证据**：
  - `common/common.py:48-61` `pack_string` 用 `len(s)`（字符数）作为长度头，非 ASCII 字符经 UTF-8 编码后字节数更大，长度与实际不符。本地验证：`pack_string('中文')` 声明长度 `2`，实际 UTF-8 字节数 `6`；
  - `common/common.py:40-45` `unpack_string` 用有符号 `>h` 解析无符号 16 位长度，>32767 时被解释为负数；`unpack_string(40000)` 本地触发 `struct.error: bad char in struct format`（`0x9C40` 解释为 -25536 后构造 `%ds` 失败）；
  - `model/ajp_response.py:63-64` `parse_send_body_chunk` 读取 `data_length + 1` 字节，把尾随 `\0` 混入响应体 `data`；
  - `model/ajp_forward_request.py:170-172` POST 直接 `return []` 不发送 body；`:175` 使用 `assert` 校验响应类型，在 `python -O` 下断言被移除；
  - `model/Tomcat/Tomcat.py:52-71` 未映射的方法传入 `REQUEST_METHODS.get(method)` 为 `None`，`struct.pack("bb", ..., None)` 将抛异常；`model/ajp_body_request.py`、`model/not_found_exception.py` 未被引用。
- **影响**：当前仅发送 ASCII URI/属性时可用，遇到非 ASCII 或长字符串会出现畸形包/解析异常；POST 能力名存实亡。
- **修复建议**：`pack_string` 先 `encode('utf-8')` 再取 `len(bytes)`；长度使用 `>H`/`struct.pack('>H', len)`，空串用 `0xFFFF` 表示 null；`parse_send_body_chunk` 只读取 `data_length` 字节并单独消费末尾 NUL；未实现的方法显式抛 `NotImplementedError`，把 `assert` 改为显式校验异常；删除死代码或接入真实调用。

### AUD-09 [低] Git 历史残留已移除的代理 IP 与载荷对象

- **类型**：源码/历史信息泄露（recon 检查项）
- **证据**：
  - 当前工作树已无第三方代理地址，但 `git log -S"60.188.5.136"` 命中提交 `5fbd92c`（"正确的添加代理"）与 `1329cd4`（移除硬编码代理 IP），历史中仍可恢复 `http://60.188.5.136:80`；
  - `data/shell.jsp` 虽然当前已删除，但 `git log -- data/shell.jsp` 命中 `7565fc4`（外置载荷）与 `0613d38`（删除），历史对象可恢复完整载荷文件；
  - 当前工作树扫描：未发现 `.env`、备份文件、`success.txt`、`.war`/`.jsp` 残留；`.idea/.gitignore` 未跟踪，`.venv`/`.workbuddy` 已在 `.gitignore` 中忽略。
- **影响**：若仓库公开或打包 `.git` 分发，历史中仍暴露第三方代理 IP（可能涉及他人基础设施）与额外载荷副本。
- **修复建议**：若准备公开仓库，发布前用 `git filter-repo`/BFG 清理历史中的代理 IP 与 `data/shell.jsp` 对象；当前内部使用可保留，但避免把 `.git` 与工作目录整体外发。

### AUD-10 [低] 工程质量与规范问题

| 项 | 位置 | 说明 |
|---|---|---|
| 配置文件注释字面量 `\n` | `config.yaml:7` | `# proxies:/n#   http: http://127.0.0.1:8080` 中 `\n` 是字面量字符而非换行，proxy 示例块格式损坏，用户取消注释后无法直接得到合法 YAML |
| 主文件超长 | `TomcatScan.py`（697 行） | 超过规范建议的业务文件 500 行阈值，配置、检测、上传、CLI 混合 |
| 死代码/冗余 | `model/ajp_body_request.py`、`model/not_found_exception.py` | 未被任何模块引用；`model/Tomcat/constants.py` 与 `model/ajp_forward_request.py` 重复定义 `REQUEST_METHODS/COMMON_HEADERS/ATTRIBUTES` |
| 命名不一致 | `common/common.py:64` `getRandomUserAgent`、`model/Tomcat/Tomcat.py` | 仍为小驼峰/大驼峰文件名，与已统一的 snake_case 模块不一致 |
| 未使用导入/调试输出 | `common/common.py:7` `import random`；`model/Tomcat/Tomcat.py:96` `print` | 无用导入；AJP 响应调试信息直接打印到 stdout，未走 logging |
| 重复日志初始化 | `TomcatScan.py:34`、`pocs/cve_2024_50379.py:23` | 两处 import 时 `logging.basicConfig`，作为库导入会覆盖调用方日志配置 |
| 文档漂移 | `README.md:191,195` | 宣称"上传成功或失败后删除 WAR 文件与 JSP 文件"（ZIP 失败会残留 WAR）；宣称线程池按账号密码组合动态调整（`main:683` 实际按 URL 数封顶，单 URL 时并发为 1）；README 目录树未列 `docs/` |
| 性能设计 | `TomcatScan.py:329-367` | 弱口令双层循环串行且不复用 `Session`，任何一次 `RequestException` 会重试整组字典（重复已试凭据） |
| 无自动化测试/类型标注 | 全项目 | 无 `tests/`、无 pytest 用例、无函数类型注解 |

## 4. 注入面评估（web-injection 适用性）

| 漏洞类 | 结论 | 依据 |
|---|---|---|
| SQL 注入 / NoSQL 注入 | **不适用** | 无数据库、无 ORM、无查询语句 |
| XSS | **不适用** | 纯 CLI 输出，无 Web 前端/HTML 渲染 |
| 命令注入 | **未发现** | 未使用 `subprocess`、`os.system`、`eval`、`exec`、`shell=True` |
| SSRF | **不适用（当前形态）** | URL 为本地操作者显式提供的扫描目标，是工具设计输入；目标响应中的重定向仅在单次 requests 调用内跟随，未形成任意协议读取。若未来封装为 HTTP 服务对外提供目标参数，则需按 SSRF 防护（禁止内网/元数据地址、协议白名单） |
| XXE | **不适用** | 仅用 `BeautifulSoup(..., 'html.parser')` 解析 HTML，未使用 XML 解析器 |
| SSTI | **不适用** | 无模板渲染引擎 |
| 反序列化 | **未发现** | `yaml.safe_load` 安全加载；无 `pickle`/自定义反序列化 |
| 路径穿越/任意文件写 | **低风险（受信任配置）** | `files.output_file`、`files.*_file` 直接使用配置路径，属于本地可信输入；若配置可由外部控制则会演变为任意文件追加写，应做路径白名单/存在性检查 |

## 5. 密码学评估（crypto 适用性）

| 项 | 结论 |
|---|---|
| TLS/SSL | **高风险，已确认**：`verify=False` 全量使用 + 全局 `ssl._create_default_https_context = ssl._create_unverified_context`（AUD-01） |
| 随机性 | **已改善**：文件名使用 `secrets.token_hex`、随机 UA 使用 `secrets.choice`，不再使用 `random` 模块生成安全相关随机数（原 `random.choices` 已移除）；`common.py` 仍残留无用的 `import random` |
| 哈希/口令存储 | 工具不存储口令哈希；口令以字典明文读取并通过 Basic Auth 发送，属于弱口令检测设计本身；风险在于日志/结果落盘明文（AUD-05） |
| 硬编码密钥 | `README.md:194` 公开 Godzilla 载荷口令 `pass` 与密钥 `xc`，属于硬编码凭据/后门口令（AUD-05） |
| 加密实现 | 未发现自研加解密实现；Base64 仅用于 Basic Auth 编码而非加密，依赖 TLS 保护，而 TLS 校验已被关闭 |

## 6. 已确认的正面修复（相较初始版本）

- `clean_url` 不再用 `rstrip('/manager/html')` 字符集误裁路径（`TomcatScan.py:76-91`）；
- Python 3 `base64.b64encode` 认证头修复与 socket 超时/关闭（`model/Tomcat/Tomcat.py:24-50,74-78`）；
- AJP `unpack_string` 解码为 `str`；
- CVE-2024-50379 并发竞争重写、请求超时、可配置 `enabled` 与默认端口、`RACE_ROUNDS`/`MAX_WORKERS` 常量、随机文件名与日志输出；
- 随机文件名改为 8 位十六进制并输出生成结果；
- `common.get_shell_content()` 统一读取入口与三处空载荷校验；
- 多线程追加写结果文件加锁、CLI 改用 `argparse`、`requirements.txt` 转 UTF-8、模块 snake_case 重命名、README 同步。

## 7. 六维规范评价（Y-软件开发 / 代码规范化）

| 维度 | 结果 | 主要问题 |
|---|---|---|
| 代码本体 | 基本合格 | 4 空格缩进、函数 docstring 较完整；主文件 697 行过长、无类型标注、部分函数超过 3 个参数（`deploy_godzilla_war` 10 个参数） |
| 文件目录 | 部分合格 | `common/model/pocs/docs` 分层清晰；存在未引用死代码文件、`model/Tomcat/Tomcat.py` 文件名为 PascalCase、无 `tests/` |
| 注释 | 良好 | 文件头与函数注释齐全；个别注释过时（`PUT /222.jsp/` 示例、`model/Tomcat/__init__.py` 的 `@File __init__.py.py`），`config.yaml:7` 转义错误 |
| 接口命名 | 部分合格 | 已统一模块 snake_case；残留 `getRandomUserAgent` 小驼峰、`pack_string` 的 `l` 单字母变量、函数返回 `(bool, str|None, str|None)` 与 `None` 混用 |
| 工程规范 | 不足 | 无 tests/lint/CI、依赖无哈希锁、日志初始化为模块级副作用、配置无 schema |
| 安全防护 | 不足 | AUD-01～AUD-07 所列：TLS 关闭、明文凭据、误报逻辑、线程失控、代理绕过、配置校验缺口、临时文件竞态 |

## 8. 修复优先级建议

### P0（应立即处理）

1. **恢复 TLS 校验**：默认 `verify=True`，支持 `--insecure`/配置 CA 路径；删除 `pocs/cve_2024_50379.py:18` 的全局 SSL 上下文覆盖。
2. **重写四处成功判定**：
   - 弱口令：`allow_redirects=False` + Manager 页面特征 + `JSESSIONID`；
   - CVE-2017-12615 / CVE-2024-50379：随机唯一标记写入 payload/文件名，GET 200 且正文含标记才成功；
   - Webshell 部署：执行 token 挑战响应，不能只看 200。
3. **统一并发与代理客户端**：全局共享线程池与 `Session`，禁止嵌套 `ThreadPoolExecutor`；总量上限、速率限制可配置；`proxies/verify/timeout` 通过客户端工厂透传到所有请求（含 `pocs`）。
4. **清理敏感输出**：日志与 `success.txt` 不写明文密码；README 移除默认 Webshell 口令/密钥说明；结果文件权限收紧。

### P1（近期处理）

5. **补齐配置 schema 校验与异常隔离**：校验 `cnvd_2020_10487`、嵌套重试字段、数值范围（防除零）；`future.result()` 外层 try/except，单 URL 失败不影响全量。
6. **安全临时文件**：`tempfile.TemporaryDirectory` + `0o600`/`O_EXCL`，`finally` 同时清理 WAR 与 JSP，避免 CWD 写载荷。
7. **修 AJP 编解码**：字节长度、无符号长度、尾 NUL、POST、`assert` 替换为异常；清理死代码与重复常量。

### P2（持续改进）

8. 拆分 `TomcatScan.py`（config/scan/deploy/cli 模块），补齐类型注解与返回类型，统一命名（`get_random_user_agent`、模块文件名）；
9. 增加 `tests/`：将本次本地模拟用例固化为 pytest（302 登录页、全 200 GET、PUT 201+GET 200、空载荷、配置缺失、除零、AJP 编解码往返）；
10. 修复 `config.yaml:7` 字面量 `\n`、更新 README 不实描述与目录树；
11. 若公开仓库：清理 Git 历史中的 `60.188.5.136` 与 `data/shell.jsp` 对象（`git filter-repo`/BFG）。

## 9. 审计验证记录

所有动态验证均在本地 `127.0.0.1` 临时 HTTP 服务上完成，未向任何外部目标发送请求：

1. `compileall` 编译通过，9 个模块导入正常（前序回归）。
2. 弱口令 302→200 重定向：错误口令被判成功（AUD-02）。
3. 任意 GET 返回 200：CVE-2024-50379 误判成功并返回随机 `.Jsp` 地址（AUD-02）。
4. PUT 201 + GET 200 返回 `error page`：CVE-2017-12615 误判 RCE 成功（AUD-02）。
5. 缺少 `cnvd_2020_10487` 仍通过 `validate_config`；`combination_per_thread=0` 触发 `ZeroDivisionError`（AUD-06）。
6. `pack_string("中文")` 长度头 2 与实际 6 字节不一致；`unpack_string(40000)` 抛 `struct.error`（AUD-08）。
7. 模拟 `ZipFile.write` 失败：`generate_war` 返回 `(None, None, None)` 且残留 `.war` 文件（AUD-07）。
8. Git 历史检索命中 `5fbd92c`/`1329cd4` 中的代理 IP 与 `7565fc4`/`0613d38` 中的 `data/shell.jsp`（AUD-09）。

> 限制说明：本次为离线白盒审计，未在真实 Tomcat 目标上执行利用；AUD-02 的误报在本地模拟服务上稳定复现，具体目标上的实际表现取决于目标响应内容。评级为静态与本地模拟综合判断。
