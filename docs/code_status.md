# 当前代码状态分析与修复记录

- 更新时间：2026-12-20
- 决策记录：2026-12-20 用户确认第 8 节 7 项均**维持现状、暂不处理**
- 扫描对象：仓库全部源码（`TomcatScan.py`、`common/`、`model/`、`pocs/`、`tests/`）
- 验证方式：静态阅读 + `compileall` + 27 个本地单元测试（`unittest`，仅访问 `127.0.0.1` 本地回环服务）
- 关联文档：[code_audit_report.md](code_audit_report.md)（修复前审计快照，AUD-01 ~ AUD-10）、[shell_payload_audit.md](shell_payload_audit.md)（历史记录）、[usage.md](usage.md)、[configuration.md](configuration.md)

## 1. 项目概览

| 项目          | 状态                                                                                                                       |
|---------------|----------------------------------------------------------------------------------------------------------------------------|
| 入口          | `TomcatScan.py`（438 行，`main()` 负责编排；配置/CLI/工具已拆分至 `common/scan_utils.py`）                                 |
| 检测/利用能力 | CVE-2017-12615、CVE-2020-1938 / CNVD-2020-10487（AJP 文件包含）、CVE-2024-50379、Tomcat Manager 弱口令 + WAR 部署 Webshell |
| 运行环境      | Python 3.8+（当前验证环境 Python 3.13）；依赖按 `requirements.txt` 锁定版本                                                |
| 自动化测试    | `tests/test_ajp.py`（9 个用例）、`tests/test_scanner.py`（18 个用例），共 27 个，全部通过                                  |
| 工作区状态    | 干净                                                                                                                       |

## 2. 模块清单与状态

| 文件                                         |                            行数 | 职责                                                                                     | 引用状态                                                |
|----------------------------------------------|--------------------------------:|------------------------------------------------------------------------------------------|---------------------------------------------------------|
| `TomcatScan.py`                              |                             438 | 主流程：检测编排、弱口令、WAR 部署、CVE-2017-12615、`main()`                             | 入口                                                    |
| `common/common.py`                           |                             104 | `pack_string` / `unpack_string` / `unpack`、`get_random_user_agent`、`get_shell_content` | 被多处引用                                              |
| `common/http_client.py`                      |                             115 | 统一 `HttpClient`：TLS 校验、代理、超时、线程本地 Session                                | 被 `TomcatScan.py` 与 `pocs` 引用                       |
| `common/scan_utils.py`                       |                             371 | 配置加载/校验、CLI、URL 过滤、结果写入、日志脱敏、随机名与探针构造                       | 被 `TomcatScan.py`、`common/war.py`、`pocs` 引用        |
| `common/war.py`                              |                             104 | 受限临时目录 WAR 打包（Shell + 验证探针）与清理                                          | 被 `TomcatScan.py` 引用                                 |
| `model/ajp_forward_request.py`               |                             192 | AJP Forward 请求序列化/解析/收发、常量定义                                               | 被 `model/Tomcat/` 引用                                 |
| `model/ajp_response.py`                      |                              92 | AJP 响应解析（头、body chunk、结束响应）                                                 | 被 `ajp_forward_request.py`、`ajp_body_request.py` 引用 |
| `model/ajp_body_request.py`                  |                              65 | AJP Body 请求分片序列化与收发                                                            | **未被任何模块引用（已确认保留，维持现状）**            |
| `model/not_found_exception.py`               |                              10 | 自定义 `NotFoundException`                                                               | **未被任何模块引用（已确认保留，维持现状）**            |
| `model/Tomcat/Tomcat.py`                     |                             104 | AJP socket 连接（超时/关闭）与 `perform_request`                                         | 被 `TomcatScan.py` 引用                                 |
| `model/Tomcat/constants.py`                  |                              67 | AJP Forward 请求模板（常量复用 `ajp_forward_request`）                                   | 被 `model/Tomcat/Tomcat.py` 引用                        |
| `pocs/cve_2024_50379.py`                     |                             226 | CVE-2024-50379 条件竞争检测（探针标记验证、共享线程池）                                  | 被 `TomcatScan.py` 引用                                 |
| `tests/test_ajp.py`、`tests/test_scanner.py` |                       105 + 480 | 单元测试                                                                                 | 测试                                                    |
| `config.yaml`                                | 44 行（含单行 56,781 字符载荷） | 全局配置与内嵌 Shell 载荷                                                                | 运行必需                                                |

## 3. 运行链路

```
main(argv)
 ├─ configure_logging()                  # 仅入口初始化日志
 ├─ parse_args(argv)                     # -c/--config、--proxy、--no-proxy、--insecure
 ├─ load_config(config_file)             # yaml.safe_load
 ├─ validate_config(config)              # 全量 schema：字段、类型、数值范围、载荷非空
 ├─ resolve_proxy(args, config)          # --proxy > --no-proxy > 交互询问 / 非交互默认不用
 ├─ load_file × 3 + filter_valid_urls    # 跳过空行/注释，过滤非法 URL 并补全协议
 ├─ HttpClient.from_config(...)          # TLS(verify/ca_bundle)、proxies、timeout
 ├─ adjust_thread_pool_size(...)         # 组合数 = urls × users × passwords，按 URL 数封顶
 ├─ ThreadPoolExecutor(min(workers, len(urls)))     # 外层 URL 任务池
 ├─ ThreadPoolExecutor(CVE-2024-50379.workers)      # 全局共享竞争请求池（≤64）
 └─ detect_and_check(url, ...)           [各阶段异常隔离]
      ├─ check_cve_2017_12615_and_cnvd_2020_10487(url, config, client)
      │    ├─ CVE-2017-12615：随机探针 JSP PUT（3 种绕过）→ GET 200 且回显随机 token → 同方式上传 Shell
      │    └─ AJP：Tomcat(host, port, timeout=5) → include 属性读文件 → 匹配 lfi_check
      ├─ check_cve_2024_50379(url, config, client, race_executor)
      │    └─ 探针 JSP PUT/GET 并发竞争 → GET 200 且正文回显 token 才判成功
      └─ check_weak_password(..., client)
           ├─ GET /manager/html（allow_redirects=False）→ 200 + JSESSIONID + Manager 页面特征
           └─ generate_war(config)（临时目录 + 探针）→ deploy_godzilla_war(...) → GET 探针回显 token
```

关键依赖关系：

- `TomcatScan.py` → `common.common`、`common.http_client`、`common.scan_utils`、`common.war`、`model.Tomcat.Tomcat`、`pocs.cve_2024_50379`
- `pocs/cve_2024_50379.py` → `common.common`、`common.http_client`、`common.scan_utils`
- `model/ajp_forward_request.py` → `common.common`、`model.ajp_response`
- `model/Tomcat/Tomcat.py` → `model.Tomcat.constants`、`model.ajp_forward_request`
- `model/Tomcat/constants.py` → `model.ajp_forward_request`
- `model/ajp_body_request.py`、`model/not_found_exception.py` 仍无外部引用

## 4. 各检测能力当前行为

| 功能                            | 入口                                                                                         | 关键行为                                                                                              | 判定条件（当前实现）                                                               | 可配置性                                                                      |
|---------------------------------|----------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| CVE-2017-12615                  | `TomcatScan.check_cve_2017_12615_and_cnvd_2020_10487`                                        | 随机 8 位 hex 探针与 Shell 文件名；PUT `/x.jsp/`、`/x.jsp%20`、`/x.jsp::$DATA`                        | PUT `201/204` 且 GET `200` 且正文包含随机 `wbtok-*` 标记；确认后用同方式上传 Shell | 仅载荷来自配置                                                                |
| CVE-2020-1938 / CNVD-2020-10487 | 同上 AJP 分支                                                                                | `Tomcat(host, port, timeout=5)`；3 个 `req_attribute` 读取 `WEB-INF/web.xml`                          | 响应正文包含 `lfi_check`                                                           | `cnvd_2020_10487.port/file_path/lfi_check`                                    |
| CVE-2024-50379                  | `pocs.cve_2024_50379.check_cve_2024_50379`                                                   | 全局共享线程池（默认 16，≤64）、可配置轮数/超时/轮间延迟、每轮 2 个随机 `.Jsp`、探针 JSP 并发 PUT/GET | GET 返回 `200` 且正文包含随机 `wbtok-*` 标记（失败返回探针地址）                   | `enabled`、`port`、`workers`、`race_rounds`、`request_timeout`、`round_delay` |
| 弱口令检测                      | `TomcatScan.check_weak_password`                                                             | 用户名×密码串行；Basic Auth GET `/manager/html`；`allow_redirects=False`；单凭据异常重试              | `200` + `JSESSIONID` Cookie + Manager 页面特征                                     | `files.user_file/passwd_file`、`retry.check_weak_password`                    |
| WAR 部署 getshell               | `common.war.generate_war`、`TomcatScan.get_jsessionid_and_csrf_nonce`、`deploy_godzilla_war` | 临时目录内生成含 Shell + 探针的 WAR；提取 `JSESSIONID`/`CSRF_NONCE`/上传字段；POST 上传后 GET 探针    | 探针返回 `200` 且正文包含 `wbtok-{context}`；失败不写成功记录                      | `files.shell_file_content`、`retry.deploy_godzilla_war`                       |
| 结果输出                        | `common.scan_utils.append_output`                                                            | 互斥追加写入；新建文件 `0600`                                                                         | —                                                                                  | `files.output_file`                                                           |
| 日志                            | `common.scan_utils.configure_logging`                                                        | 仅入口初始化；日志密码脱敏为 `***`                                                                    | —                                                                                  | —                                                                             |

随机文件名/地址输出节点：`common/war.py`（WAR/JSP/探针名）、`TomcatScan.deploy_godzilla_war`（WAR、Shell 与探针地址）、`TomcatScan.check_cve_2017_12615_and_cnvd_2020_10487`（探针与 Shell 地址）、`pocs/cve_2024_50379._race_rounds`（每轮上传名与目标地址）。

## 5. 已具备的质量措施（正面项）

| 项目                                                                                                    | 位置                                                                                                  |
|---------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| 默认开启 TLS 证书校验，支持 `http.ca_bundle` 与 `--insecure`，无全局 SSL 副作用                         | `common/http_client.py`、`common/scan_utils.py`                                                       |
| 统一 HTTP 客户端与线程本地 Session，代理/TLS/超时覆盖所有 HTTP 请求                                     | `common/http_client.py`                                                                               |
| 四处成功判定改为 Manager 页面特征 + 随机探针回显标记                                                    | `TomcatScan.py`、`common/war.py`、`pocs/cve_2024_50379.py`                                            |
| 全量配置 schema 校验（含嵌套字段、类型、范围）                                                          | `common/scan_utils.py:validate_config`                                                                |
| 单检测阶段与单 URL 任务异常隔离                                                                         | `TomcatScan.detect_and_check`、`TomcatScan.main`                                                      |
| 临时 WAR 使用 `tempfile` + `O_EXCL` + `0600`，成功/异常均清理                                           | `common/war.py`                                                                                       |
| 全局共享竞争请求线程池，轮数/并发/超时/延迟可配置                                                       | `pocs/cve_2024_50379.py`、`TomcatScan.main`                                                           |
| AJP 编解码修复：UTF-8 字节长度、无符号长度、null 字符串、body chunk 尾 NUL、POST 显式异常、未知方法校验 | `common/common.py`、`model/ajp_response.py`、`model/ajp_forward_request.py`、`model/Tomcat/Tomcat.py` |
| 日志脱敏；结果文件 `0600` 权限                                                                          | `common/scan_utils.py`                                                                                |
| 随机名使用 `secrets` 生成 8 位十六进制并即时打印                                                        | `common/scan_utils.py`、`common/war.py`、`pocs/cve_2024_50379.py`                                     |
| 自动化测试 27 个                                                                                        | `tests/`                                                                                              |

## 6. 遗留问题修复状态

| ID     | 级别 | 摘要                                               | 状态                                       | 修复内容 / 说明                                                                                                                                                                                                                                                                                                                                                                                                                                  |
|--------|------|----------------------------------------------------|--------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| AUD-01 | 高   | HTTPS 证书校验全局关闭                             | **已修复**                                 | 删除全局 SSL 上下文覆盖与全部 `verify=False`；`HttpClient` 默认校验，新增 `http.verify_tls/ca_bundle/timeout` 与 `--insecure`                                                                                                                                                                                                                                                                                                                    |
| AUD-02 | 高   | 仅凭 HTTP 状态码判定成功                           | **已修复**                                 | 弱口令禁止重定向 + `JSESSIONID` + Manager 特征；CVE-2017 / CVE-2024 / WAR 部署均使用随机 token 探针回显验证；WAR 内内置探针 JSP；本地模拟误报用例全部被拒绝                                                                                                                                                                                                                                                                                      |
| AUD-03 | 高   | 嵌套线程池线程失控、参数写死                       | **已修复**                                 | CVE-2024 使用全局共享请求池（由 `main` 创建并传入），`workers`（≤64）/`race_rounds`/`request_timeout`/`round_delay` 入配置；`TomcatScan` 不再为每个 URL 创建内层池                                                                                                                                                                                                                                                                               |
| AUD-04 | 中   | 代理仅覆盖弱口令登录                               | **已修复**                                 | 所有 HTTP 请求统一经 `HttpClient`，代理全量生效；AJP 原始 socket 不走 HTTP 代理（已在文档标注）                                                                                                                                                                                                                                                                                                                                                  |
| AUD-05 | 中   | 明文凭据入日志与成功文件；README 公开默认口令/密钥 | **代码部分已修复；文档部分已确认维持现状** | 日志密码已脱敏为 `***`；`success.txt` 保留完整凭据用于后续利用但以 `0600` 权限创建；`README` 作者语第 6 条按此前要求保持内容不变，默认口令/密钥经确认保留（见第 8 节）                                                                                                                                                                                                                                                                           |
| AUD-06 | 中   | 配置校验缺口与任务异常传播                         | **已修复**                                 | `validate_config` 覆盖全部 section/嵌套字段/类型/范围；`combination_per_thread<=0` 被拦截且 `adjust_thread_pool_size` 显式抛 `ValueError`；`detect_and_check` 各阶段与 `main` `future.result()` 均捕获异常；URL 经 `filter_valid_urls` 过滤                                                                                                                                                                                                      |
| AUD-07 | 中   | 临时文件位于 CWD、ZIP 失败残留 WAR                 | **已修复**                                 | `tempfile.mkdtemp`（`tomcatscan_*`）+ `O_EXCL` + `0600`；`finally`/异常分支清理临时 JSP、WAR 与临时目录；ZIP 失败无残留（测试覆盖）                                                                                                                                                                                                                                                                                                              |
| AUD-08 | 低   | AJP 编解码缺陷与未完成实现                         | **已修复**                                 | `pack_string` 按 UTF-8 字节数、`unpack_string` 无符号 + `0xFFFF` null；body chunk 只读声明长度并消费尾 NUL；POST 显式 `NotImplementedError`；`assert` 替换为异常；未知方法抛 `ValueError`                                                                                                                                                                                                                                                        |
| AUD-09 | 低   | Git 历史残留代理 IP 与 `data/shell.jsp` 对象       | **未处理（已确认维持现状）**               | 历史重写不可逆，经用户确认暂不清理；如日后需清理，命令与影响见第 8 节第 7 条                                                                                                                                                                                                                                                                                                                                                                     |
| AUD-10 | 低   | 工程规范问题                                       | **大部分已修复**                           | `config.yaml` 代理 `/n` 字面量已修正；`TomcatScan.py` 438 行（拆分 `common/scan_utils.py`、`common/war.py`、`common/http_client.py`）；`constants.py` 重复常量已合并；`get_random_user_agent` 改名、`import random` 与 `Tomcat.py` 的 `print` 已移除；`logging.basicConfig` 不再在 import 时执行；新增 27 个测试。**剩余（经确认均维持现状）**：死代码文件保留未删除、`model/Tomcat/Tomcat.py` 保持 PascalCase 命名、类型标注仅覆盖新增/修改函数 |

### 6.1 历史补充观察的处理

- 恒真分支 `if not base_url.endswith('/manager/html')` 已删除，`clean_url()` 后直接拼接 `/manager/html`；
- 动态线程池仍按组合总数计算并按 URL 数量封顶，说明文档已同步；
- 随机名保持 8 位十六进制（32 bit 空间）；审计曾建议提高到 16 位（64 bit），已确认维持 8 位不改；
- `_build_base_urls()` 行为未变（无协议补 `http://`，未带端口使用配置端口）。

## 7. 配置与文档状态

### 7.1 配置

- 顶层键：`thread_pool`、`http`、`retry`、`cnvd_2020_10487`、`CVE-2024-50379`、`files`（`proxies` 注释示例）；
- `files` 键：`url_file`、`user_file`、`passwd_file`、`output_file`、`shell_file_content`；
- 内嵌载荷长度 56,781 字符，与原配置逐字符一致，无任何外部 `shell.jsp` 或 `shell_file` 引用；
- `CVE-2024-50379` 新增 `workers: 16`、`race_rounds: 100`、`request_timeout: 3`、`round_delay: 0.0`；
- `http` 新增 `verify_tls: true`、`ca_bundle: ""`、`timeout: 10`；
- 代理示例已修正为合法多行注释。

### 7.2 文档

| 文档                          | 状态                                                                                                 |
|-------------------------------|------------------------------------------------------------------------------------------------------|
| `README.md`                   | 已同步修复后的特性、快速开始、项目结构、功能概览、配置说明、FAQ 与安全提示；作者语 10 条内容保持不变 |
| `docs/usage.md`               | 已同步探针验证、重定向校验、代理/TLS、临时目录、并发参数、日志与结果文件行为                         |
| `docs/configuration.md`       | 已同步 `http`、`CVE-2024-50379` 新字段、完整校验规则、代理/TLS 行为与示例                            |
| `docs/code_status.md`         | 本文件（当前状态与修复记录）                                                                         |
| `docs/code_audit_report.md`   | 保留为修复前审计快照，行号与问题描述对应修复前代码                                                   |
| `docs/shell_payload_audit.md` | 保留为历史排查记录                                                                                   |

## 8. 已确认维持现状的事项（2026-12-20 确认暂不处理）

> 以下 7 项均已与用户确认：**全部保持现状、暂不修改**。本节保留问题说明与可选方案，供日后重新评估时参考。

1. **README 作者语第 6 条默认 Webshell 口令/密钥**：维持原样（保留 `pass`/`xc`）。作者语内容按此前要求不改；如日后需要处理，可删除或迁移到受控内部文档。
2. **死代码文件**：`model/ajp_body_request.py`、`model/not_found_exception.py` 保留、不删除（此前已按要求改为 snake_case 文件名，当前无任何引用）。
3. **`model/Tomcat/Tomcat.py` 的 PascalCase 命名**：维持现状、不改名，避免包/目录与导入路径变更。
4. **随机文件名长度**：保持 8 位十六进制（32 bit 空间），不调整为 16 位（64 bit）。
5. **`success.txt` 明文凭据**：保持现状。结果文件仍记录 `username:password`（权限 `0600`）以供后续利用，仅终端日志脱敏；共享输出文件前请自行脱敏。
6. **CVE-2024-50379 返回地址语义**：维持探针验证语义。命中返回已验证可执行探针 JSP 的地址（随机 `.Jsp`），不自动再竞争上传 Godzilla Shell。
7. **Git 历史清理（AUD-09）**：暂不清理，历史提交 `5fbd92c`/`1329cd4`（第三方代理 IP）与 `7565fc4`/`0613d38`（已删除的 `data/shell.jsp`）保持原样。如日后决定公开仓库或被要求清理，可按以下步骤重写历史（不可逆，先做镜像备份，确认无协作者/镜像后再推送）：
   ```bash
   git clone --mirror <repo> repo-backup.git
   git filter-repo --replace-text <(printf '60.188.5.136==>0.0.0.0\n')
   git filter-repo --path data/shell.jsp --invert-paths
   git push --force --mirror
   ```

## 9. 本轮验证记录

| 验证项                                                                    | 结果                                                                                                                                      |
|---------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| `python -m compileall`（全部源码）                                        | 通过                                                                                                                                      |
| `python -m unittest discover -s tests -v`                                 | **27 个用例全部通过**                                                                                                                     |
| 弱口令 302→200 登录页                                                     | 被拒绝，`check_weak_password` 返回 `(url, None, None)`，不写结果文件                                                                      |
| 弱口令正确凭据 + Manager 页面特征                                         | 命中，日志仅含 `admin:***`，`success.txt` 含完整凭据与 Webshell 记录                                                                      |
| WAR 部署探针回显 / 探针不回显                                             | 分别返回 `True` / `False`；失败不写成功记录；临时目录均被清理                                                                             |
| CVE-2017-12615 任意 200 无标记                                            | 被拒绝（3 次探针 PUT 均未确认）；带标记探针命中后成功上传 Shell                                                                           |
| CVE-2024-50379 普通 200 / 探针回显                                        | 普通 200 不命中；探针回显命中并返回随机 `.Jsp` 地址；共享线程池正常                                                                       |
| ZIP 写入失败                                                              | 返回 `(None, None, None)`，无临时目录残留                                                                                                 |
| 配置校验（缺 `cnvd`、缺 `max_retries`、除零、越界、类型错误、空 proxies） | 全部被拒绝；`adjust_thread_pool_size` 对非法参数抛 `ValueError`                                                                           |
| 阶段异常 / 任务异常隔离                                                   | 各阶段异常均记录日志并继续；`main` 捕获单 URL 任务异常不中断                                                                              |
| TLS / 代理配置                                                            | 默认 `verify=True`；`--insecure`、`ca_bundle`、`verify_tls=false`、显式代理均生效；导入 `pocs` 不修改 `ssl._create_default_https_context` |
| AJP 单元测试                                                              | UTF-8 长度、null 字符串、40000 字节长串、body chunk 去 NUL、POST 抛错、异常响应包抛错、Basic 认证头、未知方法抛错全部通过                 |
| 工作区状态                                                                | `git status` 干净（测试临时文件/缓存已清理）                                                                                              |

> 所有动态验证仅在 `127.0.0.1` 临时 HTTP 服务完成，未对任何外部目标发起请求。

## 10. 后续建议

1. 第 8 节 7 项已确认维持现状，本轮修复与文档同步到此收尾，无遗留代码动作；如日后改变决定，按对应条目单独处理即可；
2. 如需更完整类型检查，可引入 `ruff`/`mypy` 并逐步补全类型标注（新模块已带类型注解）；
3. 若计划公开仓库，发布前需先执行第 8 节第 7 条的 Git 历史清理（当前历史仍保留代理 IP 与 `data/shell.jsp` 对象），并在新仓库中确认不含任何代理 IP、载荷副本与默认口令。
