# TomcatVulnToolkit 配置与命令行说明

> 本文档说明 `config.yaml` 各配置项、命令行参数、校验规则，以及当前代码中的配置相关注意事项。配置默认路径为项目根目录 `config.yaml`，可通过 `-c/--config` 指定其他文件。

## 目录

1. [配置加载与校验](#1-配置加载与校验)
2. [配置项详解](#2-配置项详解)
3. [线程池计算规则](#3-线程池计算规则)
4. [代理行为说明](#4-代理行为说明)
5. [命令行参数](#5-命令行参数)
6. [配置注意事项与已知问题](#6-配置注意事项与已知问题)
7. [常用配置示例](#7-常用配置示例)

---

## 1. 配置加载与校验

- 加载：`TomcatScan.load_config(config_file)` → `yaml.safe_load`，只支持 UTF-8 编码；
- 加载失败（`OSError` / `yaml.YAMLError`）时输出错误日志并退出；
- 校验：`validate_config(config)`（`TomcatScan.py:405-439`）检查：
  1. 配置必须是 `dict`；
  2. 必须存在 `files`、`retry`、`thread_pool` 三个顶层段，且均为 `dict`；
  3. 三个段必须分别包含以下字段名：
     - `files`：`url_file`、`user_file`、`passwd_file`、`output_file`、`shell_file_content`
     - `retry`：`check_weak_password`、`deploy_godzilla_war`
     - `thread_pool`：`max_workers_limit`、`min_workers`、`combination_per_thread`
  4. `get_shell_content(config)` 非空（`files.shell_file_content` 为空或缺失时输出错误日志并返回 `False`）。

> 当前校验未覆盖：`cnvd_2020_10487` 整段、`retry.*` 内部字段（`max_retries`/`retry_delay`）、`CVE-2024-50379` 字段、数值类型与范围（如 `combination_per_thread` 必须 ≥1）。相关风险见 [code_audit_report.md](code_audit_report.md) AUD-06。

---

## 2. 配置项详解

### 2.1 `thread_pool`（线程池配置）

| 字段 | 当前值 | 说明 | 代码位置 |
|---|---|---|---|
| `max_workers_limit` | `500` | 线程池计算上限 | `TomcatScan.py:673` |
| `min_workers` | `100` | 线程池下限 | `TomcatScan.py:674` |
| `combination_per_thread` | `40` | 每多少个账号密码组合分配一个线程 | `TomcatScan.py:675` |

说明：`combination_per_thread` 在 `main()` 中使用 `.get(..., 200)` 兜底为 200；`validate_config` 只检查字段存在。

### 2.2 `retry`（重试配置）

| 字段 | 当前值 | 说明 | 代码位置 |
|---|---|---|---|
| `check_weak_password.max_retries` | `5` | URL 无法访问时的最大重试次数 | `TomcatScan.py:574` |
| `check_weak_password.retry_delay` | `5` | 每次重试前的等待秒数 | `TomcatScan.py:575` |
| `deploy_godzilla_war.max_retries` | `10` | WAR 上传的最大重试次数 | `TomcatScan.py:350` |
| `deploy_godzilla_war.retry_delay` | `5` | 上传重试前等待秒数 | `TomcatScan.py:351` |

### 2.3 `cnvd_2020_10487`（AJP 文件包含检测）

| 字段 | 当前值 | 说明 | 代码位置 |
|---|---|---|---|
| `port` | `8009` | 目标 AJP 端口 | `TomcatScan.py:505` |
| `file_path` | `"WEB-INF/web.xml"` | 通过 AJP include 属性尝试读取的文件路径 | `TomcatScan.py:506,515` |
| `lfi_check` | `"Welcome to Tomcat"` | 响应正文包含该特征串即判定读取成功 | `TomcatScan.py:507,523` |

说明：该段未纳入 `validate_config` 必填校验；缺失时 AJP 检测分支会捕获异常并输出失败日志，不影响后续检测。

### 2.4 `CVE-2024-50379`（条件竞争检测）

| 字段 | 当前值 | 说明 | 代码位置 |
|---|---|---|---|
| `enabled` | `true` | 是否启用 CVE-2024-50379 检测，`false` 时直接跳过 | `pocs/cve_2024_50379.py:139-142` |
| `port` | `8080` | 输入 URL 未显式带端口时使用的默认端口 | `pocs/cve_2024_50379.py:70-74` |

不可通过配置调整的模块常量（`pocs/cve_2024_50379.py:27-30`）：

| 常量 | 值 | 含义 |
|---|---|---|
| `UPLOAD_NAME_COUNT` | `2` | 每轮竞争使用的随机 `.Jsp` 文件名数量 |
| `RACE_ROUNDS` | `100` | 每个协议基地址的竞争轮数 |
| `MAX_WORKERS` | `64` | 内层并发线程上限 |
| `REQUEST_TIMEOUT` | `3` | 单次 PUT/GET 请求超时（秒） |

### 2.5 `files`（文件路径与 Shell 载荷）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `url_file` | `"data/urls.txt"` | 目标 URL 列表文件，`load_file()` 以 `utf-8-sig` 读取，跳过空行与 `#` 注释行 |
| `user_file` | `"data/user.txt"` | 弱口令用户名字典 |
| `passwd_file` | `"data/passwd.txt"` | 弱口令密码字典 |
| `output_file` | `"success.txt"` | 成功结果追加写入路径（由 `_OUTPUT_LOCK` 保证线程安全） |
| `shell_file_content` | 内嵌 JSP 载荷（56781 字符） | 统一由 `common.get_shell_content()` 读取并做非空校验；缺失或为空会导致配置校验失败并跳过相关上传 |

说明：载荷以单行形式内嵌在 `config.yaml` 中（文件约 58 KB），不读取任何外部 `shell.jsp` 文件。修改载荷时注意保持 YAML 合法（缩进、引号与特殊字符），建议先在本地靶场验证。

### 2.6 `proxies`（代理配置，默认注释）

```yaml
# 代理配置（按需取消注释并替换为本地或自建代理地址，避免把第三方代理写死在仓库中）
# proxies:
#   http: http://127.0.0.1:8080
#   https: http://127.0.0.1:8080
```

仓库默认不启用任何第三方代理地址。若需使用代理，请按第 6.1 节修正 `config.yaml` 注释格式后填写，并通过 `--proxy` 启用。

---

## 3. 线程池计算规则

`TomcatScan.adjust_thread_pool_size(combination_count, max_workers_limit, min_workers, combination_per_thread)`（`TomcatScan.py:379-402`）：

```
combination_count = len(urls) × len(usernames) × len(passwords)
if combination_count <= 0:
    workers = min_workers
else:
    workers = max(ceil(combination_count / combination_per_thread), min_workers)
    workers = min(workers, max_workers_limit)
```

`main()` 中在提交任务前还会额外约束（`TomcatScan.py:683`）：

```python
workers = max(1, min(workers, len(urls)))
```

因此外层并发数不会超过 URL 数量；单 URL 时并发为 1。每个 URL 任务内部调用 CVE-2024-50379 时还会创建 `MAX_WORKERS=64` 的内层线程池，多 URL 并发时线程总数会叠加，需控制 URL 规模。

---

## 4. 代理行为说明

代理选择逻辑 `resolve_proxy()`（`TomcatScan.py:598-634`）：

1. 传 `--proxy` → 使用 `config.yaml` 中启用的 `proxies`；若配置为空则报错并退出；
2. 传 `--no-proxy` → 不使用代理；
3. 都未传时：若 `sys.stdin.isatty()` 为真，交互询问 `是否使用代理？(Y/N)`；否则（非交互环境）默认不使用代理。

当前代理**仅作用于弱口令检测的登录请求**（`TomcatScan.py:333-334`）。以下请求未传入 `proxies`，仍会直连目标：

- `get_jsessionid_and_csrf_nonce`（`TomcatScan.py:179`）
- `deploy_godzilla_war` 的上传与 shell 访问（`TomcatScan.py:260,266`）
- `check_cve_2017_12615_and_cnvd_2020_10487` 的 PUT/GET（`TomcatScan.py:481,484`）
- `pocs/cve_2024_50379.py` 的 PUT/GET（`pocs/cve_2024_50379.py:98,106`）

> 如需完整代理覆盖，需改造统一 HTTP 客户端；详见 [code_audit_report.md](code_audit_report.md) AUD-04。

---

## 5. 命令行参数

`TomcatScan.parse_args()` 支持：

| 参数 | 说明 |
|---|---|
| `-c`, `--config` | 配置文件路径，默认 `config.yaml` |
| `--proxy` | 使用配置文件中的代理（与 `--no-proxy` 互斥） |
| `--no-proxy` | 禁用代理（与 `--proxy` 互斥） |

查看帮助：

```bash
python TomcatScan.py --help
```

---

## 6. 配置注意事项与已知问题

### 6.1 `config.yaml` 第 7 行注释格式损坏

当前文件第 6～8 行为：

```yaml
# 代理配置（按需取消注释并替换为本地或自建代理地址，避免把第三方代理写死在仓库中）
# proxies:/n#   http: http://127.0.0.1:8080
#   https: http://127.0.0.1:8080
```

其中 `/n` 是字面量字符而不是换行，`proxies:` 与 `http:` 被合并在同一行。直接取消注释会得到非法 YAML 或错误结构，导致 `load_config` 解析失败。正确写法见第 7.1 节。该问题已记录在 [code_audit_report.md](code_audit_report.md) AUD-10，当前尚未修改。

### 6.2 数值范围未校验

- `combination_per_thread: 0` 能通过 `validate_config`，但会在 `adjust_thread_pool_size` 触发 `ZeroDivisionError`；
- `max_workers_limit` / `min_workers` 未限制下限与类型；
- 修改时请确保 `combination_per_thread >= 1`、`min_workers >= 1`、`max_workers_limit >= min_workers`。

### 6.3 嵌套字段缺失

`validate_config` 只检查 `retry` 下的两个段名存在，不检查其内部的 `max_retries`/`retry_delay`，也不检查 `cnvd_2020_10487`。缺少 `retry` 内部键时，会在任务线程读取参数时抛 `KeyError`，并由 `main()` 中未捕获的 `future.result()` 传播导致整个扫描中断；缺少 `cnvd_2020_10487` 时 AJP 分支会捕获异常并记录失败日志。建议保持默认结构，勿删字段。

### 6.4 并发规模

`max_workers_limit: 500` 配合单 URL 内层 64 线程，如果有大量 URL 会明显放大线程数；同时 CVE-2024-50379 每轮会对每个协议基地址发送 PUT/GET 请求（2 文件名 × 2 方法 × 100 轮；`_build_base_urls` 对普通 http/https URL 通常生成一个基地址）。在资源有限的机器上建议减少 URL 数量或调低 `max_workers_limit`，且只对授权目标使用。

### 6.5 载荷与结果文件安全

- `shell_file_content` 为完整 JSP 载荷，仓库请保持私有，避免公开分发；
- `success.txt` 与终端日志包含明文账号密码（`TomcatScan.py:271,338-341,357`），共享或提交前请脱敏。

---

## 7. 常用配置示例

### 7.1 正确启用代理

将 `config.yaml` 第 6～8 行改为：

```yaml
# 代理配置（按需取消注释并替换为本地或自建代理地址）
proxies:
  http: http://127.0.0.1:8080
  https: http://127.0.0.1:8080
```

然后运行：

```bash
python TomcatScan.py --proxy
```

### 7.2 关闭 CVE-2024-50379 检测

```yaml
CVE-2024-50379:
  enabled: false
  port: 8080
```

### 7.3 调整 AJP 检测目标与特征

```yaml
cnvd_2020_10487:
  port: 8009
  file_path: "WEB-INF/web.xml"
  lfi_check: "Welcome to Tomcat"
```

### 7.4 调整重试与线程池

```yaml
thread_pool:
  max_workers_limit: 200
  min_workers: 20
  combination_per_thread: 40
retry:
  check_weak_password:
    max_retries: 3
    retry_delay: 3
  deploy_godzilla_war:
    max_retries: 5
    retry_delay: 3
```
