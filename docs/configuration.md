# TomcatVulnToolkit 配置与命令行说明

> 本文档说明 `config.yaml` 各配置项、命令行参数、校验规则及行为说明。配置默认路径为项目根目录 `config.yaml`，可通过 `-c/--config` 指定其他文件。

## 目录

1. [配置加载与校验](#1-配置加载与校验)
2. [配置项详解](#2-配置项详解)
3. [线程池计算规则与并发模型](#3-线程池计算规则与并发模型)
4. [代理与 TLS 行为说明](#4-代理与-tls-行为说明)
5. [命令行参数](#5-命令行参数)
6. [配置注意事项](#6-配置注意事项)
7. [常用配置示例](#7-常用配置示例)

---

## 1. 配置加载与校验

- 加载：`common.scan_utils.load_config()` → `yaml.safe_load`，只支持 UTF-8 编码；
- 加载失败（`OSError` / `yaml.YAMLError`）时输出错误日志并退出；
- 校验：`common.scan_utils.validate_config()` 在启动前完成，任一项不通过即记录错误日志并返回 `False`：
  1. 配置必须是 `dict`；
  2. 必填顶层段均为 `dict`，且包含必填字段：

     | 配置段 | 必填字段 |
     |---|---|
     | `files` | `url_file`、`user_file`、`passwd_file`、`output_file`、`shell_file_content` |
     | `retry` | `check_weak_password`、`deploy_godzilla_war` |
     | `thread_pool` | `max_workers_limit`、`min_workers`、`combination_per_thread` |
     | `cnvd_2020_10487` | `port`、`file_path`、`lfi_check` |
     | `CVE-2024-50379` | `enabled`、`port` |

  3. 类型与范围：
     - `files` 的四个路径字段必须为非空字符串；`shell_file_content` 经 `common.get_shell_content()` 读取后必须非空；
     - `retry.<name>.max_retries` 为正整数，`retry_delay` 为非负数；
     - `thread_pool.max_workers_limit` 与 `min_workers` 为 1–1000 的整数且 `min_workers <= max_workers_limit`，`combination_per_thread` 为 1–1,000,000 的整数；
     - `cnvd_2020_10487.port` 为 1–65535 整数，`file_path` 与 `lfi_check` 为非空字符串；
     - `CVE-2024-50379.enabled` 为布尔值，`port` 为 1–65535 整数；可选 `workers`（1–64）、`race_rounds`（正整数）、`request_timeout`（正数）、`round_delay`（非负数）；
     - `http`（可选）必须为字典：`verify_tls` 布尔、`ca_bundle` 字符串、`timeout` 正数；
     - `proxies`（可选，默认注释）若存在则必须为非空字典。

---

## 2. 配置项详解

### 2.1 `thread_pool`（URL 任务线程池）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `max_workers_limit` | `500` | 线程池计算上限（1–1000） |
| `min_workers` | `100` | 线程池下限（不得大于上限） |
| `combination_per_thread` | `40` | 每多少个账号密码组合分配一个线程（≥1） |

上述三个字段均由 `validate_config()` 强制校验；不再有隐藏的默认值兜底。

### 2.2 `http`（HTTP 安全与超时配置）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `verify_tls` | `true` | 是否校验 HTTPS 证书；`false` 仅建议用于自签名靶场 |
| `ca_bundle` | `""` | 自定义 CA 证书路径；非空时优先于 `verify_tls` 使用 |
| `timeout` | `10` | 所有 HTTP 请求的默认超时时间（秒） |

统一由 `common.http_client.HttpClient.from_config()` 读取。`--insecure` 命令行参数可将本次运行的证书校验强制关闭，不会修改进程级 SSL 上下文，也不影响其他运行。

### 2.3 `retry`（重试配置）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `check_weak_password.max_retries` | `5` | 弱口令检测中目标无法访问时的最大重试次数 |
| `check_weak_password.retry_delay` | `5` | 每次重试前的等待秒数 |
| `deploy_godzilla_war.max_retries` | `10` | WAR 上传的最大重试次数 |
| `deploy_godzilla_war.retry_delay` | `5` | 上传重试前等待秒数 |

说明：弱口令检测按单个凭据请求捕获网络异常，失败后仅重试当前凭据，不会重跑整组字典；达到 `max_retries` 后跳过该 URL 的弱口令检测与后续 Webshell 部署。

### 2.4 `cnvd_2020_10487`（AJP 文件包含检测）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `port` | `8009` | 目标 AJP 端口（1–65535） |
| `file_path` | `"WEB-INF/web.xml"` | 通过 AJP include 属性尝试读取的文件路径 |
| `lfi_check` | `"Welcome to Tomcat"` | 响应正文包含该特征串即判定读取成功 |

说明：该段已纳入 `validate_config` 必填校验；AJP 检测使用原始 socket，不走 HTTP 代理。

### 2.5 `CVE-2024-50379`（条件竞争检测）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `enabled` | `true` | 是否启用检测，`false` 时直接跳过 |
| `port` | `8080` | 输入 URL 未显式带端口时使用的默认端口 |
| `workers` | `16` | 全局共享竞争请求线程池大小（1–64） |
| `race_rounds` | `100` | 竞争轮数（正整数） |
| `request_timeout` | `3` | 单次 PUT/GET 请求超时时间（秒） |
| `round_delay` | `0.0` | 每轮之间的延迟（秒），可按需增加以降低请求速率 |

模块内仍保留缺省常量（`UPLOAD_NAME_COUNT=2`、`RACE_ROUNDS=100`、`MAX_WORKERS=16`、`REQUEST_TIMEOUT=3`、`ROUND_DELAY=0.0`），但运行时优先读取上述配置项。`workers` 与 `race_rounds` 在 `_race_options()` 中还有二次收敛（1–64 / 1–10000）。

### 2.6 `files`（文件路径与 Shell 载荷）

| 字段 | 当前值 | 说明 |
|---|---|---|
| `url_file` | `"data/urls.txt"` | 目标 URL 列表；`load_file()` 跳过空行与 `#` 注释，`filter_valid_urls()` 过滤非法 URL 并为缺省协议补 `http://` |
| `user_file` | `"data/user.txt"` | 弱口令用户名字典 |
| `passwd_file` | `"data/passwd.txt"` | 弱口令密码字典 |
| `output_file` | `"success.txt"` | 成功结果追加写入路径（互斥锁 + `0600` 权限创建） |
| `shell_file_content` | 内嵌 JSP 载荷（56781 字符） | 统一由 `common.get_shell_content()` 读取并做非空校验 |

说明：载荷以单行形式内嵌在 `config.yaml` 中（约 58 KB），不读取任何外部 `shell.jsp` 文件。修改载荷时注意保持 YAML 合法（缩进、引号与特殊字符），建议先在本地靶场验证。

### 2.7 `proxies`（代理配置，默认注释）

```yaml
# 代理配置（按需取消注释并替换为本地或自建代理地址，避免把第三方代理写死在仓库中）
# proxies:
#   http: http://127.0.0.1:8080
#   https: http://127.0.0.1:8080
```

仓库默认不启用任何第三方代理地址。需要时取消注释并填写，再通过 `--proxy` 启用。

---

## 3. 线程池计算规则与并发模型

`common.scan_utils.adjust_thread_pool_size(combination_count, max_workers_limit, min_workers, combination_per_thread)`：

```
combination_count = len(urls) × len(usernames) × len(passwords)
if combination_count <= 0:
    workers = min_workers
else:
    workers = max(ceil(combination_count / combination_per_thread), min_workers)
    workers = min(workers, max_workers_limit)
```

非法参数（非正整数、`min_workers > max_workers_limit`）会抛出 `ValueError`，配置加载阶段已由 `validate_config()` 拦截。

`main()` 中还会按 URL 数量封顶：

```python
workers = max(1, min(workers, len(urls)))
```

并发模型：

- 外层 URL 线程池大小 = `min(workers, len(urls))`，每个 URL 一个任务，任务内各项检测串行；
- CVE-2024-50379 的竞争请求使用**全局共享**请求线程池（大小 = `CVE-2024-50379.workers`，最大 64），由 `main()` 创建后传入每个 URL 任务，任务内部不再新建线程池；
- 因此总线程数上限约为 `min(workers, len(urls)) + workers(CVE-2024)`，不再出现 `URL 数 × 64` 的嵌套放大；轮间可用 `round_delay` 控制速率。

---

## 4. 代理与 TLS 行为说明

### 4.1 代理

代理选择逻辑 `resolve_proxy()`：

1. 传 `--proxy` → 使用 `config.yaml` 中启用的 `proxies`；若配置为空则报错并退出；
2. 传 `--no-proxy` → 不使用代理；
3. 都未传时：若 `sys.stdin.isatty()` 为真，交互询问 `是否使用代理？(Y/N)`；否则（非交互环境）默认不使用代理。

所有 HTTP 请求统一经过 `common.http_client.HttpClient`，包括：

- 弱口令登录探测；
- `get_jsessionid_and_csrf_nonce` 与 WAR 上传、Webshell 探针访问；
- CVE-2017-12615 的 PUT/GET；
- CVE-2024-50379 的 PUT/GET。

因此 `--proxy` 生效时上述请求全部走代理。AJP 文件包含检测使用原始 socket，不走 HTTP 代理。

### 4.2 TLS

- 默认 `verify=True`（可由 `http.verify_tls: false` 或 `--insecure` 显式关闭）；
- 可配置 `http.ca_bundle` 指向自签 CA 证书；
- `pocs/cve_2024_50379.py` 不再覆盖 `ssl._create_default_https_context`，导入模块无全局副作用；
- 仅在显式关闭校验时由 `HttpClient` 屏蔽 `InsecureRequestWarning`。

---

## 5. 命令行参数

`common.scan_utils.parse_args()` 支持：

| 参数 | 说明 |
|---|---|
| `-c`, `--config` | 配置文件路径，默认 `config.yaml` |
| `--proxy` | 使用配置文件中的代理（与 `--no-proxy` 互斥） |
| `--no-proxy` | 禁用代理（与 `--proxy` 互斥） |
| `--insecure` | 显式关闭 HTTPS 证书校验（仅自签名靶场，默认开启校验） |

查看帮助：

```bash
python TomcatScan.py --help
```

---

## 6. 配置注意事项

- **配置校验严格**：缺少 `cnvd_2020_10487`、`retry.*` 内部字段或数值越界都会在启动时报错退出；`combination_per_thread=0` 已被拦截；
- **单任务异常隔离**：每个检测阶段与每个 URL 任务均捕获异常并记录日志，单个目标出错不会中断整个扫描；
- **并发规模**：`max_workers_limit: 500` 仍然是较大的上限；实际并发为 `min(workers, len(urls)) + workers(CVE-2024)`，资源有限时建议调低 `max_workers_limit` 与 `CVE-2024-50379.workers`，或增加 `round_delay`；
- **载荷与结果文件**：`shell_file_content` 为完整 JSP 载荷，仓库请保持私有；`success.txt` 仍以 `username:password` 保存命中凭据（文件权限 `0600`），终端日志中的密码已脱敏为 `***`；共享输出文件前请自行脱敏；
- **代理示例已修复**：`config.yaml` 中 proxies 注释块已改为合法的多行注释，取消注释即可使用。

---

## 7. 常用配置示例

### 7.1 启用代理

```yaml
# 代理配置（按需取消注释并替换为本地或自建代理地址）
proxies:
  http: http://127.0.0.1:8080
  https: http://127.0.0.1:8080
```

```bash
python TomcatScan.py --proxy
```

### 7.2 自签名靶场关闭证书校验

方式一（推荐，单次生效）：

```bash
python TomcatScan.py --insecure
```

方式二（配置项）：

```yaml
http:
  verify_tls: false
  ca_bundle: ""
  timeout: 10
```

方式三（指定 CA 证书）：

```yaml
http:
  verify_tls: true
  ca_bundle: "/path/to/ca.pem"
  timeout: 10
```

### 7.3 关闭 CVE-2024-50379 检测

```yaml
CVE-2024-50379:
  enabled: false
  port: 8080
  workers: 16
  race_rounds: 100
  request_timeout: 3
  round_delay: 0.0
```

### 7.4 调整 CVE-2024-50379 并发与速率

```yaml
CVE-2024-50379:
  enabled: true
  port: 8080
  workers: 8          # 全局共享请求线程池大小
  race_rounds: 50     # 竞争轮数
  request_timeout: 3
  round_delay: 0.2    # 每轮延迟，降低请求速率
```

### 7.5 调整 AJP 检测目标与特征

```yaml
cnvd_2020_10487:
  port: 8009
  file_path: "WEB-INF/web.xml"
  lfi_check: "Welcome to Tomcat"
```

### 7.6 调整重试与线程池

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
