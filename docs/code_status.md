# 当前代码状态分析

- 扫描日期：2026-12-20
- 扫描对象：仓库全部源码（`TomcatScan.py`、`common/`、`model/`、`pocs/` 共 13 个 `.py`，约 1,517 行）、`config.yaml`、`README.md`、`docs/`
- 扫描方式：静态阅读全部源码 + 本地轻量验证（`compileall`、模块导入、配置校验、工具函数）；未向任何外部目标发起请求
- 关联文档：[code_audit_report.md](code_audit_report.md)（AUD-01 ~ AUD-10）、[shell_payload_audit.md](shell_payload_audit.md)

## 1. 项目概览

| 项目 | 状态 |
|---|---|
| 入口 | `TomcatScan.py`（697 行，`main()` 于 638 行，`if __name__ == "__main__"` 于 696 行） |
| 检测/利用能力 | CVE-2017-12615、CVE-2020-1938 / CNVD-2020-10487（AJP 文件包含）、CVE-2024-50379、Tomcat Manager 弱口令 + WAR 部署 Webshell |
| 运行环境 | Python 3.8+（当前验证环境 Python 3.13）；依赖已按 `requirements.txt` 锁定版本 |
| 自动化测试 | **无**（仓库无 `tests/` 目录、无 pytest 配置、无 CI） |
| 类型标注 / lint | **无** |
| 工作区状态 | 干净（扫描时） |

## 2. 模块清单与状态

| 文件 | 行数 | 职责 | 引用状态 |
|---|---:|---|---|
| `TomcatScan.py` | 697 | 主流程：配置加载/校验、CLI、CVE-2017-12615、AJP 检测、弱口令、WAR 部署、线程池调度 | 入口 |
| `common/common.py` | 101 | `unpack` / `unpack_string` / `pack_string`、`getRandomUserAgent`、`get_shell_content` | 被 `TomcatScan.py`、`model/`、`pocs/` 引用 |
| `model/ajp_forward_request.py` | 191 | AJP Forward 请求序列化/解析/收发、常量定义 | 被 `model/Tomcat/` 引用 |
| `model/ajp_response.py` | 91 | AJP 响应解析（头、body chunk、结束响应） | 被 `ajp_forward_request.py`、`ajp_body_request.py` 引用 |
| `model/ajp_body_request.py` | 65 | AJP Body 请求分片序列化与收发 | **未被任何模块引用（死代码）** |
| `model/not_found_exception.py` | 10 | 自定义 `NotFoundException` | **未被任何模块引用（死代码）** |
| `model/Tomcat/Tomcat.py` | 98 | AJP socket 连接（超时/关闭）与 `perform_request` | 被 `TomcatScan.py` 引用 |
| `model/Tomcat/constants.py` | 76 | AJP 常量与 `prepare_ajp_forward_request` 请求模板 | 被 `model/Tomcat/Tomcat.py` 引用；常量与 `ajp_forward_request.py` 重复定义 |
| `pocs/cve_2024_50379.py` | 168 | CVE-2024-50379 条件竞争检测 | 被 `TomcatScan.py` 引用 |
| `common/__init__.py`、`model/__init__.py`、`model/Tomcat/__init__.py`、`pocs/__init__.py` | 各 5 | 包初始化 | — |
| `config.yaml` | 37 行（含单行 56,791 字符的载荷） | 全局配置与内嵌 Shell 载荷 | 运行必需 |

## 3. 运行链路

```
main(argv)
 ├─ parse_args(argv)                    # -c/--config、--proxy、--no-proxy
 ├─ load_config(config_file)            # yaml.safe_load
 ├─ validate_config(config)             # 字段存在性 + shell 载荷非空
 ├─ resolve_proxy(args, config)         # --proxy > --no-proxy > 交互询问 / 非交互默认不用
 ├─ load_file × 3                       # urls / usernames / passwords（跳过空行与 # 注释）
 ├─ adjust_thread_pool_size(...)        # 组合数 = urls × users × passwords
 └─ ThreadPoolExecutor(min(workers, len(urls)))
      └─ detect_and_check(url, ...)     [每个 URL 一个任务]
           ├─ check_cve_2017_12615_and_cnvd_2020_10487(url, config)
           │    ├─ CVE-2017-12615：随机 .jsp，PUT 三种方式 → GET 200 判成功
           │    └─ AJP：Tomcat(host, port, timeout=5) → include 属性读文件 → 匹配 lfi_check
           ├─ check_cve_2024_50379(url, config)      # enabled 开关；64 线程 × 100 轮 PUT/GET 竞争
           └─ check_weak_password(...)               # Basic Auth 字典 → 200 判成功
                └─ generate_war(config)              # 随机 8 位 hex WAR + JSP
                     └─ deploy_godzilla_war(...)      # 上传 WAR → 访问 shell URL → 200 判成功
```

关键依赖关系：

- `TomcatScan.py` → `common.common`、`model.Tomcat.Tomcat`、`pocs.cve_2024_50379`
- `pocs/cve_2024_50379.py` → `common.common`
- `model/ajp_forward_request.py` → `common.common`、`model.ajp_response`
- `model/Tomcat/Tomcat.py` → `model.Tomcat.constants`、`model.ajp_forward_request`
- `model/Tomcat/constants.py` → 函数内延迟导入 `model.ajp_forward_request`
- `model/ajp_body_request.py`、`model/not_found_exception.py` 无引用

## 4. 各检测能力当前行为

| 功能 | 入口 | 关键行为 | 判定条件（当前实现） | 可配置性 |
|---|---|---|---|---|
| CVE-2017-12615 | `TomcatScan.check_cve_2017_12615_and_cnvd_2020_10487`（443-541 行） | 随机 8 位 hex `.jsp`；PUT `/x.jsp/`、`/x.jsp%20`、`/x.jsp::$DATA`（`474-478`）；`verify=False`、3 秒超时 | PUT `201/204` 且 GET `200`（`482-486`） | 仅载荷来自配置 |
| CVE-2020-1938 / CNVD-2020-10487 | 同上 AJP 分支（498-535 行） | `Tomcat(host, port, timeout=5)`；发送 3 个 `req_attribute`（include request_uri/path_info/servlet_path）读取 `WEB-INF/web.xml` | 响应正文包含 `lfi_check`（`523`） | `cnvd_2020_10487.port/file_path/lfi_check` |
| CVE-2024-50379 | `pocs.cve_2024_50379.check_cve_2024_50379`（128-168 行） | 64 线程池、100 轮、每轮 2 个随机 `.Jsp` 名、PUT+GET 并发；`verify=False`、3 秒超时 | GET 返回 `200` 或 `201`（`120`） | `enabled`、`port`；`RACE_ROUNDS` 等为模块常量 |
| 弱口令检测 | `TomcatScan.check_weak_password`（293-375 行） | 用户名×密码双层串行循环；Basic Auth GET `/manager/html`；请求层带 `proxies`、10 秒超时、`verify=False` | 响应 `200`（`336`）；未禁止重定向 | `files.user_file/passwd_file`、`retry.check_weak_password` |
| WAR 部署 getshell | `generate_war`（123-161 行）、`get_jsessionid_and_csrf_nonce`（165-208 行）、`deploy_godzilla_war`（212-289 行） | 随机 WAR/JSP 名；提取 `JSESSIONID`/`CSRF_NONCE`/上传字段；POST `/manager/html/upload` 后 GET shell URL | shell URL 返回 `200`（`268`） | `files.shell_file_content`、`retry.deploy_godzilla_war` |
| 结果输出 | `append_output`（95-105 行） | `_OUTPUT_LOCK` 互斥追加写入 | — | `files.output_file` |

日志输出的随机文件名/地址节点：`TomcatScan.py:140`（WAR/JSP 名）、`234`（待部署 WAR 与 shell 地址）、`471`（CVE-2017-12615 JSP 地址）、`pocs/cve_2024_50379.py:94`（每轮随机上传名与目标地址）。

## 5. 已具备的质量措施（正面项）

| 项目 | 位置 |
|---|---|
| `clean_url` 按后缀精确移除 `/manager/html`，避免字符集误裁 | `TomcatScan.py:76-91` |
| `argparse` + 非交互环境默认不用代理，避免阻塞 | `TomcatScan.py:580-634` |
| 结果文件写入加锁 | `TomcatScan.py:38,95-105` |
| 统一载荷读取入口 `get_shell_content` 及三层非空校验 | `common/common.py:86-100`；`TomcatScan.py:133-136,434-437,460-462`；`pocs/cve_2024_50379.py:145-148` |
| 随机文件名使用 `secrets.token_hex` 生成 8 位十六进制并即时打印日志 | `TomcatScan.py:109-119,140,234,471`；`pocs/cve_2024_50379.py:33-43,94` |
| AJP socket 设置超时并在 `finally` 中关闭；Python 3 Base64 认证头 | `model/Tomcat/Tomcat.py:24-50,73-78`；`TomcatScan.py:510,533-535` |
| `unpack_string` 按 UTF-8 容错解码为 `str` | `common/common.py:30-45` |
| 模块文件统一 snake_case 命名，调用点同步 | `model/`、`pocs/` |
| `requirements.txt` 转为 UTF-8 | 根目录 |

## 6. 遗留问题清单（均未修复）

以下问题在本次扫描时仍存在，详细证据、影响与修复建议见 [code_audit_report.md](code_audit_report.md)：

| ID | 级别 | 摘要 | 位置（当前行号） | 状态 |
|---|---|---|---|---|
| AUD-01 | 高 | 所有请求 `verify=False`，且模块导入时全局覆盖 SSL 上下文 | `TomcatScan.py:179,261,267,334,481,484`；`pocs/cve_2024_50379.py:18,99,107` | 未修复 |
| AUD-02 | 高 | 弱口令 / CVE-2017-12615 / CVE-2024-50379 / Webshell 均仅凭 HTTP 状态码判定，可稳定误报 | `TomcatScan.py:268,336,482-486`；`pocs/cve_2024_50379.py:120` | 未修复 |
| AUD-03 | 高 | 外层按 URL 并发 × 内层 64 线程嵌套，无速率限制；`RACE_ROUNDS`/`MAX_WORKERS` 写死在模块 | `TomcatScan.py:686-693`；`pocs/cve_2024_50379.py:28-30,112-118` | 未修复 |
| AUD-04 | 中 | 代理仅传入弱口令登录 GET，其余检测/上传/shell 访问直连 | `TomcatScan.py:333-334` 对比 `179,260,266,481,484`；`pocs/cve_2024_50379.py:98,106` | 未修复 |
| AUD-05 | 中 | 明文账号密码写入日志与 `success.txt`；README 等文档公开默认 Webshell 口令/密钥 | `TomcatScan.py:271,338-341,357`；`README.md` 作者语第 6 条 | 未修复 |
| AUD-06 | 中 | `validate_config` 未校验 `cnvd_2020_10487`、`retry.*` 内部键与数值范围；`combination_per_thread=0` 除零；`future.result()` 异常未隔离 | `TomcatScan.py:405-439,396,574-575,692-693` | 未修复 |
| AUD-07 | 中 | 临时 JSP/WAR 在当前工作目录以普通方式创建；ZIP 写入失败时 `.war` 残留 | `TomcatScan.py:142-161` | 未修复 |
| AUD-08 | 低 | AJP 编解码缺陷：`pack_string` 按字符数声明长度、`unpack_string` 有符号长度、body chunk 含尾 NUL、POST 空实现、`assert` 校验 | `common/common.py:40-45,60-61`；`model/ajp_response.py:63-64`；`model/ajp_forward_request.py:170-175` | 未修复 |
| AUD-09 | 低 | Git 历史保留已移除的第三方代理 IP（`5fbd92c`/`1329cd4`）与 `data/shell.jsp` 对象（`7565fc4`/`0613d38`） | Git 历史 | 未修复（仅工作树已清除） |
| AUD-10 | 低 | 工程规范：无测试、无类型标注、`TomcatScan.py` 697 行、死代码、重复常量、`getRandomUserAgent` 驼峰命名、`import random` 未用、`Tomcat.py:96` 用 `print`、两处 `logging.basicConfig` 副作用、`config.yaml:7` 的 `/n` 字面量 | 见各文件 | 未修复（README 文档漂移已在本轮重写中修正） |

### 6.1 补充观察（不改变原有功能）

- `check_weak_password`（`TomcatScan.py:311-316`）先 `clean_url()` 去掉 `/manager/html`，随后 `if not base_url.endswith('/manager/html')` 恒为真，属于永远走同一分支的冗余判断（结果正确）；
- `main()` 中 `workers = max(1, min(workers, len(urls)))`（`683` 行）使“动态线程池”实际并发被 URL 数量封顶，单 URL 时并发仅为 1；
- `_build_base_urls()`（`pocs/cve_2024_50379.py:46-76`）在输入无协议时自动补 `http://`，因此通常只生成一个协议基地址；URL 未显式带端口时使用配置中 `CVE-2024-50379.port`；
- `generate_random_string(length=8)` 生成 32 bit 随机空间，且随机名会提前写入日志，本地多用户环境存在可预测性风险（见 AUD-07）。

## 7. 配置与文档状态

### 7.1 配置

- 顶层键：`thread_pool`、`retry`、`cnvd_2020_10487`、`CVE-2024-50379`、`files`（`proxies` 处于注释状态）；
- `files` 键：`url_file`、`user_file`、`passwd_file`、`output_file`、`shell_file_content`；
- 内嵌载荷长度 56,781 字符，无任何外部 `shell.jsp` 或 `shell_file` 引用；
- `config.yaml` 第 7 行为 `# proxies:/n#   http: http://127.0.0.1:8080`，`/n` 为字面量字符，取消注释后为非法 YAML；正确写法见 [configuration.md](configuration.md#71-正确启用代理)。

### 7.2 文档

| 文档 | 状态 |
|---|---|
| `README.md` | 本轮已按模板重写为项目概览，保留原有“其他功能and 作者语”全部 10 条内容（仅做列表排版） |
| `docs/usage.md` | 本轮新建：环境配置、使用方法、检测功能详解、支持漏洞、免杀、已知限制、FAQ、日志与结果格式 |
| `docs/configuration.md` | 本轮新建：配置加载与校验、配置项逐项说明、线程池计算、代理行为、命令行参数、注意事项与示例 |
| `docs/code_status.md` | 本轮新建：本文件（当前代码状态分析） |
| `docs/code_audit_report.md` | 既有：代码审计与质量评价报告（AUD-01 ~ AUD-10） |
| `docs/shell_payload_audit.md` | 既有：Shell 载荷统一读取与校验排查记录 |

## 8. 本轮验证记录

| 验证项 | 结果 |
|---|---|
| `python -m compileall`（全部源码） | 通过（`True`） |
| 9 个模块导入（`common.common`、`model.*`、`model.Tomcat.*`、`pocs.cve_2024_50379`、`TomcatScan`） | 全部成功 |
| `validate_config(load_config('config.yaml'))` | `True` |
| `get_shell_content(cfg)` 长度 | 56781，与配置一致 |
| `clean_url('http://127.0.0.1:8080/manager/html/')` | `http://127.0.0.1:8080` |
| `clean_url('http://host/tomcat')` | `http://host/tomcat`（未被误裁） |
| `generate_random_string()` 样例 | `1e05b60e`（8 位小写十六进制） |
| `ajp_body_request` / `not_found_exception` 外部引用检索 | 无引用 |
| 自动化测试目录 | 不存在（无 `tests/`） |

> 说明：本轮只做静态扫描与本地函数级验证，未对任何外部目标发起网络请求；漏洞检测的动态行为（含误报复现）沿用 [code_audit_report.md](code_audit_report.md) 第 9 节的本地回环模拟记录。

## 9. 后续优先级

1. **P0**：恢复 TLS 校验并移除全局 SSL 上下文覆盖；改写四处成功判定（唯一标记/挑战响应 + 禁止重定向）；统一共享线程池与 HTTP 客户端（代理/超时/证书全量透传）；清理明文凭据输出与文档中的默认 Webshell 口令。
2. **P1**：补全配置 schema 校验并隔离单任务异常；临时文件迁移至 `tempfile.TemporaryDirectory` 且 `finally` 同时清理 WAR；修复 AJP 编解码与 POST/`assert` 问题。
3. **P2**：将本地模拟用例固化为 pytest；拆分 `TomcatScan.py`、补类型标注、清理死代码与重复常量；修正 `config.yaml:7`；若公开仓库则清理 Git 历史中的敏感对象。

## 10. 文档使用建议

- 只看项目概览、快速开始与功能索引：读 [README.md](../README.md)；
- 首次使用/排查问题：读 [usage.md](usage.md) 与 [configuration.md](configuration.md)；
- 评估代码质量、准备二次开发或安全整改：读本文件与 [code_audit_report.md](code_audit_report.md)。
