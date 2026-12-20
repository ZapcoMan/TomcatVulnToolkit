# Shell 载荷统一读取与校验排查报告

- 日期：2026-12-20
- 项目：TomcatVulnToolkit
- 范围：`config.yaml` 内嵌 Shell 载荷的读取入口、空载荷校验与全项目直接读取点排查

## 1. 结论摘要

| 项目 | 结论 |
|---|---|
| 载荷来源 | 仅使用 `config.yaml` 内嵌的 `files.shell_file_content`（长度 56781 字符），不读取外部 `shell.jsp` 文件 |
| 统一读取入口 | `common/common.py::get_shell_content(config)` |
| 唯一直接读取点 | `common/common.py` 内部读取 `shell_file_content`；其余业务模块均通过 `get_shell_content()` 获取 |
| 空载荷校验 | `common`、`TomcatScan.py`、`pocs/cve_2024_50379.py` 三层均校验非空，空载荷时输出错误日志并安全跳过相关利用步骤 |
| 工作区状态 | 所有改动已按文件分别提交，工作区干净 |

## 2. 读取链路

```
config.yaml
  └─ files.shell_file_content（内嵌 JSP 载荷）
       └─ common.common.get_shell_content(config)
            ├─ TomcatScan.validate_config(config)                    → 配置校验
            ├─ TomcatScan.generate_war(config)                       → 生成 WAR 包内随机 JSP
            ├─ TomcatScan.check_cve_2017_12615_and_cnvd_2020_10487() → CVE-2017-12615 PUT 上传
            └─ pocs.cve_2024_50379.check_cve_2024_50379()            → CVE-2024-50379 条件竞争上传
```

`get_shell_content()` 实现要点：

```python
def get_shell_content(config):
    """
    统一读取配置中的 JSP Shell 载荷内容（仅从 config.yaml 内嵌字段读取，不读取外部文件）。
    """
    files_cfg = (config or {}).get('files') or {}
    shell_content = files_cfg.get('shell_file_content') or ''
    if not shell_content:
        logger.error("[-] shell 载荷为空：请检查 config.yaml 中 files.shell_file_content 是否配置")
    return shell_content
```

- 仅取 `files.shell_file_content`，不访问磁盘上的任何载荷文件；
- 配置为空、缺少 `files` 或字段为空字符串时，输出 `ERROR` 级别日志并返回空字符串；
- 正常配置下返回与 `config.yaml` 完全一致的 56781 字符载荷。

## 3. 改动明细

### 3.1 统一读取入口

| 提交 | 文件 | 改动 |
|---|---|---|
| `c8d7867` | `common/common.py` | 新增 `get_shell_content(config)`，作为唯一读取入口 |
| `3efd13e` | `TomcatScan.py` | `generate_war`、`check_cve_2017_12615_and_cnvd_2020_10487` 改用统一入口 |
| `f89d0f9` | `pocs/cve_2024_50379.py` | `check_cve_2024_50379` 改用统一入口 |

### 3.2 空载荷校验

| 提交 | 文件 | 校验逻辑与空载荷行为 |
|---|---|---|
| `ef3731b` | `common/common.py` | 增加空值判断：空载荷时 `logger.error("[-] shell 载荷为空：请检查 config.yaml 中 files.shell_file_content 是否配置")`，返回空字符串 |
| `94ad3ed` | `TomcatScan.py` | ① `validate_config` 在字段存在性检查后校验载荷非空，为空则报错 `配置校验失败：files.shell_file_content 不能为空` 并返回 `False`；② `generate_war` 读取为空时报错 `未读取到 shell 载荷，无法生成 WAR 包` 并返回 `(None, None, None)`，不再写入占位内容；③ `check_cve_2017_12615_and_cnvd_2020_10487` 读取为空时报错 `未读取到 shell 载荷，跳过 CVE-2017-12615 上传检测`，跳过 PUT 上传检测（AJP 检测不受影响） |
| `b9c6f01` | `pocs/cve_2024_50379.py` | `check_cve_2024_50379` 读取为空时报错 `未读取到 shell 载荷，跳过 CVE-2024-50379 检测` 并返回 `(False, None, None)`，不再上传占位内容 |

说明：此前两处调用方均使用 `or '<%-- 默认的 shell 内容 --%>'` 兜底；本次已将兜底占位逻辑全部移除，空载荷时明确报错并跳过，避免把无效占位内容上传到目标。

## 4. 直接读取 `shell_file_content` 排查结果

排查方式：全项目检索 `shell_file_content` 与 `get_shell_content`（排除 `.venv` 依赖目录）。

| 文件 | 是否直接读取载荷内容 | 明细 |
|---|---|---|
| `common/common.py` | 是（唯一读取点） | `get_shell_content()` 内部执行 `files_cfg.get('shell_file_content') or ''` 并做空值校验 |
| `TomcatScan.py` | 否 | 所有读取均通过 `get_shell_content(config)`；`validate_config` 的必填字段列表中仅出现字段名字符串 `'shell_file_content'` 用于检查键是否存在 |
| `pocs/cve_2024_50379.py` | 否 | 通过 `from common.common import get_shell_content` 调用 |
| `config.yaml` | — | 仅保留内嵌 `files.shell_file_content`，不存在 `shell_file` 外部文件引用 |
| `README.md` | — | 文档仅说明载荷内嵌于 `files.shell_file_content` |
| 其他模块（`model/`、`common/` 其他函数） | 否 | 未检索到对 `shell_file_content` 的访问 |

结论：业务代码中只有 `common/common.py` 直接访问 `shell_file_content`，调用方已全部收口到 `get_shell_content()`。

## 5. 验证记录

验证环境：Python 3.13，加载项目 `config.yaml`（载荷长度 56781）。

| 用例 | 结果 |
|---|---|
| 正常配置 `validate_config(cfg)` | 返回 `True`，无报错日志 |
| `get_shell_content(cfg)` | 返回长度 56781，与配置内嵌内容一致 |
| `get_shell_content(None / {} / {"files": {}} / 空字符串)` | 返回 `""` 并输出 `shell 载荷为空` 错误日志 |
| `validate_config` 传入空 `shell_file_content` | 返回 `False` 并输出 `files.shell_file_content 不能为空` |
| `generate_war` 传入空载荷 | 返回 `(None, None, None)`，不生成 WAR/JSP 临时文件，输出错误日志 |
| `check_cve_2017_12615...` 传入空载荷 | 跳过 PUT 请求（本地模拟服务未收到任何请求），输出跳过日志 |
| `check_cve_2024_50379` 传入空载荷 | 返回 `(False, None, None)`，未发起 PUT/GET，输出跳过日志 |
| 正常配置回归：`generate_war` | 生成随机 8 位十六进制 `.war` 与 `.jsp` 文件名 |
| 正常配置回归：CVE-2024-50379 本地正样本 | 命中成功，返回随机 `8 位十六进制.Jsp` URL |
| 编译与导入 | `compileall` 通过，相关模块导入正常 |

## 6. 备注

- 错误日志会出现两次（`common.get_shell_content` 的通用错误 + 调用方的具体错误），便于定位到具体跳过的是哪项检测；如嫌重复可后续合并为单一提示。
- 本次校验只检查载荷非空，不校验 JSP 语法是否有效。
- 随机文件名的生成与输出日志（8 位十六进制随机名）为前序改动，本报告未重复展开。
