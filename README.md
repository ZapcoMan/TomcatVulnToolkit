# TomcatScan 代码使用说明文档

## 目录

1. [项目简介](#项目简介)
2. [环境配置](#环境配置)
3. [代码结构](#代码结构)
4. [主要功能](#主要功能)
5. [使用方法](#使用方法)
6. [配置文件](#配置文件)
7. [常见问题](#常见问题)
8. [支持漏洞](#支持漏洞)
9. [免杀](#免杀)
10. [其他功能and作者语](#其他功能and作者语)

---

## 项目简介

`TomcatScan` 是一个用于检测 Tomcat 服务器漏洞的工具，支持以下主要功能：

- 检测 CVE-2017-12615、CVE-2020-1938 / CNVD-2020-10487、CVE-2024-50379 漏洞。
- 进行弱口令检测，并在登录成功后部署 WAR 包获取 Webshell。

## 环境配置

确保你的环境中已安装 Python 3.8 及以上版本，并安装所需的依赖库。可以通过以下命令安装所有依赖：

```bash
pip install -r requirements.txt
```

依赖库包括 `requests`, `PyYAML`, `beautifulsoup4`, `colorama`, `urllib3` 等。

## 代码结构

项目目录结构如下（模块文件统一采用 snake_case 命名）：

```
TomcatVulnToolkit/
├── common/
│   ├── __init__.py
│   └── common.py
├── data/
│   ├── passwd.txt
│   ├── shell.jsp
│   ├── urls.txt
│   └── user.txt
├── model/
│   ├── __init__.py
│   ├── ajp_body_request.py
│   ├── ajp_forward_request.py
│   ├── ajp_response.py
│   ├── not_found_exception.py
│   └── Tomcat/
│       ├── __init__.py
│       ├── Tomcat.py
│       └── constants.py
├── pocs/
│   ├── __init__.py
│   └── cve_2024_50379.py
├── config.yaml
├── requirements.txt
├── LICENSE
├── README.md
└── TomcatScan.py
```

每个文件的主要功能如下：

- **common/common.py**: 提供通用工具函数（AJP 字符串打包/解包、随机 User-Agent）。
- **config.yaml**: 配置文件，包含线程池、代理、重试机制、AJP 与 CVE-2024-50379 检测、文件路径等配置信息。
- **data/shell.jsp**: 外置的 JSP Shell 载荷内容。
- **README.md**: 项目的使用说明文档。
- **model/ajp_body_request.py**: 处理 AJP Body 请求的序列化和发送。
- **model/ajp_forward_request.py**: 处理 AJP Forward 请求的创建、序列化和解析。
- **model/ajp_response.py**: 解析 AJP 响应数据。
- **model/not_found_exception.py**: 自定义异常类。
- **model/Tomcat/constants.py**: 定义常量并构造 AJP Forward 请求。
- **model/Tomcat/Tomcat.py**: 实现与 Tomcat 服务器的 AJP 连接和请求处理。
- **pocs/cve_2024_50379.py**: CVE-2024-50379 漏洞检测脚本。
- **TomcatScan.py**: 主程序逻辑，负责加载配置、初始化资源并启动漏洞检测流程。

## 主要功能

### 1. CVE-2017-12615 漏洞检测

- 工具支持三种利用方式：

  `PUT /1.jsp/`

  `PUT /1.jsp%20`

  `PUT /1.jsp::$DATA`

- 成功上传后，工具会尝试访问并执行上传的 JSP 文件，判断是否能远程执行代码。
- 对每种利用方式的结果分别记录成功或失败状态。

### 2. CVE-2020-1938/CNVD-2020-10487 (AJP 协议本地文件包含漏洞)

- 工具利用 AJP 协议进行本地文件包含（LFI）攻击，默认读取 WEB-INF/web.xml 文件，但文件路径和判断条件可以通过配置文件灵活调整。
- 支持对目标文件中的关键字（例如 "Welcome"）进行自定义判断，确定文件读取成功与否。
- 检测到文件包含成功后，详细记录成功的 URL 和读取到的敏感文件路径。

### 3. 弱口令检测

- 支持通过用户名与密码组合进行弱口令暴力破解。
- 若登录成功，工具会自动尝试上传 WebShell 文件，提供远程管理和代码执行能力。
- 登录成功以及 WebShell 上传的结果都会详细记录在日志文件中。

### 4. 后台上传 WAR 包 `getshell`

- 在弱口令破解成功后，工具会尝试通过 Tomcat 管理后台上传 `WAR` 包，以获取远程代码执行权限。
- 部署的 `WAR` 包会自动在服务器上解压并生成 JSP Shell 文件，访问该文件后便可以获取 Shell 权限。
- 支持通过配置文件自定义 Shell 文件的内容。

### 5. Apache-Tomcat 条件竞争致远程代码执行漏洞 (CVE-2024-50379)

- 由于 Apache Tomcat 在路径校验逻辑中存在缺陷，当在不区分大小写的系统（如 Windows）上启用了 default servlet 的写入功能（默认关闭）时，攻击者可构造恶意请求绕过路径一致性检查，从而可能上传 webshell 并造成远程代码执行。漏洞利用需要条件竞争，对网络以及机器性能环境等有一定要求。
- 利用成功后 Windows 主机可能执行指定命令或访问上传的 JSP 文件。
- 代码中注释的部分是原始计算器验证逻辑，当前版本直接写入 JSP Shell，与 CNVD-2020-10487 (AJP 协议本地文件包含漏洞) 一样使用哥斯拉 JSP 文件。
  - 影响版本:
  - Apache Tomcat 11.0.0-M1 到 11.0.1
  - Apache Tomcat 10.1.1.0-M1 到 10.1.33
  - Apache Tomcat 9.0.0.M1 到 9.0.97

## 使用方法

1. 准备包含 URL、用户名和密码的文本文件，分别命名为 `urls.txt`、`user.txt` 和 `passwd.txt`，放在 `data/` 目录下。
2. `data/urls.txt` 保存格式：`http://127.0.0.1:8080` 或 `http://127.0.0.1:8080/manager/html`，脚本会自行判断处理。
3. 在 `config.yaml` 中配置文件路径和其他设置；将 JSP 载荷放到 `data/shell.jsp` 并通过 `files.shell_file` 引用。
4. 运行脚本，将会在 `success.txt` 文件中记录成功利用漏洞信息。

```bash
python TomcatScan.py
```

常用命令行参数：

```bash
python TomcatScan.py -c config.yaml --no-proxy   # 禁用代理
python TomcatScan.py -c config.yaml --proxy      # 使用配置文件中的 proxies
```

未传入 `--proxy/--no-proxy` 时，交互终端会询问是否使用代理；非交互环境默认不使用代理。

## 配置文件

配置文件 `config.yaml` 包含了项目的各项配置参数，用户可以根据需要进行修改。主要配置项包括：

- `files`: 文件路径配置（含 `shell_file`）
- `thread_pool`: 线程池配置
- `retry`: 重试机制配置
- `cnvd_2020_10487`: CNVD-2020-10487 漏洞检测配置
- `CVE-2024-50379`: CVE-2024-50379 检测开关与默认端口
- `proxies`: 代理配置（按需取消注释并填写，仓库中不再内置第三方代理地址）

## 常见问题

### Q: 如何解决 SSL 证书验证失败的问题？

A: 在 `TomcatScan.py` 中，部分 HTTP 请求设置了 `verify=False` 来忽略 SSL 证书验证。如果需要启用 SSL 验证，请移除该参数或设置为 `True`。

### Q: 如何提高检测效率？

A: 可以通过调整 `config.yaml` 中的 `thread_pool` 和 `retry` 配置来优化线程池大小和重试策略，从而提高检测效率。

### Q: 如何调试日志？

A: 日志级别默认为 `INFO`，可以在 `TomcatScan.py` 中调整 `logging.basicConfig` 的 `level` 参数来控制日志级别。例如：

```python
logging.basicConfig(level=logging.DEBUG, format='%(message)s')
```

## 支持漏洞

1. CNVD-2020-10487 (AJP 协议本地文件包含) 漏洞检测，支持灵活配置目标文件路径与判断条件。
2. CVE-2017-12615 文件上传漏洞的不同利用方式的检测。
3. CVE-2024-50379 条件竞争致远程代码执行漏洞检测（可在配置中开关）。
4. 弱口令爆破成功后自动配置 WAR 进行 getshell。

---

## 免杀

* 在配置文件中使用的免杀 JSP 代码使用了混淆代码、加密与解密、动态加载、环境检测四种方法来进行免杀。

## 其他功能and作者语

1. 引入配置文件，使得调整参数更加灵活。
2. 增加处理登录时无法访问 URL 的情况，并在重试次数达到顶点时（默认 5 次）将 URL 从待检测列表中排除。
3. 在上传成功或失败后删除 WAR 文件与 JSP 文件，避免磁盘空间浪费。
4. 增加上传失败时重试机制（默认 10 次），避免网络问题或服务器偶尔响应慢导致上传失败。
5. 使用随机生成的文件名增加脚本的灵活性和隐蔽性。
6. 自定义 WebShell 默认使用 Godzilla 马，连接密码 `pass`，加密密钥 `xc`。
7. 动态调整线程池大小：根据用户名和密码的组合队列计算调整线程池大小。
8. 使用的 Tomcat 版本为 apache-tomcat-8.5.31，哥斯拉为最新版 [godzilla：https://github.com/BeichenDream/Godzilla/releases/tag/v4.0.1-godzilla](https://github.com/BeichenDream/Godzilla/releases/tag/v4.0.1-godzilla)。
9. 项目中的字典较为简单，各位可以自行配置。
10. CNVD-2020-10487 和 CVE-2020-1938 是同一个安全漏洞的不同命名。
