# -*- coding: utf-8 -*-
# @File    : scan_utils.py
# @Project : TomcatScan
"""扫描器通用工具：配置加载与校验、文件读取、URL 清理、日志与结果写入、CLI 参数。"""

import argparse
import logging
import os
import secrets
import sys
import threading
from urllib.parse import urlparse

import yaml

from common.common import get_shell_content

logger = logging.getLogger(__name__)

# 多线程写结果文件时使用的互斥锁
_OUTPUT_LOCK = threading.Lock()


def configure_logging(level=logging.INFO):
    """仅由入口调用，避免模块导入时修改调用方日志配置。"""
    logging.basicConfig(level=level, format='%(message)s')


def load_config(config_file):
    """
    从指定的YAML配置文件中加载配置。

    参数:
        config_file (str): 配置文件路径

    返回:
        dict: 加载的配置字典
    """
    with open(config_file, 'r', encoding='utf-8') as file:
        return yaml.safe_load(file)


def load_file(file_path):
    """
    读取指定文件内容并返回一个包含每行内容的列表。
    自动跳过空行和以 # 开头的注释行。

    参数:
        file_path (str): 文件路径

    返回:
        list: 每行的内容组成的列表
    """
    if not os.path.isfile(file_path):
        logger.error("文件 %s 不存在", file_path)
        return []
    with open(file_path, 'r', encoding='utf-8-sig') as file:
        return [line.strip() for line in file if line.strip() and not line.strip().startswith('#')]


def filter_valid_urls(urls):
    """
    过滤非法 URL；缺省协议时补全为 http://。

    参数:
        urls (list[str]): 原始 URL 列表

    返回:
        list[str]: 合法且带协议的 URL 列表
    """
    valid = []
    for raw in urls:
        candidate = raw if '://' in raw else f"http://{raw}"
        parsed = urlparse(candidate)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            logger.warning("[!] 跳过无效 URL: %s", raw)
            continue
        valid.append(candidate)
    return valid


def clean_url(url):
    """
    清理URL：去除首尾空白与末尾斜杠，并移除末尾的 /manager/html 后缀。
    注意：不能使用 str.rstrip('/manager/html')，它按字符集合裁剪会误伤路径。

    参数:
        url (str): 原始URL

    返回:
        str: 清理后的URL
    """
    cleaned = (url or "").strip().rstrip('/')
    suffix = '/manager/html'
    if cleaned.endswith(suffix):
        cleaned = cleaned[:-len(suffix)].rstrip('/')
    return cleaned


def append_output(output_file, line):
    """
    线程安全地向结果文件追加一行内容；新建文件时使用 0600 权限。

    参数:
        output_file (str): 输出文件路径
        line (str): 待写入的一行内容
    """
    with _OUTPUT_LOCK:
        fd = os.open(output_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(line if line.endswith('\n') else line + '\n')
        if os.name == 'posix':
            try:
                os.chmod(output_file, 0o600)
            except OSError:
                pass


def generate_random_string(length=8):
    """
    生成指定长度的随机十六进制字符串。

    参数:
        length (int): 字符串长度，默认为8

    返回:
        str: 由 0-9a-f 组成的随机字符串
    """
    return secrets.token_hex((length + 1) // 2)[:length]


def mask_secret(value):
    """对日志中的敏感字段（如密码）做掩码。"""
    return "***" if value not in (None, "") else ""


def mask_credential(username, password):
    """返回日志使用的脱敏凭据文本。"""
    return f"{username}:{mask_secret(password)}"


def build_probe_jsp(token):
    """
    构造带唯一标记的 JSP 探针，用于验证上传后的 JSP 能被执行。

    参数:
        token (str): 随机唯一标记

    返回:
        str: JSP 探针内容
    """
    return f'<%out.print("{token}");%>'


def adjust_thread_pool_size(combination_count, max_workers_limit, min_workers, combination_per_thread):
    """
    根据用户名和密码组合总数动态调整线程池大小。

    参数:
        combination_count (int): 用户名和密码组合总数
        max_workers_limit (int): 线程池最大限制
        min_workers (int): 线程池最小值
        combination_per_thread (int): 每个线程处理的组合数

    返回:
        int: 调整后的线程池大小
    """
    for name, value in (
        ('min_workers', min_workers),
        ('max_workers_limit', max_workers_limit),
        ('combination_per_thread', combination_per_thread),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} 必须为正整数")
    if min_workers > max_workers_limit:
        raise ValueError("min_workers 不能大于 max_workers_limit")
    if combination_count <= 0:
        return min_workers
    calculated_workers = max(
        (combination_count + combination_per_thread - 1) // combination_per_thread,
        min_workers,
    )
    workers = min(calculated_workers, max_workers_limit)
    logger.info("根据用户名和密码组合总数 %s 调整线程池大小为 %s", combination_count, workers)
    return workers


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_port(value, label):
    if not _is_int(value) or not 1 <= value <= 65535:
        logger.error("配置校验失败：%s 必须为 1-65535 的整数", label)
        return False
    return True


def validate_config(config):
    """
    验证配置文件：section、字段、类型与取值范围。

    参数:
        config (dict): 配置字典

    返回:
        bool: 配置是否有效
    """
    if not isinstance(config, dict):
        logger.error("配置文件内容为空或格式错误")
        return False

    required_fields = {
        'files': ['url_file', 'user_file', 'passwd_file', 'output_file', 'shell_file_content'],
        'retry': ['check_weak_password', 'deploy_godzilla_war'],
        'thread_pool': ['max_workers_limit', 'min_workers', 'combination_per_thread'],
        'cnvd_2020_10487': ['port', 'file_path', 'lfi_check'],
        'CVE-2024-50379': ['enabled', 'port'],
    }

    for section, fields in required_fields.items():
        if section not in config or not isinstance(config[section], dict):
            logger.error("配置文件中缺少 %s 部分", section)
            return False
        for field in fields:
            if field not in config[section]:
                logger.error("配置文件中 %s 部分缺少 %s 字段", section, field)
                return False

    files_cfg = config['files']
    for key in ('url_file', 'user_file', 'passwd_file', 'output_file'):
        if not isinstance(files_cfg[key], str) or not files_cfg[key].strip():
            logger.error("配置校验失败：files.%s 必须为非空字符串", key)
            return False
    if not get_shell_content(config):
        logger.error("配置校验失败：files.shell_file_content 不能为空")
        return False

    for name in ('check_weak_password', 'deploy_godzilla_war'):
        retry_cfg = config['retry'].get(name)
        if not isinstance(retry_cfg, dict):
            logger.error("配置校验失败：retry.%s 必须为字典", name)
            return False
        if not _is_int(retry_cfg.get('max_retries')) or retry_cfg['max_retries'] < 1:
            logger.error("配置校验失败：retry.%s.max_retries 必须为正整数", name)
            return False
        if not _is_number(retry_cfg.get('retry_delay')) or retry_cfg['retry_delay'] < 0:
            logger.error("配置校验失败：retry.%s.retry_delay 必须为非负数", name)
            return False

    tp_cfg = config['thread_pool']
    for key, upper in (('max_workers_limit', 1000), ('min_workers', 1000), ('combination_per_thread', 1_000_000)):
        value = tp_cfg.get(key)
        if not _is_int(value) or not 1 <= value <= upper:
            logger.error("配置校验失败：thread_pool.%s 必须为 1-%s 的整数", key, upper)
            return False
    if tp_cfg['min_workers'] > tp_cfg['max_workers_limit']:
        logger.error("配置校验失败：thread_pool.min_workers 不能大于 max_workers_limit")
        return False

    cnvd_cfg = config['cnvd_2020_10487']
    if not _check_port(cnvd_cfg.get('port'), 'cnvd_2020_10487.port'):
        return False
    for key in ('file_path', 'lfi_check'):
        if not isinstance(cnvd_cfg.get(key), str) or not cnvd_cfg[key].strip():
            logger.error("配置校验失败：cnvd_2020_10487.%s 必须为非空字符串", key)
            return False

    cve_cfg = config['CVE-2024-50379']
    if not isinstance(cve_cfg.get('enabled'), bool):
        logger.error("配置校验失败：CVE-2024-50379.enabled 必须为布尔值")
        return False
    if not _check_port(cve_cfg.get('port'), 'CVE-2024-50379.port'):
        return False
    if 'workers' in cve_cfg and (not _is_int(cve_cfg['workers']) or not 1 <= cve_cfg['workers'] <= 64):
        logger.error("配置校验失败：CVE-2024-50379.workers 必须为 1-64 的整数")
        return False
    if 'race_rounds' in cve_cfg and (not _is_int(cve_cfg['race_rounds']) or cve_cfg['race_rounds'] < 1):
        logger.error("配置校验失败：CVE-2024-50379.race_rounds 必须为正整数")
        return False
    if 'request_timeout' in cve_cfg and (not _is_number(cve_cfg['request_timeout']) or cve_cfg['request_timeout'] <= 0):
        logger.error("配置校验失败：CVE-2024-50379.request_timeout 必须为正数")
        return False
    if 'round_delay' in cve_cfg and (not _is_number(cve_cfg['round_delay']) or cve_cfg['round_delay'] < 0):
        logger.error("配置校验失败：CVE-2024-50379.round_delay 必须为非负数")
        return False

    http_cfg = config.get('http')
    if http_cfg is not None:
        if not isinstance(http_cfg, dict):
            logger.error("配置校验失败：http 必须为字典")
            return False
        if 'verify_tls' in http_cfg and not isinstance(http_cfg['verify_tls'], bool):
            logger.error("配置校验失败：http.verify_tls 必须为布尔值")
            return False
        if 'ca_bundle' in http_cfg and not isinstance(http_cfg['ca_bundle'], str):
            logger.error("配置校验失败：http.ca_bundle 必须为字符串")
            return False
        if 'timeout' in http_cfg and (not _is_number(http_cfg['timeout']) or http_cfg['timeout'] <= 0):
            logger.error("配置校验失败：http.timeout 必须为正数")
            return False

    proxies = config.get('proxies')
    if proxies is not None and (not isinstance(proxies, dict) or not proxies):
        logger.error("配置校验失败：proxies 必须为非空字典或保持注释状态")
        return False

    return True


def parse_args(argv=None):
    """
    解析命令行参数。

    参数:
        argv (list, optional): 参数列表

    返回:
        argparse.Namespace: 解析结果
    """
    parser = argparse.ArgumentParser(description="Tomcat 漏洞检测工具")
    parser.add_argument("-c", "--config", default="config.yaml", help="配置文件路径，默认 config.yaml")
    parser.add_argument("--insecure", action="store_true",
                        help="显式关闭 HTTPS 证书校验（仅用于自签名靶场，默认开启校验）")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--proxy", action="store_true", help="使用配置文件中的代理")
    group.add_argument("--no-proxy", action="store_true", help="禁用代理")
    return parser.parse_args(argv)


def resolve_proxy(args, config):
    """
    决定是否使用代理：优先使用命令行参数，无参数时在交互终端中询问。

    参数:
        args (argparse.Namespace): 命令行参数
        config (dict): 配置字典

    返回:
        tuple: (proxies 配置或 None, 是否继续执行)
    """
    use_proxy = None
    if args.proxy:
        use_proxy = True
    elif args.no_proxy:
        use_proxy = False
    elif sys.stdin.isatty():
        while use_proxy is None:
            use_proxy_input = input("是否使用代理？(Y/N): ").strip().upper()
            if use_proxy_input in ['Y', 'N']:
                use_proxy = use_proxy_input == 'Y'
            else:
                logger.warning("输入无效，请输入 Y 或 N。")
    else:
        # 非交互环境默认不使用代理，避免阻塞
        use_proxy = False

    if not use_proxy:
        logger.info("[-] 不使用代理")
        return None, True

    proxies = config.get('proxies') or {}
    if not proxies:
        logger.error("配置文件中未配置 proxies 代理设置。")
        return None, False
    logger.info("[+] 使用代理: %s", proxies)
    return proxies, True
