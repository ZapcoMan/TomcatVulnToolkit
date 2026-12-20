# -*- coding: utf-8 -*-
# @Time    : 14 1月 2025 12:46 上午
# @Author  : codervibe
# @File    : common.py
# @Project : TomcatScan
import logging
import secrets
import struct

logger = logging.getLogger(__name__)

# AJP 字符串长度为无符号 16 位，0xFFFF 表示 null 字符串
AJP_NULL_STRING = 0xFFFF


def unpack(stream, fmt):
    """
    解包字节流。

    参数:
        stream (io.BytesIO): 字节流
        fmt (str): 解包格式

    返回:
        tuple: 解包后的数据
    """
    size = struct.calcsize(fmt)
    buf = stream.read(size)
    return struct.unpack(fmt, buf)


def unpack_string(stream):
    """
    解包字符串（AJP 无符号 16 位长度）。

    参数:
        stream (io.BytesIO): 字节流

    返回:
        str | None: 解包后的字符串，null 字符串返回 None
    """
    size, = unpack(stream, ">H")
    if size == AJP_NULL_STRING:  # null string
        return None
    res, = unpack(stream, "%ds" % size)
    stream.read(1)  # \0
    return res.decode("utf-8", errors="replace")


def pack_string(s):
    """
    打包字符串，按 UTF-8 编码后的字节数写入长度信息。

    参数:
        s (str | bytes | None): 输入字符串

    返回:
        bytes: 打包后的字节数据
    """
    if s is None:
        return struct.pack(">H", AJP_NULL_STRING)
    data = s if isinstance(s, (bytes, bytearray)) else str(s).encode('utf-8')
    if len(data) >= AJP_NULL_STRING:
        raise ValueError(f"AJP 字符串过长: {len(data)} 字节")
    return struct.pack(">H", len(data)) + bytes(data) + b"\x00"


def get_random_user_agent():
    """
    获取随机的User-Agent。

    返回:
        str: 随机的User-Agent
    """
    # 定义一组常见的User-Agent，用于模拟不同的浏览器请求
    user_agents = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.131 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/93.0.4577.82 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Safari/605.1.15',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/94.0.4606.81 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.4638.69 Safari/537.36',
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/41.0.2227.0 Safari/537.36",
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36'
    ]
    return secrets.choice(user_agents)


def get_shell_content(config):
    """
    统一读取配置中的 JSP Shell 载荷内容（仅从 config.yaml 内嵌字段读取，不读取外部文件）。

    参数:
        config (dict): 全局配置字典

    返回:
        str: files.shell_file_content 中的载荷内容，未配置或为空时返回空字符串
    """
    files_cfg = (config or {}).get('files') or {}
    shell_content = files_cfg.get('shell_file_content') or ''
    if not shell_content:
        logger.error("[-] shell 载荷为空：请检查 config.yaml 中 files.shell_file_content 是否配置")
    return shell_content
