# -*- coding: utf-8 -*-
# @File    : http_client.py
# @Project : TomcatScan
"""统一 HTTP 客户端：集中管理 TLS 校验、代理、超时与线程本地 Session。"""

import logging
import threading

import requests
import urllib3

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10
_UNSET = object()


class HttpClient:
    """
    全局共享的 HTTP 客户端封装。

    所有请求统一走这里，保证 verify / proxies / timeout 一致生效，
    避免部分检测绕过代理或误用全局 SSL 上下文。
    """

    def __init__(self, verify=True, proxies=None, timeout=DEFAULT_TIMEOUT):
        """
        参数:
            verify (bool | str): True 校验证书；False 关闭校验（需显式选择）；str 为 CA 证书路径
            proxies (dict | None): requests 代理字典
            timeout (int | float): 默认请求超时时间（秒）
        """
        self.verify = verify
        self.proxies = dict(proxies) if proxies else None
        self.timeout = timeout
        self._local = threading.local()
        if verify is False:
            # 仅在显式关闭校验时屏蔽对应告警，不修改 ssl 默认上下文
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @classmethod
    def from_config(cls, config, proxies=_UNSET, insecure=False):
        """
        根据配置与命令行选项构建客户端。

        参数:
            config (dict): 全局配置
            proxies (dict | None): 显式代理配置；未传入时回退到 config['proxies']
            insecure (bool): 命令行 --insecure，显式关闭 HTTPS 证书校验

        返回:
            HttpClient: 客户端实例
        """
        http_cfg = (config or {}).get('http') or {}
        ca_bundle = http_cfg.get('ca_bundle') or ''
        verify_cfg = http_cfg.get('verify_tls', True)
        timeout = http_cfg.get('timeout', DEFAULT_TIMEOUT)
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            timeout = DEFAULT_TIMEOUT

        if proxies is _UNSET:
            proxies = (config or {}).get('proxies') or None
        elif not proxies:
            proxies = None

        if insecure:
            verify = False
        elif ca_bundle:
            verify = ca_bundle
        else:
            verify = bool(verify_cfg)
        return cls(verify=verify, proxies=proxies, timeout=timeout)

    def _session(self):
        """返回当前线程独占的 requests.Session。"""
        session = getattr(self._local, 'session', None)
        if session is None:
            session = requests.Session()
            self._local.session = session
        return session

    def request(self, method, url, **kwargs):
        """
        发送 HTTP 请求，未显式指定的 verify/proxies/timeout 使用客户端默认值。

        参数:
            method (str): HTTP 方法
            url (str): 请求地址
            **kwargs: 传递给 requests 的其他参数

        返回:
            requests.Response: 响应对象
        """
        kwargs.setdefault('verify', self.verify)
        kwargs.setdefault('timeout', self.timeout)
        if self.proxies is not None:
            kwargs.setdefault('proxies', self.proxies)
        session = self._session()
        try:
            return session.request(method, url, **kwargs)
        finally:
            # 每个请求结束后清空线程本地 Cookie，避免不同凭据/请求之间串扰
            session.cookies.clear()

    def get(self, url, **kwargs):
        """发送 GET 请求。"""
        return self.request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        """发送 POST 请求。"""
        return self.request('POST', url, **kwargs)

    def put(self, url, **kwargs):
        """发送 PUT 请求。"""
        return self.request('PUT', url, **kwargs)
