# -*- coding: utf-8 -*-
# @Time    : 13 1月 2025 11:57 下午
# @Author  : codervibe
# @File    : Tomcat.py
# @Project : TomcatScan
import base64
import logging
import socket

from model.Tomcat.constants import prepare_ajp_forward_request
from model.ajp_forward_request import REQUEST_METHODS, AjpForwardRequest

logger = logging.getLogger(__name__)


class Tomcat:
    """
    Tomcat类用于建立与Tomcat服务器的连接，并执行HTTP请求。

    属性:
    - target_host: 目标主机地址。
    - target_port: 目标主机端口。
    - socket: 用于与Tomcat服务器通信的socket对象。
    - stream: 用于读取响应数据的文件对象。
    """

    def __init__(self, target_host, target_port, timeout=5.0):
        """
        初始化Tomcat类，建立与目标Tomcat服务器的连接。

        参数:
        - target_host: 目标主机地址。
        - target_port: 目标主机端口。
        - timeout: socket 连接与读写超时时间（秒），默认 5 秒。
        """
        self.target_host = target_host
        self.target_port = target_port

        # 创建并配置socket对象，设置超时避免目标不可达时无限挂起
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.settimeout(timeout)
        self.socket.connect((target_host, target_port))
        self.stream = self.socket.makefile("rb")

    def close(self):
        """关闭响应流与 socket 连接。"""
        try:
            if getattr(self, "stream", None) is not None:
                self.stream.close()
        finally:
            if getattr(self, "socket", None) is not None:
                self.socket.close()

    def perform_request(self, req_uri, headers=None, method='GET', user=None, password=None, attributes=None):
        """
        执行HTTP请求，并返回响应结果。

        参数:
        - req_uri: 请求的URI。
        - headers: 请求头字典。
        - method: HTTP方法，默认为GET。
        - user: 用户名，用于HTTP认证。
        - password: 密码，用于HTTP认证。
        - attributes: 附加属性列表。

        返回:
        - snd_hdrs_res: 响应头对象。
        - data_res: 响应数据对象列表。
        """
        self.req_uri = req_uri
        method_code = REQUEST_METHODS.get(method)
        if method_code is None:
            raise ValueError(f"不支持的 AJP 请求方法: {method!r}")
        # 准备转发请求
        self.forward_request = prepare_ajp_forward_request(self.target_host, self.req_uri,
                                                           method=method_code)

        # 设置认证信息（Python 3 需显式进行 Base64 编码）
        if user is not None and password is not None:
            credentials = f"{user}:{password}".encode("utf-8")
            self.forward_request.request_headers['SC_REQ_AUTHORIZATION'] = (
                "Basic " + base64.b64encode(credentials).decode("ascii")
            )
        # 设置请求头
        for name, value in (headers or {}).items():
            self.forward_request.request_headers[name] = value
        # 添加附加属性
        for attr in (attributes or []):
            self.forward_request.attributes.append(attr)
        # 发送请求并接收响应
        responses = self.forward_request.send_and_receive(self.socket, self.stream)
        # 如果没有收到任何响应，返回None
        if len(responses) == 0:
            return None, None
        # 第一个响应是头部信息
        snd_hdrs_res = responses[0]
        # 中间的所有响应都是数据部分
        data_res = responses[1:-1]
        # 如果数据部分为空，记录调试信息
        if len(data_res) == 0:
            logger.debug("AJP 响应无数据部分，响应头: %s", getattr(snd_hdrs_res, 'response_headers', None))
        # 返回头部信息和数据部分
        return snd_hdrs_res, data_res
