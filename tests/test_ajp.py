# -*- coding: utf-8 -*-
"""AJP 编解码与 Tomcat 连接层单元测试（不访问任何外部目标）。"""

import base64
import io
import struct
import unittest

from common.common import pack_string, unpack_string
from model.ajp_forward_request import AjpForwardRequest, POST, REQUEST_METHODS
from model.ajp_response import AjpResponse
from model.Tomcat.constants import prepare_ajp_forward_request
from model.Tomcat.Tomcat import Tomcat


def _pack_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw + b"\x00"


class FakeSocket:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data


class AjpCodecTests(unittest.TestCase):
    def test_pack_string_uses_utf8_byte_length(self):
        raw = pack_string("中文")
        declared = struct.unpack(">H", raw[:2])[0]
        self.assertEqual(declared, len("中文".encode("utf-8")))
        self.assertEqual(unpack_string(io.BytesIO(raw)), "中文")

    def test_null_string_roundtrip(self):
        raw = pack_string(None)
        self.assertEqual(raw, struct.pack(">H", 0xFFFF))
        self.assertIsNone(unpack_string(io.BytesIO(raw)))

    def test_large_string_over_32767(self):
        payload = "a" * 40000
        raw = pack_string(payload)
        self.assertEqual(struct.unpack(">H", raw[:2])[0], 40000)
        self.assertEqual(unpack_string(io.BytesIO(raw)), payload)

    def test_body_chunk_excludes_trailing_nul(self):
        data = b"Welcome to Tomcat"
        packet = (struct.pack(">HHb", 0x1234, len(data) + 3, AjpResponse.SEND_BODY_CHUNK)
                  + struct.pack(">H", len(data)) + data + b"\x00")
        response = AjpResponse.receive(io.BytesIO(packet))
        self.assertEqual(response.data, data)
        self.assertNotIn(b"\x00", response.data)

    def test_forward_request_roundtrip(self):
        original = prepare_ajp_forward_request("127.0.0.1", "/roundtrip", method=REQUEST_METHODS["GET"])
        parsed = AjpForwardRequest()
        parsed.parse(original.serialize())
        self.assertEqual(parsed.req_uri, "/roundtrip")
        self.assertEqual(parsed.protocol, "HTTP/1.1")
        self.assertEqual(parsed.server_port, 80)
        self.assertEqual(parsed.request_headers["SC_REQ_HOST"], "127.0.0.1")

    def test_post_raises_not_implemented(self):
        request = prepare_ajp_forward_request("127.0.0.1", "/post", method=POST)
        with self.assertRaises(NotImplementedError):
            request.send_and_receive(FakeSocket(), io.BytesIO(b""))

    def test_unexpected_response_packet_raises(self):
        request = prepare_ajp_forward_request("127.0.0.1", "/x", method=REQUEST_METHODS["GET"])
        body = b"abc"
        packet = (struct.pack(">HHb", 0x1234, len(body) + 3, AjpResponse.SEND_BODY_CHUNK)
                  + struct.pack(">H", len(body)) + body + b"\x00")
        with self.assertRaises(RuntimeError):
            request.send_and_receive(FakeSocket(), io.BytesIO(packet))


class TomcatConnectionTests(unittest.TestCase):
    def _make_tomcat(self, stream_bytes):
        tomcat = object.__new__(Tomcat)
        tomcat.target_host = "127.0.0.1"
        tomcat.target_port = 8009
        tomcat.socket = FakeSocket()
        tomcat.stream = io.BytesIO(stream_bytes)
        return tomcat

    def test_basic_auth_header_is_base64(self):
        header_payload = struct.pack(">H", 200) + _pack_str("OK") + struct.pack(">H", 0)
        headers_pkt = (struct.pack(">HHb", 0x1234, len(header_payload), AjpResponse.SEND_HEADERS)
                       + header_payload)
        end_pkt = struct.pack(">HHb", 0x1234, 1, AjpResponse.END_RESPONSE) + b"\x01"
        tomcat = self._make_tomcat(headers_pkt + end_pkt)
        headers, data = tomcat.perform_request("/auth", user="admin", password="s3cret")
        self.assertEqual(headers.http_status_code, 200)
        self.assertEqual(data, [])
        self.assertIn(base64.b64encode(b"admin:s3cret"), tomcat.socket.sent)

    def test_unknown_method_raises_value_error(self):
        tomcat = self._make_tomcat(b"")
        with self.assertRaises(ValueError):
            tomcat.perform_request("/x", method="PATCH")


if __name__ == "__main__":
    unittest.main()
