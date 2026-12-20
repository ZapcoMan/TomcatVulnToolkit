# -*- coding: utf-8 -*-
"""扫描器核心逻辑单元测试：配置校验、临时文件、检测判定、代理/TLS 与异常隔离。

所有网络验证仅在 127.0.0.1 本地临时 HTTP 服务上进行。
"""

import base64
import copy
import io
import os
import re
import ssl
import struct
import tempfile
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import TomcatScan as ts
import pocs.cve_2024_50379 as cve
from common.common import get_shell_content
from common.http_client import HttpClient
from common.scan_utils import (
    adjust_thread_pool_size,
    build_probe_jsp,
    clean_url,
    filter_valid_urls,
    generate_random_string,
    mask_credential,
    validate_config,
)
from common.war import cleanup_war, generate_war, get_probe_info


def start_server(handler_cls):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def make_test_config():
    cfg = copy.deepcopy(ts.load_config('config.yaml'))
    cfg['files']['shell_file_content'] = '<%-- unit test shell payload --%>'
    cfg['retry']['check_weak_password'] = {'max_retries': 1, 'retry_delay': 0}
    cfg['retry']['deploy_godzilla_war'] = {'max_retries': 1, 'retry_delay': 0}
    cfg['thread_pool'] = {'max_workers_limit': 4, 'min_workers': 1, 'combination_per_thread': 10}
    cfg['cnvd_2020_10487'] = {'port': 1, 'file_path': 'WEB-INF/web.xml', 'lfi_check': 'Welcome to Tomcat'}
    cfg['CVE-2024-50379'] = {
        'enabled': True, 'port': 8080, 'workers': 2, 'race_rounds': 3,
        'request_timeout': 1, 'round_delay': 0.0,
    }
    cfg['http'] = {'verify_tls': True, 'ca_bundle': '', 'timeout': 2}
    return cfg


class RedirectLoginHandler(BaseHTTPRequestHandler):
    """模拟 302 跳转到普通 200 登录页，用于验证弱口令误报修复。"""

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith('/login'):
            body = b'<html>login page</html>'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(302)
            self.send_header('Location', '/login')
            self.send_header('Content-Length', '0')
            self.end_headers()


def make_manager_handler():
    state = {'deployed': {}, 'probe_ok': True, 'upload_calls': 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body=b'', headers=None):
            self.send_response(code)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _auth_ok(self):
            expected = 'Basic ' + base64.b64encode(b'admin:secret').decode('ascii')
            return self.headers.get('Authorization') == expected

        def do_GET(self):
            path = self.path.split('?')[0]
            if path == '/manager/html':
                if not self._auth_ok():
                    self._send(401)
                    return
                body = (b'<html><title>Tomcat Web Application Manager</title>'
                        b'<form method="POST" enctype="multipart/form-data">'
                        b'<input type="file" name="deployWar"></form></html>')
                self._send(200, body, {'Set-Cookie': 'JSESSIONID=TESTJSESSIONID; Path=/'})
                return
            if path in state['deployed']:
                content = state['deployed'][path]
                match = re.search(rb'out\.print\("([^"]+)"\)', content)
                if match:
                    body = match.group(1) if state['probe_ok'] else b'probe mismatch'
                else:
                    body = content
                self._send(200, body)
                return
            self._send(404)

        def do_POST(self):
            path = self.path.split('?')[0]
            if path != '/manager/html/upload':
                self._send(404)
                return
            if not self._auth_ok() or 'JSESSIONID=TESTJSESSIONID' not in self.headers.get('Cookie', ''):
                self._send(401)
                return
            length = int(self.headers.get('Content-Length', '0') or 0)
            raw = self.rfile.read(length)
            state['upload_calls'] += 1
            match = re.search(rb'filename="([0-9a-f]{8})\.war"', raw)
            start, eocd = raw.find(b'PK\x03\x04'), raw.rfind(b'PK\x05\x06')
            if not match or start < 0 or eocd < 0:
                self._send(400)
                return
            ctx = match.group(1).decode('ascii')
            end = eocd + 22 + struct.unpack('<H', raw[eocd + 20:eocd + 22])[0]
            try:
                with zipfile.ZipFile(io.BytesIO(raw[start:end])) as zf:
                    for name in zf.namelist():
                        state['deployed'][f'/{ctx}/{name}'] = zf.read(name)
            except zipfile.BadZipFile:
                self._send(400)
                return
            self._send(200, b'OK')

    return state, Handler


def make_put_store_handler(always_200_body=None):
    state = {'store': {}, 'put_bodies': [], 'get_paths': []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        @staticmethod
        def _logical(path):
            p = path.split('?')[0]
            if p.endswith('/') and p != '/':
                p = p[:-1]
            p = p.replace('%20', '')
            if p.endswith('::$DATA'):
                p = p[:-len('::$DATA')]
            return p

        def do_PUT(self):
            length = int(self.headers.get('Content-Length', '0') or 0)
            body = self.rfile.read(length)
            state['put_bodies'].append((self.path, body))
            state['store'][self._logical(self.path)] = body
            self.send_response(201)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_GET(self):
            state['get_paths'].append(self.path)
            if always_200_body is not None:
                body = always_200_body
                self.send_response(200)
            else:
                body = state['store'].get(self._logical(self.path))
                self.send_response(200 if body is not None else 404)
                body = body or b''
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return state, Handler


def make_race_handler(vulnerable):
    state = {'store': {}}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_PUT(self):
            length = int(self.headers.get('Content-Length', '0') or 0)
            body = self.rfile.read(length)
            with lock:
                state['store'][self.path] = body
            self.send_response(201)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_GET(self):
            with lock:
                body = state['store'].get(self.path)
            if vulnerable and body is not None:
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                fallback = b'<html>not a shell</html>'
                self.send_response(200 if not vulnerable else 404)
                self.send_header('Content-Length', str(len(fallback)))
                self.end_headers()
                self.wfile.write(fallback)

    return state, Handler


class ConfigAndUtilityTests(unittest.TestCase):
    def test_real_config_valid(self):
        cfg = ts.load_config('config.yaml')
        self.assertTrue(validate_config(cfg))
        self.assertEqual(len(get_shell_content(cfg)), 56781)

    def test_validate_config_rejects_missing_or_bad_values(self):
        base = ts.load_config('config.yaml')
        cases = []
        c = copy.deepcopy(base); c.pop('cnvd_2020_10487'); cases.append(c)
        c = copy.deepcopy(base); c['retry']['check_weak_password'].pop('max_retries'); cases.append(c)
        c = copy.deepcopy(base); c['thread_pool']['combination_per_thread'] = 0; cases.append(c)
        c = copy.deepcopy(base); c['thread_pool']['max_workers_limit'] = 0; cases.append(c)
        c = copy.deepcopy(base); c['thread_pool']['min_workers'] = 999; cases.append(c)
        c = copy.deepcopy(base); c['CVE-2024-50379']['enabled'] = 'yes'; cases.append(c)
        c = copy.deepcopy(base); c['CVE-2024-50379']['port'] = 70000; cases.append(c)
        c = copy.deepcopy(base); c['http']['timeout'] = 0; cases.append(c)
        c = copy.deepcopy(base); c['proxies'] = {}; cases.append(c)
        for bad in cases:
            with self.assertLogs('common.scan_utils', level='ERROR'):
                self.assertFalse(validate_config(bad))

    def test_adjust_thread_pool_size_guards(self):
        self.assertEqual(adjust_thread_pool_size(0, 500, 100, 40), 100)
        # ceil(1000/40)=25，但受 min_workers=100 托底
        self.assertEqual(adjust_thread_pool_size(1000, 500, 100, 40), 100)
        self.assertEqual(adjust_thread_pool_size(10000, 500, 100, 40), 250)
        with self.assertRaises(ValueError):
            adjust_thread_pool_size(10, 500, 100, 0)
        with self.assertRaises(ValueError):
            adjust_thread_pool_size(10, 50, 100, 40)

    def test_url_helpers_and_random_names(self):
        self.assertEqual(clean_url('http://127.0.0.1:8080/manager/html/'), 'http://127.0.0.1:8080')
        self.assertEqual(clean_url('http://host/tomcat'), 'http://host/tomcat')
        self.assertEqual(filter_valid_urls(['example.com', 'ftp://x', 'http://127.0.0.1:8080', 'bad://']),
                         ['http://example.com', 'http://127.0.0.1:8080'])
        names = {generate_random_string() for _ in range(30)}
        self.assertTrue(all(re.fullmatch(r'[0-9a-f]{8}', n) for n in names))
        self.assertGreater(len(names), 25)
        self.assertEqual(mask_credential('admin', 'secret'), 'admin:***')

    def test_detect_and_check_isolates_stage_errors(self):
        cfg = make_test_config()
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, 'out.txt')
            with mock.patch.object(ts, 'check_cve_2017_12615_and_cnvd_2020_10487',
                                   side_effect=RuntimeError('boom1')), \
                 mock.patch.object(ts, 'check_cve_2024_50379', side_effect=RuntimeError('boom2')), \
                 mock.patch.object(ts, 'check_weak_password', return_value=None) as weak:
                with self.assertLogs('TomcatScan', level='ERROR') as logs:
                    ts.detect_and_check('http://127.0.0.1:1', ['u'], ['p'], out, cfg, None,
                                        HttpClient(), None)
                weak.assert_called_once()
                text = '\n'.join(logs.output)
                self.assertIn('CVE-2017-12615', text)
                self.assertIn('CVE-2024-50379', text)

    def test_main_isolates_future_exception(self):
        cfg = make_test_config()
        with tempfile.TemporaryDirectory() as td:
            urls = os.path.join(td, 'urls.txt'); users = os.path.join(td, 'u.txt')
            pwds = os.path.join(td, 'p.txt'); out = os.path.join(td, 'out.txt')
            open(urls, 'w', encoding='utf-8').write('http://127.0.0.1:9\nhttp://127.0.0.1:10\n')
            open(users, 'w', encoding='utf-8').write('u\n')
            open(pwds, 'w', encoding='utf-8').write('p\n')
            cfg['files'].update({'url_file': urls, 'user_file': users,
                                 'passwd_file': pwds, 'output_file': out})
            cfg_path = os.path.join(td, 'config.yaml')
            import yaml
            with open(cfg_path, 'w', encoding='utf-8') as f:
                yaml.safe_dump(cfg, f, allow_unicode=True)
            with mock.patch.object(ts, 'detect_and_check', side_effect=RuntimeError('task boom')):
                with self.assertLogs('TomcatScan', level='ERROR') as logs:
                    ts.main(['--config', cfg_path, '--no-proxy'])
                self.assertIn('单个 URL 检测任务异常', '\n'.join(logs.output))


class TlsAndProxyTests(unittest.TestCase):
    def test_pocs_import_does_not_override_ssl_context(self):
        self.assertIs(ssl._create_default_https_context, ssl.create_default_context)

    def test_http_client_config(self):
        cfg = make_test_config()
        client = HttpClient.from_config(cfg, proxies=None)
        self.assertTrue(client.verify)
        self.assertIsNone(client.proxies)
        self.assertFalse(HttpClient.from_config(cfg, proxies=None, insecure=True).verify)
        cfg_ca = copy.deepcopy(cfg); cfg_ca['http'] = {'verify_tls': True, 'ca_bundle': '/tmp/ca.pem', 'timeout': 5}
        self.assertEqual(HttpClient.from_config(cfg_ca, proxies=None).verify, '/tmp/ca.pem')
        cfg_off = copy.deepcopy(cfg); cfg_off['http'] = {'verify_tls': False, 'ca_bundle': '', 'timeout': 5}
        self.assertFalse(HttpClient.from_config(cfg_off, proxies=None).verify)
        cfg_proxy = copy.deepcopy(cfg); cfg_proxy['proxies'] = {'http': 'http://127.0.0.1:8888'}
        self.assertEqual(HttpClient.from_config(cfg_proxy).proxies, {'http': 'http://127.0.0.1:8888'})
        self.assertIsNone(HttpClient.from_config(cfg_proxy, proxies=None).proxies)


class WarPackagingTests(unittest.TestCase):
    def test_generate_war_uses_temp_dir_and_contains_probe(self):
        cfg = make_test_config()
        before = set(os.listdir('.'))
        war, ctx, shell_name = generate_war(cfg)
        self.assertIsNotNone(war)
        parent = os.path.dirname(os.path.abspath(war))
        self.assertTrue(os.path.basename(parent).startswith('tomcatscan_'))
        self.assertTrue(os.path.basename(war).startswith(ctx) and war.endswith('.war'))
        self.assertRegex(shell_name, r'^[0-9a-f]{8}\.jsp$')
        self.assertEqual(set(os.listdir(parent)), {os.path.basename(war)})
        with zipfile.ZipFile(war) as zf:
            names = set(zf.namelist())
            probe_name, token = get_probe_info(ctx)
            self.assertEqual(names, {shell_name, probe_name})
            self.assertIn(token.encode(), zf.read(probe_name))
        self.assertEqual(set(os.listdir('.')), before)
        cleanup_war(war)
        self.assertFalse(os.path.exists(parent))

    def test_generate_war_cleans_up_on_zip_failure(self):
        cfg = make_test_config()
        temp_root = tempfile.gettempdir()
        before = {n for n in os.listdir(temp_root) if n.startswith('tomcatscan_')}
        with mock.patch('common.war.zipfile.ZipFile', side_effect=OSError('simulated zip failure')):
            self.assertEqual(generate_war(cfg), (None, None, None))
        after = {n for n in os.listdir(temp_root) if n.startswith('tomcatscan_')}
        self.assertEqual(before, after)


class DetectionTests(unittest.TestCase):
    def test_weak_password_redirect_false_positive_is_rejected(self):
        srv, base = start_server(RedirectLoginHandler)
        try:
            cfg = make_test_config()
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, 'out.txt')
                result = ts.check_weak_password(base, ['admin'], ['wrongpass'], out, 1, 0, cfg)
                self.assertEqual(result, (base, None, None))
                self.assertFalse(os.path.exists(out))
        finally:
            srv.shutdown(); srv.server_close()

    def test_weak_password_success_and_webshell_probe(self):
        state, handler = make_manager_handler()
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, 'out.txt')
                with self.assertLogs('TomcatScan', level='INFO') as logs:
                    result = ts.check_weak_password(base, ['admin'], ['wrongpass', 'secret'], out, 1, 0, cfg)
                self.assertEqual(result, (f"{base}/manager/html", 'admin', 'secret'))
                text = '\n'.join(logs.output)
                self.assertIn('admin:***', text)
                self.assertNotIn('admin:secret', text)
                self.assertNotIn('wrongpass', text)
                with open(out, encoding='utf-8') as f:
                    content = f.read()
                self.assertIn('admin:secret', content)
                self.assertIn('- Webshell:', content)
                self.assertEqual(state['upload_calls'], 1)
        finally:
            srv.shutdown(); srv.server_close()

    def test_deploy_war_requires_probe_token(self):
        state, handler = make_manager_handler()
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, 'out.txt')
                war, ctx, shell_name = generate_war(cfg)
                war_dir = os.path.dirname(os.path.abspath(war))
                ok = ts.deploy_godzilla_war(base, 'admin', 'secret', war, ctx, shell_name, out, 1, 0,
                                            HttpClient(verify=True, timeout=2))
                self.assertTrue(ok)
                self.assertFalse(os.path.exists(war_dir))
                with open(out, encoding='utf-8') as f:
                    self.assertIn('- Webshell:', f.read())

                state['probe_ok'] = False
                out2 = os.path.join(td, 'out2.txt')
                war2, ctx2, shell2 = generate_war(cfg)
                ok2 = ts.deploy_godzilla_war(base, 'admin', 'secret', war2, ctx2, shell2, out2, 1, 0,
                                             HttpClient(verify=True, timeout=2))
                self.assertFalse(ok2)
                self.assertFalse(os.path.exists(out2))
                self.assertFalse(os.path.exists(os.path.dirname(os.path.abspath(war2))))
        finally:
            srv.shutdown(); srv.server_close()

    def test_cve_2017_rejects_200_without_token(self):
        state, handler = make_put_store_handler(always_200_body=b'error page')
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            ok, vuln_type, hit = ts.check_cve_2017_12615_and_cnvd_2020_10487(base, cfg)
            self.assertEqual((ok, vuln_type, hit), (False, None, None))
            self.assertEqual(len(state['put_bodies']), 3)
            self.assertTrue(all(b'out.print' in body for _, body in state['put_bodies']))
        finally:
            srv.shutdown(); srv.server_close()

    def test_cve_2017_token_probe_then_shell_upload(self):
        state, handler = make_put_store_handler()
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            ok, vuln_type, hit = ts.check_cve_2017_12615_and_cnvd_2020_10487(base, cfg)
            self.assertTrue(ok)
            self.assertEqual(vuln_type, 'CVE-2017-12615')
            self.assertRegex(hit, r'/[0-9a-f]{8}\.jsp$')
            self.assertEqual(len(state['put_bodies']), 2)
            self.assertIn(b'out.print', state['put_bodies'][0][1])
            self.assertEqual(state['put_bodies'][1][1], cfg['files']['shell_file_content'].encode('utf-8'))
        finally:
            srv.shutdown(); srv.server_close()

    def test_cve_2024_rejects_plain_200(self):
        state, handler = make_race_handler(vulnerable=False)
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            ok, vuln_type, hit = cve.check_cve_2024_50379(base, cfg)
            self.assertEqual((ok, vuln_type, hit), (False, None, None))
        finally:
            srv.shutdown(); srv.server_close()

    def test_cve_2024_token_probe_hit_with_shared_executor(self):
        state, handler = make_race_handler(vulnerable=True)
        srv, base = start_server(handler)
        try:
            cfg = make_test_config()
            with ThreadPoolExecutor(max_workers=2) as executor:
                ok, vuln_type, hit = cve.check_cve_2024_50379(base, cfg, executor=executor)
            self.assertTrue(ok)
            self.assertEqual(vuln_type, 'CVE-2024-50379')
            self.assertRegex(hit, r'^http://127\.0\.0\.1:\d+/[0-9a-f]{8}\.Jsp$')
            self.assertTrue(any(b'out.print' in body for body in state['store'].values()))
        finally:
            srv.shutdown(); srv.server_close()

    def test_cve_2024_skips_when_disabled_or_payload_empty(self):
        cfg = make_test_config()
        cfg['CVE-2024-50379']['enabled'] = False
        self.assertEqual(cve.check_cve_2024_50379('http://127.0.0.1:1', cfg), (False, None, None))
        cfg2 = make_test_config()
        cfg2['files']['shell_file_content'] = ''
        with self.assertLogs(level='ERROR') as logs:
            self.assertEqual(cve.check_cve_2024_50379('http://127.0.0.1:1', cfg2), (False, None, None))
        self.assertIn('shell 载荷', '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
