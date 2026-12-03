"""认证测试：密码哈希、会话、接口访问控制。"""
import http.cookiejar
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, ".")

# 测试用低迭代数加速（哈希逻辑与生产一致，只是代价更小）
os.environ.setdefault("SBM_PBKDF2_ITERATIONS", "1000")

from sbm import auth, config  # noqa: E402
from sbm.db import DB  # noqa: E402
from sbm.server import create_server  # noqa: E402
from sbm.store import Store  # noqa: E402


class TestPasswordHash(unittest.TestCase):
    def test_hash_and_verify(self):
        stored = auth.hash_password("correct horse")
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))
        self.assertNotIn("correct horse", stored)
        self.assertTrue(auth.verify_password("correct horse", stored))
        self.assertFalse(auth.verify_password("wrong", stored))

    def test_salt_is_random(self):
        a = auth.hash_password("same")
        b = auth.hash_password("same")
        self.assertNotEqual(a, b)
        self.assertTrue(auth.verify_password("same", a))
        self.assertTrue(auth.verify_password("same", b))

    def test_malformed_hash_rejected(self):
        for bad in ["", "garbage", "pbkdf2_sha256$abc", "md5$1$s$h", None]:
            self.assertFalse(auth.verify_password("x", bad))


class TestSessionStore(unittest.TestCase):
    def test_create_and_validate(self):
        s = auth.SessionStore(ttl=60)
        t = s.create()
        self.assertTrue(s.valid(t))
        self.assertFalse(s.valid("nope"))
        self.assertFalse(s.valid(None))
        s.revoke(t)
        self.assertFalse(s.valid(t))

    def test_expiry(self):
        s = auth.SessionStore(ttl=0)
        t = s.create()
        time.sleep(0.01)
        self.assertFalse(s.valid(t))

    def test_revoke_all(self):
        s = auth.SessionStore(ttl=60)
        toks = [s.create() for _ in range(3)]
        s.revoke_all()
        for t in toks:
            self.assertFalse(s.valid(t))


class TestAuthHTTP(unittest.TestCase):
    server = None
    base = ""
    dbfile = ""

    @classmethod
    def setUpClass(cls):
        config.ensure_dirs()
        cls.dbfile = os.path.join(config.DATA_DIR, f"test_auth_{os.getpid()}.db")
        store = Store(DB(cls.dbfile))
        cls.server = create_server("127.0.0.1", 0, store)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server.store.db.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(cls.dbfile + suffix)
            except OSError:
                pass

    def _client(self):
        """带 Cookie 的客户端。"""
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        return opener, jar

    def _req(self, opener, method, path, body=None, follow=True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        op = opener if follow else urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(opener.handlers and http.cookiejar.CookieJar() or http.cookiejar.CookieJar()),
            NoRedirect)
        resp = None
        for attempt in range(3):
            try:
                resp = op.open(req, timeout=10)
                break
            except urllib.error.HTTPError as e:
                resp = e  # HTTPError 本身就是响应对象（.code / .read()），不重试
                break
            except urllib.error.URLError as e:
                # Windows 高频短连接偶发端口占用（TIME_WAIT），瞬态错误重试即可
                reason = getattr(e, "reason", None)
                if (isinstance(reason, OSError)
                        and getattr(reason, "errno", None) in (98, 10048)
                        and attempt < 2):
                    time.sleep(0.2)
                    continue
                raise
        if resp is None:
            raise AssertionError("请求未产生响应")
        if isinstance(resp, urllib.error.HTTPError):
            raw = resp.read()
            try:
                return resp.code, json.loads(raw)
            except ValueError:
                return resp.code, raw
        with resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "json" in ctype:
                return resp.status, json.loads(raw)
            return resp.status, raw

    # ---------- 未设置密码时：应可自由访问 ----------
    def test_01_no_password_allows_access(self):
        opener, _ = self._client()
        status, r = self._req(opener, "GET", "/api/auth/status")
        self.assertEqual(status, 200)
        self.assertFalse(r["data"]["enabled"])
        status, r = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertTrue(r["ok"])

    def test_02_set_password(self):
        opener, _ = self._client()
        status, r = self._req(opener, "POST", "/api/auth/password",
                              {"username": "alice", "new_password": "s3cret-pass"})
        self.assertEqual(status, 200)
        # 改密后当前会话失效，需重新登录
        status, r = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 401)

    def test_03_anonymous_blocked(self):
        opener, _ = self._client()
        for path in ("/api/overview", "/api/nodes", "/api/subs", "/api/settings", "/api/exports"):
            status, _ = self._req(opener, "GET", path)
            self.assertEqual(status, 401, f"{path} 未登录时应返回 401")
        # 页面访问应重定向到登录页
        status, body = self._req(opener, "GET", "/", follow=False)
        self.assertIn(status, (301, 302, 303, 307, 308))

    def test_04_wrong_password_rejected(self):
        opener, jar = self._client()
        status, r = self._req(opener, "POST", "/api/auth/login",
                              {"username": "alice", "password": "wrong"})
        self.assertEqual(status, 401)
        self.assertEqual(len(list(jar)), 0, "失败登录不应下发 Cookie")

    def test_05_wrong_username_rejected(self):
        opener, _ = self._client()
        status, _ = self._req(opener, "POST", "/api/auth/login",
                              {"username": "bob", "password": "s3cret-pass"})
        self.assertEqual(status, 401)

    def test_06_login_success_and_access(self):
        opener, jar = self._client()
        status, r = self._req(opener, "POST", "/api/auth/login",
                              {"username": "alice", "password": "s3cret-pass"})
        self.assertEqual(status, 200)
        names = {c.name for c in jar}
        self.assertIn(auth.SESSION_COOKIE, names)
        status, r = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertTrue(r["ok"])
        status, r = self._req(opener, "GET", "/api/auth/status")
        self.assertTrue(r["data"]["authenticated"])

    def test_07_password_hash_never_leaks(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "s3cret-pass"})
        status, r = self._req(opener, "GET", "/api/settings")
        self.assertEqual(status, 200)
        blob = json.dumps(r, ensure_ascii=False)
        self.assertNotIn("pbkdf2_sha256", blob, "设置接口泄露了密码哈希")
        self.assertTrue(r["data"]["settings"]["auth.enabled"])

    def test_08_settings_put_cannot_set_auth(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "s3cret-pass"})
        # 试图通过设置接口直接改密码哈希应被忽略
        self._req(opener, "PUT", "/api/settings",
                  {"auth.password_hash": "hacked", "fetch_timeout": 20})
        opener2, _ = self._client()
        status, _ = self._req(opener2, "POST", "/api/auth/login",
                              {"username": "alice", "password": "s3cret-pass"})
        self.assertEqual(status, 200, "合法密码应仍可登录（哈希未被篡改）")

    def test_09_subscription_link_is_public(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "s3cret-pass"})
        status, r = self._req(opener, "POST", "/api/exports",
                              {"name": "测试导出", "target": "base64"})
        self.assertEqual(status, 200)
        token = r["data"]["token"]
        # 匿名客户端也能拉取订阅
        anon, _ = self._client()
        status, body = self._req(anon, "GET", f"/sub/{token}")
        self.assertEqual(status, 200)

    def test_10_logout_revokes_session(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "s3cret-pass"})
        status, _ = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 200)
        self._req(opener, "POST", "/api/auth/logout")
        status, _ = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 401)

    def test_11_change_password_requires_old(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "s3cret-pass"})
        status, _ = self._req(opener, "POST", "/api/auth/password",
                              {"old_password": "wrong", "new_password": "newpass123"})
        self.assertEqual(status, 403)
        status, _ = self._req(opener, "POST", "/api/auth/password",
                              {"old_password": "s3cret-pass", "new_password": "newpass123"})
        self.assertEqual(status, 200)
        # 旧密码失效、新密码可用
        c1, _ = self._client()
        s1, _ = self._req(c1, "POST", "/api/auth/login",
                          {"username": "alice", "password": "s3cret-pass"})
        self.assertEqual(s1, 401)
        c2, _ = self._client()
        s2, _ = self._req(c2, "POST", "/api/auth/login",
                          {"username": "alice", "password": "newpass123"})
        self.assertEqual(s2, 200)

    def test_12_short_password_rejected(self):
        opener, _ = self._client()
        self._req(opener, "POST", "/api/auth/login",
                  {"username": "alice", "password": "newpass123"})
        status, _ = self._req(opener, "POST", "/api/auth/password",
                              {"old_password": "newpass123", "new_password": "123"})
        self.assertEqual(status, 400)

    def test_13_static_assets_public_for_login_page(self):
        """静态资源必须免登录可访问，否则登录页会丢失样式。"""
        opener, _ = self._client()
        for path, marker in (("/style.css", b"--cyan"),
                             ("/app.js", b"loadOverview"),
                             ("/login", b"AUTHENTICATION REQUIRED")):
            status, body = self._req(opener, "GET", path, follow=False)
            self.assertEqual(status, 200, f"{path} 应可匿名访问")
            self.assertIn(marker, body, f"{path} 内容不正确")
        # 业务页面与接口仍需鉴权
        status, _ = self._req(opener, "GET", "/", follow=False)
        self.assertIn(status, (301, 302, 303, 307, 308))
        status, _ = self._req(opener, "GET", "/api/overview")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
