"""API 冒烟测试：启动真实 HTTP 服务，走一遍完整流程。"""
import base64
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, ".")

from sbm import config, yamlite  # noqa: E402
from sbm.db import DB  # noqa: E402
from sbm.server import create_server  # noqa: E402
from sbm.store import Store  # noqa: E402

# Windows 上高频短连接偶发端口占用（TIME_WAIT），属瞬态错误，重试即可
_TRANSIENT_ERRNOS = (98, 10048)  # EADDRINUSE(Linux) / WSAEADDRINUSE(Windows)


def _open_retry(req, timeout=10, attempts=3):
    """urlopen 带瞬态端口占用重试；HTTP 4xx/5xx（HTTPError）不重试。"""
    for attempt in range(attempts):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", None)
            if (isinstance(reason, OSError)
                    and getattr(reason, "errno", None) in _TRANSIENT_ERRNOS
                    and attempt < attempts - 1):
                time.sleep(0.2)
                continue
            raise
    raise RuntimeError("unreachable")

CONTENT = "\n".join([
    "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@192.0.2.1:443#香港01",
    "trojan://pw@jp.example.com:443?sni=example.com#日本02",
    ("vless://uuid-1@us.example.com:443?security=reality&sni=www.yahoo.com&fp=chrome"
     "&pbk=KEY&sid=AB&type=grpc&serviceName=grpc#美国03"),
])


class TestAPI(unittest.TestCase):
    server = None
    base = ""
    dbfile = ""

    @classmethod
    def setUpClass(cls):
        config.ensure_dirs()
        cls.dbfile = os.path.join(config.DATA_DIR, f"test_api_{os.getpid()}.db")
        store = Store(DB(cls.dbfile))
        cls.server = create_server("127.0.0.1", 0, store)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.serve_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.serve_thread.start()
        time.sleep(0.1)
        cls._req("PUT", "/api/settings", {
            "test_timeout": 0.5, "test_concurrency": 4,
            "clash.prepend_rules": ["DOMAIN,test.com,DIRECT"],
            "clash.append_rules": ["DOMAIN-SUFFIX,append.com,DIRECT"],
        })

    @classmethod
    def tearDownClass(cls):
        if cls.server:
            cls.server.shutdown()
            cls.server.server_close()
            cls.server.store.db.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(cls.dbfile + suffix)
            except OSError:
                pass

    @classmethod
    def _req(cls, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(cls.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        with _open_retry(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())

    @classmethod
    def _get_text(cls, path):
        with _open_retry(urllib.request.Request(cls.base + path), timeout=10) as resp:
            return resp.read().decode()

    def test_01_overview_empty(self):
        status, r = self._req("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertTrue(r["ok"])
        self.assertEqual(r["data"]["nodes"], 0)

    def test_02_manual_import(self):
        status, r = self._req("POST", "/api/subs/import", {"content": CONTENT, "name": "手动节点"})
        self.assertEqual(status, 200)
        self.assertEqual(r["data"]["added"], 3)
        status, r = self._req("GET", "/api/nodes")
        nodes = r["data"]
        self.assertEqual(len(nodes), 3)
        by_name = {n["name"]: n for n in nodes}
        self.assertEqual(by_name["香港01"]["region"], "香港")
        self.assertEqual(by_name["香港01"]["flag"], "🇭🇰")
        self.assertEqual(by_name["美国03"]["region"], "美国")
        self.assertEqual(by_name["日本02"]["protocol"], "trojan")

    def test_03_regions(self):
        _, r = self._req("GET", "/api/regions")
        regions = {x["region"]: x["c"] for x in r["data"]}
        self.assertEqual(regions, {"香港": 1, "日本": 1, "美国": 1})

    def test_04_settings_roundtrip(self):
        _, r = self._req("GET", "/api/settings")
        s = r["data"]["settings"]
        self.assertEqual(s["clash.prepend_rules"], ["DOMAIN,test.com,DIRECT"])
        self.assertEqual(s["clash.append_rules"], ["DOMAIN-SUFFIX,append.com,DIRECT"])
        self.assertIn("GEOIP,CN,DIRECT", r["data"]["default_rules"])

    def test_05_create_export_and_sub_link(self):
        status, r = self._req("POST", "/api/exports",
                              {"name": "主订阅", "target": "base64"})
        self.assertEqual(status, 200)
        token = r["data"]["token"]
        text = self._get_text(f"/sub/{token}")
        lines = base64.b64decode(text).decode().strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("ss://"))
        # clash 覆盖 + 规则前置后置
        clash_text = self._get_text(f"/sub/{token}?target=clash")
        cfg = yamlite.loads(clash_text)
        self.assertEqual(len(cfg["proxies"]), 3)
        self.assertEqual(cfg["rules"][0], "DOMAIN,test.com,DIRECT")
        self.assertIn("GEOIP,CN,DIRECT", cfg["rules"])
        self.assertEqual(cfg["rules"][-1], f"MATCH,{config.GROUP_SELECT}")
        self.assertEqual(cfg["rules"][-2], "DOMAIN-SUFFIX,append.com,DIRECT")
        groups = {g["name"] for g in cfg["proxy-groups"]}
        self.assertIn("🇭🇰 香港", groups)

    def test_06_hidden_node_excluded(self):
        _, r = self._req("GET", "/api/nodes")
        nid = [n for n in r["data"] if n["name"] == "美国03"][0]["id"]
        self._req("PATCH", f"/api/nodes/{nid}", {"hidden": True})
        _, r = self._req("GET", "/api/exports")
        token = r["data"][0]["token"]
        text = self._get_text(f"/sub/{token}")
        lines = base64.b64decode(text).decode().strip().splitlines()
        self.assertEqual(len(lines), 2)
        self._req("PATCH", f"/api/nodes/{nid}", {"hidden": False})

    def test_07_node_rename_redetect_region(self):
        _, r = self._req("GET", "/api/nodes")
        nid = [n for n in r["data"] if n["name"] == "日本02"][0]["id"]
        _, r = self._req("PATCH", f"/api/nodes/{nid}", {"name": "新加坡节点"})
        self.assertEqual(r["data"]["region"], "新加坡")
        self._req("PATCH", f"/api/nodes/{nid}", {"name": "日本02"})

    def test_08_test_job(self):
        _, r = self._req("GET", "/api/nodes")
        nid = [n for n in r["data"] if n["name"] == "香港01"][0]["id"]
        status, r = self._req("POST", "/api/test", {"ids": [nid]})
        self.assertEqual(status, 200)
        deadline = time.time() + 10
        while time.time() < deadline:
            _, r = self._req("GET", "/api/test/status")
            if r["data"]["finished"]:
                break
            time.sleep(0.1)
        self.assertEqual(r["data"]["done"], 1)
        self.assertEqual(r["data"]["total"], 1)
        # 结果可能是 alive 或 dead（取决于运行环境网络），但必须是确定性结果
        self.assertEqual(r["data"]["alive"] + r["data"]["dead"], 1)
        self.assertEqual(r["data"]["skipped"], 0)
        _, r = self._req("GET", "/api/nodes")
        node = [n for n in r["data"] if n["name"] == "香港01"][0]
        self.assertIn(node["alive"], (1, -1))
        self.assertEqual(node["last_test"] != "", True)

    def test_09_batch_delete_and_sub_delete(self):
        _, r = self._req("GET", "/api/nodes")
        ids = [n["id"] for n in r["data"]]
        _, r = self._req("POST", "/api/nodes/batch", {"ids": ids[:1], "action": "delete"})
        self.assertEqual(r["data"]["deleted"], 1)
        _, r = self._req("GET", "/api/subs")
        self.assertEqual(len(r["data"]), 1)
        self._req("DELETE", f"/api/subs/{r['data'][0]['id']}")
        _, r = self._req("GET", "/api/overview")
        self.assertEqual(r["data"]["nodes"], 0)

    def test_10_preview(self):
        text = self._get_text("/api/preview?target=clash")
        self.assertIn("proxies:", text)
        self.assertIn("rules:", text)

    def test_11_static(self):
        html = self._get_text("/")
        self.assertIn("SBM", html)
        js = self._get_text("/app.js")
        self.assertIn("loadOverview", js)
        css = self._get_text("/style.css")
        self.assertIn("--panel", css)

    def test_12_scheduler_due(self):
        from sbm.db import now
        store = self.server.store
        sub = store.create_sub("定时订阅", "http://127.0.0.1:1/x", interval_min=60)
        due = [s["id"] for s in store.due_subs()]
        self.assertIn(sub["id"], due)  # 从未更新过 → 到期
        store.db.execute("UPDATE subs SET last_update=? WHERE id=?",
                         (now(), sub["id"]))
        due = [s["id"] for s in store.due_subs()]
        self.assertNotIn(sub["id"], due)  # 刚更新过 → 未到期
        store.delete_sub(sub["id"])


if __name__ == "__main__":
    unittest.main()
