import sys
import unittest

sys.path.insert(0, ".")

from sbm import yamlite  # noqa: E402


class TestParse(unittest.TestCase):
    def test_flow_style_clash(self):
        text = """
proxies:
  - {name: 香港01, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: "pw#123"}
  - {name: 日本02, type: trojan, server: jp.example.com, port: 443, password: pw, sni: jp.example.com}
rules:
  - MATCH,DIRECT
"""
        data = yamlite.loads(text)
        self.assertEqual(len(data["proxies"]), 2)
        self.assertEqual(data["proxies"][0]["cipher"], "aes-256-gcm")
        self.assertEqual(data["proxies"][0]["password"], "pw#123")
        self.assertEqual(data["proxies"][1]["type"], "trojan")
        self.assertEqual(data["rules"], ["MATCH,DIRECT"])

    def test_block_style_nested(self):
        text = """proxies:
  - name: "ws 节点"
    type: vmess
    server: a.com
    port: 443
    uuid: id-1
    alterId: 0
    network: ws
    ws-opts:
      path: /path
      headers:
        Host: cdn.example.com
    tls: true
"""
        data = yamlite.loads(text)
        p = data["proxies"][0]
        self.assertEqual(p["name"], "ws 节点")
        self.assertEqual(p["ws-opts"]["headers"]["Host"], "cdn.example.com")
        self.assertTrue(p["tls"])
        self.assertEqual(p["port"], 443)

    def test_top_level_scalars(self):
        data = yamlite.loads("port: 7890\nmode: rule\nallow-lan: false\nlog-level: info\n")
        self.assertEqual(data["port"], 7890)
        self.assertEqual(data["mode"], "rule")
        self.assertFalse(data["allow-lan"])

    def test_same_indent_seq(self):
        data = yamlite.loads("rules:\n- A,B,C\n- D,E,F\n")
        self.assertEqual(data["rules"], ["A,B,C", "D,E,F"])

    def test_comments(self):
        data = yamlite.loads("# 头注释\nport: 1  # 行尾注释\nnameserver: [a, b] # 后注释\n")
        self.assertEqual(data["port"], 1)
        self.assertEqual(data["nameserver"], ["a", "b"])

    def test_block_string(self):
        text = "key: |\n  line1\n  line2\nother: 1\n"
        data = yamlite.loads(text)
        self.assertEqual(data["key"], "line1\nline2\n")
        self.assertEqual(data["other"], 1)

    def test_quoted_keys(self):
        data = yamlite.loads("'a: b': v\n\"c,d\": w\n")
        self.assertEqual(data["a: b"], "v")
        self.assertEqual(data["c,d"], "w")


class TestDump(unittest.TestCase):
    def test_roundtrip(self):
        obj = {
            "port": 7890, "allow-lan": False, "mode": "rule",
            "proxies": [
                {"name": "香港 01", "type": "ss", "server": "1.2.3.4", "port": 443,
                 "cipher": "aes-256-gcm", "password": "pw:with#special"},
                {"name": "🚀", "type": "vmess", "server": "a.com", "port": 443,
                 "uuid": "u1", "alterId": 0, "network": "ws",
                 "ws-opts": {"path": "/p", "headers": {"Host": "h.com"}}, "tls": True},
            ],
            "rules": ["GEOIP,LAN,DIRECT,no-resolve", "MATCH,🚀 节点选择"],
        }
        data = yamlite.loads(yamlite.dumps(obj))
        self.assertEqual(data, obj)

    def test_scalar_quoting(self):
        self.assertEqual(yamlite.dumps({"a": "443"}), 'a: "443"\n')
        self.assertEqual(yamlite.dumps({"a": True}), "a: true\n")
        self.assertEqual(yamlite.dumps({"a": ""}), 'a: ""\n')
        self.assertEqual(yamlite.dumps({"a": "1.2.3.4/24"}), "a: 1.2.3.4/24\n")
        out = yamlite.dumps({"k": "value: with colon"})
        self.assertIn('"value: with colon"', out)

    def test_empty_containers(self):
        data = yamlite.loads(yamlite.dumps({"a": [], "b": {}, "c": [{}]}))
        self.assertEqual(data["a"], [])
        self.assertEqual(data["b"], {})
        self.assertEqual(data["c"], [{}])


if __name__ == "__main__":
    unittest.main()
