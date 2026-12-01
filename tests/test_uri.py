import sys
import unittest

sys.path.insert(0, ".")

from sbm import uri  # noqa: E402


def b64e_pad(s: str) -> str:
    import base64
    return base64.b64encode(s.encode()).decode()


class TestParse(unittest.TestCase):
    def test_ss_sip002(self):
        u = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#%E9%A6%99%E6%B8%AF01"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "ss")
        self.assertEqual(n["name"], "香港01")
        self.assertEqual(n["host"], "1.2.3.4")
        self.assertEqual(n["port"], 443)
        self.assertEqual(n["detail"]["method"], "aes-256-gcm")
        self.assertEqual(n["detail"]["password"], "password")

    def test_ss_legacy(self):
        import base64
        payload = base64.b64encode("aes-128-gcm:pw@5.6.7.8:8388".encode()).decode()
        n = uri.parse_uri("ss://" + payload + "#node")
        self.assertIsNotNone(n)
        self.assertEqual(n["host"], "5.6.7.8")
        self.assertEqual(n["port"], 8388)
        self.assertEqual(n["detail"]["method"], "aes-128-gcm")

    def test_ss_plugin(self):
        u = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#p"
        n = uri.parse_uri(u)
        self.assertEqual(n["detail"]["plugin"], "obfs-local")
        self.assertIn("obfs=http", n["detail"]["plugin_opts"])

    def test_ssr(self):
        main = "1.2.3.4:443:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:" + b64e_pad("ssrpass")
        payload = main + "/?remarks=" + b64e_pad("SSR节点") + "&obfsparam=" + b64e_pad("")
        n = uri.parse_uri("ssr://" + b64e_pad(payload))
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "ssr")
        self.assertEqual(n["name"], "SSR节点")
        self.assertEqual(n["port"], 443)
        self.assertEqual(n["detail"]["password"], "ssrpass")
        self.assertEqual(n["detail"]["protocol"], "auth_aes128_md5")

    def test_vmess_json(self):
        import base64, json
        j = {"v": "2", "ps": "东京WS", "add": "jp.example.com", "port": "443",
             "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0", "scy": "auto",
             "net": "ws", "type": "none", "host": "cdn.example.com",
             "path": "/path", "tls": "tls", "sni": "jp.example.com", "alpn": ""}
        n = uri.parse_uri("vmess://" + base64.b64encode(json.dumps(j).encode()).decode())
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "vmess")
        self.assertEqual(n["name"], "东京WS")
        self.assertEqual(n["port"], 443)
        self.assertEqual(n["detail"]["id"], "b831381d-6324-4d53-ad4f-8cda48b30811")
        self.assertEqual(n["detail"]["net"], "ws")
        self.assertEqual(n["detail"]["host"], "cdn.example.com")

    def test_vless_reality(self):
        u = ("vless://uuid-1234@vless.example.com:443?encryption=none&security=reality"
             "&sni=www.yahoo.com&fp=chrome&pbk=PUBKEY&sid=0123ab&type=grpc&serviceName=grpc#美国01")
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "vless")
        self.assertEqual(n["name"], "美国01")
        self.assertEqual(n["detail"]["id"], "uuid-1234")
        self.assertEqual(n["detail"]["security"], "reality")
        self.assertEqual(n["detail"]["pbk"], "PUBKEY")
        self.assertEqual(n["detail"]["net"], "grpc")
        self.assertEqual(n["detail"]["serviceName"], "grpc")

    def test_trojan(self):
        u = "trojan://pass%40word@tr.example.com:443?sni=example.com&type=ws&path=%2Fws&allowInsecure=1#HK-01"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "trojan")
        self.assertEqual(n["detail"]["password"], "pass@word")
        self.assertEqual(n["detail"]["sni"], "example.com")
        self.assertEqual(n["detail"]["net"], "ws")
        self.assertEqual(n["detail"]["allow_insecure"], "1")

    def test_hy2(self):
        u = "hy2://authpass@hy.example.com:8443?sni=bing.com&insecure=1&obfs=salamander&obfs-password=obfspw#新加坡"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "hysteria2")
        self.assertEqual(n["detail"]["auth"], "authpass")
        self.assertEqual(n["detail"]["insecure"], "1")
        self.assertEqual(n["detail"]["obfs"], "salamander")
        self.assertEqual(n["port"], 8443)

    def test_hysteria_v1(self):
        u = "hysteria://hy.example.com:443?auth=token&upmbps=100&downmbps=500&alpn=h3&peer=hy.example.com&insecure=1#Hysteria"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "hysteria")
        self.assertEqual(n["detail"]["auth"], "token")
        self.assertEqual(n["detail"]["up"], "100")

    def test_tuic(self):
        u = "tuic://uuid-1:pass-2@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com#TUIC"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["detail"]["uuid"], "uuid-1")
        self.assertEqual(n["detail"]["password"], "pass-2")
        self.assertEqual(n["detail"]["congestion_control"], "bbr")

    def test_http_node_vs_url(self):
        n = uri.parse_uri("http://user:pass@1.2.3.4:8080#HTTP代理")
        self.assertIsNotNone(n)
        self.assertEqual(n["detail"]["username"], "user")
        self.assertIsNone(uri.parse_uri("https://example.com/sub?token=abc"))

    def test_socks(self):
        n = uri.parse_uri("socks://1.2.3.4:1080#SOCKS")
        self.assertIsNotNone(n)
        self.assertEqual(n["protocol"], "socks")
        self.assertEqual(n["port"], 1080)

    def test_ipv6(self):
        u = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@[2001:db8::1]:8388#v6"
        n = uri.parse_uri(u)
        self.assertIsNotNone(n)
        self.assertEqual(n["host"], "2001:db8::1")
        self.assertEqual(n["port"], 8388)

    def test_base64_content(self):
        import base64
        plain = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#n1\ntrojan://pw@5.6.7.8:443#n2"
        body = base64.b64encode(plain.encode()).decode()
        nodes, fmt = uri.parse_content(body)
        self.assertEqual(len(nodes), 2)
        self.assertTrue(fmt.startswith("base64"))

    def test_plain_uri_content(self):
        nodes, fmt = uri.parse_content(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#n1\n\n# comment\nvmess://xxxx"
        )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(fmt, "mixed")


class TestBuild(unittest.TestCase):
    def test_roundtrip_ss(self):
        u = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#香港01"
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["protocol"], n2["protocol"])
        self.assertEqual(n["host"], n2["host"])
        self.assertEqual(n["port"], n2["port"])
        self.assertEqual(n["detail"], n2["detail"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_vmess(self):
        import base64, json
        j = {"v": "2", "ps": "日本", "add": "a.com", "port": "443", "id": "id1",
             "aid": "0", "scy": "auto", "net": "ws", "type": "none",
             "host": "h.com", "path": "/p", "tls": "tls", "sni": "a.com"}
        n = uri.parse_uri("vmess://" + base64.b64encode(json.dumps(j).encode()).decode())
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["host"], n2["host"])
        self.assertEqual(n["detail"]["id"], n2["detail"]["id"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_vless(self):
        u = "vless://uuid-1@h.com:443?security=reality&sni=s.com&fp=chrome&pbk=K&sid=1&type=ws&host=hh.com&path=/pp&flow=xtls-rprx-vision#节点"
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["detail"], n2["detail"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_trojan(self):
        u = "trojan://pw@h.com:443?sni=s.com&type=ws&path=/w&allowInsecure=1#TR"
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["detail"], n2["detail"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_hy2(self):
        u = "hy2://auth@h.com:8443?sni=s.com&insecure=1&obfs=salamander&obfs-password=o#HY2"
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["detail"], n2["detail"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_tuic(self):
        u = "tuic://u:p@h.com:443?congestion_control=bbr&alpn=h3&sni=s.com#TUIC"
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["detail"], n2["detail"])
        self.assertEqual(n["name"], n2["name"])

    def test_roundtrip_ssr(self):
        main = "1.2.3.4:443:origin:aes-256-cfb:plain:" + b64e_pad("pw")
        payload = main + "/?remarks=" + b64e_pad("SSR节点")
        u = "ssr://" + b64e_pad(payload)
        n = uri.parse_uri(u)
        n2 = uri.parse_uri(uri.build_uri(n))
        self.assertEqual(n["host"], n2["host"])
        self.assertEqual(n["detail"]["password"], n2["detail"]["password"])
        self.assertEqual(n["name"], n2["name"])

    def test_dedup_key(self):
        a = uri.parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#a")
        # 相同凭据、不同名称 → 视为重复
        c = uri.parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#b")
        # 不同密码 → 非重复
        b = uri.parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQy=@1.2.3.4:443#b改名")
        self.assertEqual(uri.dedup_key(a), uri.dedup_key(c))
        self.assertNotEqual(uri.dedup_key(a), uri.dedup_key(b))


if __name__ == "__main__":
    unittest.main()
