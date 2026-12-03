import sys
import unittest

sys.path.insert(0, ".")

from sbm import clashio, config, region, uri, yamlite  # noqa: E402


def _make_nodes():
    n1 = uri.parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#香港01")
    n2 = uri.parse_uri("trojan://pw@jp.example.com:443?sni=example.com#日本02")
    n3 = uri.parse_uri(
        "vless://uuid-1@us.example.com:443?security=reality&sni=www.yahoo.com&fp=chrome"
        "&pbk=KEY&sid=AB&type=grpc&serviceName=grpc#美国03")
    nodes = [n1, n2, n3]
    for n in nodes:
        n["region"], n["flag"] = region.detect(n["name"])
    return nodes


SETTINGS = {
    "clash.port": 7890, "clash.socks_port": 7891, "clash.allow_lan": False,
    "clash.mode": "rule", "clash.log_level": "info",
    "clash.external_controller": "127.0.0.1:9090", "clash.dns_enable": True,
    "clash.prepend_rules": ["DOMAIN-SUFFIX,example.com,DIRECT"],
    "clash.append_rules": ["DOMAIN-SUFFIX,extra.com,🚀 节点选择"],
}


class TestClashImport(unittest.TestCase):
    def test_import_flow_style(self):
        text = """proxies:
  - {name: 香港01, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: VM节点, type: vmess, server: a.com, port: 443, uuid: uid1, alterId: 0, cipher: auto, network: ws, ws-opts: {path: /p, headers: {Host: h.com}}, tls: true}
  - {name: 不支持, type: wireguard, server: b.com, port: 51820}
"""
        nodes = clashio.parse_clash_proxies(text)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0]["protocol"], "ss")
        self.assertEqual(nodes[1]["detail"]["net"], "ws")
        self.assertEqual(nodes[1]["detail"]["path"], "/p")
        self.assertEqual(nodes[1]["detail"]["host"], "h.com")
        self.assertEqual(nodes[1]["detail"]["tls"], "tls")

    def test_import_block_style(self):
        text = """proxies:
  - name: vless节点
    type: vless
    server: a.com
    port: 443
    uuid: uid1
    network: grpc
    grpc-opts:
      grpc-service-name: svc
    tls: true
    servername: sni.com
    client-fingerprint: chrome
    reality-opts:
      public-key: PBK
      short-id: sid1
"""
        nodes = clashio.parse_clash_proxies(text)
        self.assertEqual(len(nodes), 1)
        d = nodes[0]["detail"]
        self.assertEqual(d["id"], "uid1")
        self.assertEqual(d["security"], "reality")
        self.assertEqual(d["pbk"], "PBK")
        self.assertEqual(d["sid"], "sid1")
        self.assertEqual(d["serviceName"], "svc")
        self.assertEqual(d["sni"], "sni.com")
        self.assertEqual(d["fp"], "chrome")

    def test_singbox_import(self):
        import json
        j = {
            "outbounds": [
                {"type": "selector", "tag": "选择"},
                {"type": "shadowsocks", "tag": "ss1", "server": "1.2.3.4",
                 "server_port": 443, "method": "aes-256-gcm", "password": "pw"},
                {"type": "hysteria2", "tag": "hy2", "server": "h.com", "server_port": 8443,
                 "password": "auth1", "obfs": {"type": "salamander", "password": "ob1"}},
            ]
        }
        nodes = clashio.parse_singbox(j)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0]["protocol"], "ss")
        self.assertEqual(nodes[1]["protocol"], "hysteria2")
        self.assertEqual(nodes[1]["detail"]["auth"], "auth1")
        self.assertEqual(nodes[1]["detail"]["obfs"], "salamander")
        self.assertEqual(nodes[1]["detail"]["obfs_password"], "ob1")


class TestClashExport(unittest.TestCase):
    def test_full_config(self):
        cfg = clashio.build_clash_config(_make_nodes(), SETTINGS)
        self.assertEqual(cfg["port"], 7890)
        self.assertEqual(len(cfg["proxies"]), 3)
        names = [p["name"] for p in cfg["proxies"]]
        self.assertIn("香港01", names)
        # 规则顺序：前置在前、默认在中、后置其后、MATCH 最后
        self.assertEqual(cfg["rules"][0], "DOMAIN-SUFFIX,example.com,DIRECT")
        self.assertIn("GEOIP,CN,DIRECT", cfg["rules"])
        self.assertEqual(cfg["rules"][-1], "MATCH,🚀 节点选择")
        self.assertEqual(cfg["rules"][-2], "DOMAIN-SUFFIX,extra.com,🚀 节点选择")
        # 分组
        gnames = [g["name"] for g in cfg["proxy-groups"]]
        self.assertEqual(gnames[0], config.GROUP_SELECT)
        self.assertEqual(gnames[1], config.GROUP_AUTO)
        self.assertIn("🇭🇰 香港", gnames)
        # 生成的 YAML 可重新解析且无损
        data = yamlite.loads(yamlite.dumps(cfg))
        self.assertEqual(data, cfg)

    def test_uri_import_clash_export_roundtrip(self):
        nodes = _make_nodes()
        cfg = clashio.build_clash_config(nodes, SETTINGS)
        # 节点字段经导入导出保持核心信息
        proxies = {p["name"]: p for p in cfg["proxies"]}
        self.assertEqual(proxies["香港01"]["cipher"], "aes-256-gcm")
        self.assertEqual(proxies["日本02"]["password"], "pw")
        self.assertEqual(proxies["美国03"]["reality-opts"]["public-key"], "KEY")
        # 导出的配置再次导入可解析
        nodes2 = clashio.parse_clash_proxies(yamlite.dumps(cfg))
        self.assertEqual(len(nodes2), 3)
        self.assertEqual(nodes2[2]["detail"]["pbk"], "KEY")

    def test_dedupe_names(self):
        nodes = _make_nodes()
        nodes[1]["name"] = nodes[0]["name"]
        cfg = clashio.build_clash_config(nodes, SETTINGS)
        names = [p["name"] for p in cfg["proxies"]]
        self.assertEqual(len(names), len(set(names)))

    def test_socks_exports_as_clash_socks5(self):
        """Clash/mihomo 没有 socks 类型，导出必须写 socks5。

        回归：此前导出 type: socks 导致客户端报“无效的type socks”。
        """
        nodes = [uri.parse_uri("socks://user:pw@1.2.3.4:1080#SOCKS节点")]
        cfg = clashio.build_clash_config(nodes, SETTINGS)
        proxy = cfg["proxies"][0]
        self.assertEqual(proxy["type"], "socks5")
        self.assertEqual(proxy["username"], "user")
        self.assertEqual(proxy["password"], "pw")
        self.assertTrue(proxy["udp"])
        # YAML 往返后类型不变
        data = yamlite.loads(yamlite.dumps(cfg))
        self.assertEqual(data["proxies"][0]["type"], "socks5")

    def test_socks5_import_export_roundtrip(self):
        """Clash socks5 导入 → 内部 socks → 导出仍是 socks5。"""
        text = "proxies:\n  - {name: SK, type: socks5, server: 1.2.3.4, port: 1080}\n"
        nodes = clashio.parse_clash_proxies(text)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["protocol"], "socks")
        proxy = clashio.node_to_clash_proxy(nodes[0])
        self.assertEqual(proxy["type"], "socks5")

    def test_https_exports_as_http_tls(self):
        """Clash 没有 https 代理类型，应导出为 http + tls。"""
        nodes = [uri.parse_uri("https://user:pw@1.2.3.4:443#HTTPS代理")]
        cfg = clashio.build_clash_config(nodes, SETTINGS)
        proxy = cfg["proxies"][0]
        self.assertEqual(proxy["type"], "http")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["username"], "user")

    def test_singbox_export(self):
        import json
        cfg = clashio.build_singbox_config(_make_nodes(), {})
        self.assertEqual(cfg["route"]["final"], config.GROUP_SELECT)
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertIn("direct", tags)
        self.assertIn("美国03", tags)
        nodes2 = clashio.parse_singbox(json.loads(json.dumps(cfg)))
        self.assertEqual(len(nodes2), 3)
        self.assertEqual(nodes2[2]["detail"]["pbk"], "KEY")


class TestRegionGroups(unittest.TestCase):
    def test_region_group_members(self):
        nodes = _make_nodes()
        cfg = clashio.build_clash_config(nodes, SETTINGS)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(groups["🇭🇰 香港"]["proxies"], ["香港01"])
        self.assertEqual(set(groups["🇯🇵 日本"]["proxies"]), {"日本02"})
        self.assertEqual(len(groups[config.GROUP_AUTO]["proxies"]), 3)


if __name__ == "__main__":
    unittest.main()
