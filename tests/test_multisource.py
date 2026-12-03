"""多源合并、原生/广播判定、风险因子与缓存测试。"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, ".")

from sbm import config, ipprobe  # noqa: E402
from sbm.db import DB  # noqa: E402
from sbm.store import Store  # noqa: E402


class TestMergeSources(unittest.TestCase):
    def test_merge_any_true_wins(self):
        a = {"source": "ip-api", "hosting": False, "proxy": False, "country_code": "US"}
        b = {"source": "ipinfo", "hosting": True, "proxy": False, "country_code": "US",
             "has_privacy": True}
        m = ipprobe.merge_sources([a, b])
        self.assertTrue(m["hosting"], "任一源标记机房即视为机房")
        self.assertEqual(m["sources"], ["ip-api", "ipinfo"])

    def test_merge_prefers_privacy_source(self):
        a = {"source": "ip-api", "hosting": True, "city": "", "country_code": "US"}
        b = {"source": "ipinfo", "hosting": True, "city": "Mountain View",
             "country_code": "US", "has_privacy": True}
        m = ipprobe.merge_sources([a, b])
        self.assertEqual(m["city"], "Mountain View", "应取信息更全的源")

    def test_merge_fills_missing_fields(self):
        a = {"source": "ipinfo", "country_code": "JP", "city": "", "asn": ""}
        b = {"source": "ip-api", "country_code": "JP", "city": "Tokyo", "asn": "AS4713"}
        m = ipprobe.merge_sources([a, b])
        self.assertEqual(m["city"], "Tokyo")
        self.assertEqual(m["asn"], "AS4713")

    def test_merge_empty(self):
        self.assertEqual(ipprobe.merge_sources([None, None]), {})

    def test_none_values_ignored(self):
        a = {"source": "ipinfo", "hosting": None, "proxy": None,
             "country_code": "US", "has_privacy": True}
        b = {"source": "ip-api", "hosting": True, "proxy": False, "country_code": "US"}
        m = ipprobe.merge_sources([a, b])
        self.assertTrue(m["hosting"])


class TestNative(unittest.TestCase):
    def test_native(self):
        info = {"country_code": "JP", "registered_cc": "JP"}
        self.assertEqual(ipprobe.classify_native(info), ipprobe.NATIVE_TRUE)

    def test_broadcast(self):
        info = {"country_code": "JP", "registered_cc": "US"}
        self.assertEqual(ipprobe.classify_native(info), ipprobe.NATIVE_FALSE)

    def test_unknown_without_registered(self):
        self.assertEqual(ipprobe.classify_native({"country_code": "JP"}),
                         ipprobe.NATIVE_UNKNOWN)
        self.assertEqual(ipprobe.classify_native({}), ipprobe.NATIVE_UNKNOWN)

    def test_case_insensitive(self):
        info = {"country_code": "us", "registered_cc": "US"}
        self.assertEqual(ipprobe.classify_native(info), ipprobe.NATIVE_TRUE)


class TestRiskFactors(unittest.TestCase):
    def test_vpn_adds_risk(self):
        base = ipprobe.risk_score({"hosting": False, "proxy": False, "mobile": False})
        with_vpn = ipprobe.risk_score({"hosting": False, "proxy": False,
                                       "mobile": False, "vpn": True})
        self.assertGreater(with_vpn, base)

    def test_tor_highest_single_factor(self):
        tor = ipprobe.risk_score({"tor": True, "hosting": False, "proxy": False})
        vpn = ipprobe.risk_score({"vpn": True, "hosting": False, "proxy": False})
        self.assertGreater(tor, vpn, "Tor 风险应高于普通 VPN")

    def test_relay(self):
        with_relay = ipprobe.risk_score({"relay": True, "hosting": False, "proxy": False})
        without = ipprobe.risk_score({"hosting": False, "proxy": False})
        self.assertGreater(with_relay, without)

    def test_clamped_max(self):
        score = ipprobe.risk_score({
            "hosting": True, "proxy": True, "vpn": True, "tor": True,
            "relay": True, "mobile": True, "abuser": True, "asname": "AMAZON"})
        self.assertEqual(score, 100)


class TestClassifyWithPrivacy(unittest.TestCase):
    def test_vpn_counts_as_proxy_type(self):
        self.assertEqual(ipprobe.classify_type({"vpn": True, "hosting": False}),
                         ipprobe.TYPE_PROXY)

    def test_tor_counts_as_proxy_type(self):
        self.assertEqual(ipprobe.classify_type({"tor": True, "hosting": False}),
                         ipprobe.TYPE_PROXY)

    def test_hosting_still_wins(self):
        self.assertEqual(ipprobe.classify_type({"tor": True, "hosting": True}),
                         ipprobe.TYPE_HOSTING)


class TestProbeWithRDAP(unittest.TestCase):
    def _fake_ipapi(self):
        return {
            "source": "ip-api", "country": "日本", "country_code": "JP",
            "region": "", "city": "Tokyo", "isp": "NTT", "asn": "AS4713",
            "asname": "OCN", "proxy": False, "hosting": False, "mobile": False,
            "has_privacy": True, "registered_cc": "",
        }

    def test_check_native_uses_rdap(self):
        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "_query_ipapi", return_value=self._fake_ipapi()), \
                mock.patch.object(ipprobe, "_rdap_country", return_value="US"):
            r = ipprobe.probe("x.com", provider=ipprobe.PROVIDER_IPAPI, check_native=True)
        self.assertEqual(r["registered_cc"], "US")
        self.assertEqual(r["native"], ipprobe.NATIVE_FALSE, "JP 使用地 + US 注册地 = 广播")

    def test_no_native_check_skips_rdap(self):
        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "_query_ipapi", return_value=self._fake_ipapi()), \
                mock.patch.object(ipprobe, "_rdap_country") as rdap:
            r = ipprobe.probe("x.com", provider=ipprobe.PROVIDER_IPAPI, check_native=False)
        rdap.assert_not_called()
        self.assertEqual(r["native"], ipprobe.NATIVE_UNKNOWN)

    def test_both_provider_merges(self):
        a = {"source": "ipinfo", "country_code": "US", "city": "Ashburn",
             "hosting": True, "proxy": False, "vpn": False, "tor": False,
             "has_privacy": True, "registered_cc": ""}
        b = {"source": "ip-api", "country_code": "US", "city": "Ashburn",
             "hosting": True, "proxy": False, "mobile": False,
             "has_privacy": True, "registered_cc": ""}
        with mock.patch.object(ipprobe, "resolve_host", return_value="8.8.8.8"), \
                mock.patch.object(ipprobe, "_query_ipinfo", return_value=a), \
                mock.patch.object(ipprobe, "_query_ipapi", return_value=b):
            r = ipprobe.probe("dns.google", provider=ipprobe.PROVIDER_BOTH)
        self.assertIn("ipinfo", r["sources"])
        self.assertIn("ip-api", r["sources"])
        self.assertEqual(r["line_type"], ipprobe.TYPE_HOSTING)


class TestCache(unittest.TestCase):
    def setUp(self):
        config.ensure_dirs()
        self.dbfile = os.path.join(config.DATA_DIR, f"test_cache_{os.getpid()}.db")
        self._cleanup()
        self.db = DB(self.dbfile)

    def tearDown(self):
        self.db.close()
        self._cleanup()

    def _cleanup(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(self.dbfile + suffix)
            except OSError:
                pass

    def test_put_and_get(self):
        self.db.cache_put("1.1.1.1", "ip-api", {"ip": "1.1.1.1", "risk_score": 70})
        hit = self.db.cache_get("1.1.1.1", 3600)
        self.assertEqual(hit["risk_score"], 70)

    def test_expired(self):
        self.db.cache_put("1.1.1.1", "ip-api", {"ip": "1.1.1.1"})
        self.db.execute("UPDATE ip_cache SET created_at = created_at - 7200")
        self.assertIsNone(self.db.cache_get("1.1.1.1", 3600), "超过 TTL 应失效")

    def test_overwrite(self):
        self.db.cache_put("1.1.1.1", "ip-api", {"risk_score": 10})
        self.db.cache_put("1.1.1.1", "ip-api", {"risk_score": 20})
        self.assertEqual(self.db.cache_get("1.1.1.1", 3600)["risk_score"], 20)
        self.assertEqual(self.db.cache_stats()["total"], 1)

    def test_clear(self):
        for i in range(3):
            self.db.cache_put(f"1.1.1.{i}", "ip-api", {})
        self.assertEqual(self.db.cache_clear(), 3)
        self.assertEqual(self.db.cache_stats()["total"], 0)


class TestProberCache(unittest.TestCase):
    """验证探测任务会复用缓存，避免重复打接口。"""

    def setUp(self):
        config.ensure_dirs()
        self.dbfile = os.path.join(config.DATA_DIR, f"test_prober_{os.getpid()}.db")
        self._cleanup()
        self.store = Store(DB(self.dbfile))
        from sbm.prober import Prober
        self.prober = Prober(self.store)

    def tearDown(self):
        self.store.db.close()
        self._cleanup()

    def _cleanup(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(self.dbfile + suffix)
            except OSError:
                pass

    @staticmethod
    def _fake_info(ip="1.2.3.4"):
        return {"ip": ip, "country_code": "JP", "country": "日本", "region": "",
                "city": "Tokyo", "isp": "NTT", "asn": "AS4713", "asname": "OCN",
                "line_type": "residential", "risk_score": 10, "risk_level": "low",
                "native": "", "registered_cc": "", "sources": "ip-api", "error": ""}

    def test_same_ip_queried_once(self):
        """3 个节点指向同一 IP，接口应只被调用 1 次。"""
        calls = []

        def fake_probe(ip, provider=None, token="", check_native=False):
            calls.append(ip)
            return self._fake_info(ip)

        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "probe", side_effect=fake_probe):
            for i in range(3):
                row = {"id": i + 1, "host": f"node{i}.example.com", "name": f"节点{i}"}
                self.assertTrue(self.prober._probe_one(row, "ip-api", "", True, False))
        self.assertEqual(len(calls), 1, f"同 IP 应只查询一次，实际 {len(calls)} 次")
        self.assertEqual(self.prober.job.cached, 2, "后两次应命中缓存")

    def test_different_ips_queried_separately(self):
        calls = []
        counter = {"n": 0}

        def fake_resolve(host):
            counter["n"] += 1
            return f"1.2.3.{counter['n']}"

        def fake_probe(ip, provider=None, token="", check_native=False):
            calls.append(ip)
            return self._fake_info(ip)

        with mock.patch.object(ipprobe, "resolve_host", side_effect=fake_resolve), \
                mock.patch.object(ipprobe, "probe", side_effect=fake_probe):
            for i in range(3):
                self.prober._probe_one({"id": i + 1, "host": f"n{i}.com", "name": f"n{i}"},
                                       "ip-api", "", True, False)
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.prober.job.cached, 0)

    def test_error_not_cached(self):
        """失败结果不缓存，下次应重试。"""
        calls = []

        def fake_probe(ip, provider=None, token="", check_native=False):
            calls.append(ip)
            return {"error": "查询失败", "ip": ip}

        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "probe", side_effect=fake_probe):
            for i in range(2):
                self.prober._probe_one({"id": i + 1, "host": "x.com", "name": "x"},
                                       "ip-api", "", True, False)
        self.assertEqual(len(calls), 2, "失败结果不应缓存")


if __name__ == "__main__":
    unittest.main()
