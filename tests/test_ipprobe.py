"""IP 情报模块测试：解析、评分、类型判定、双数据源。"""
import sys
import unittest
from unittest import mock

sys.path.insert(0, ".")

from sbm import ipprobe  # noqa: E402


class TestResolve(unittest.TestCase):
    def test_pure_ip_passthrough(self):
        self.assertEqual(ipprobe.resolve_host("1.1.1.1"), "1.1.1.1")
        self.assertEqual(ipprobe.resolve_host("2001:db8::1"), "2001:db8::1")

    def test_empty_host(self):
        self.assertIsNone(ipprobe.resolve_host(""))

    def test_private_detection(self):
        for ip in ("192.168.1.1", "10.0.0.1", "127.0.0.1", "172.16.0.1", "::1"):
            self.assertTrue(ipprobe.is_private(ip), ip)
        for ip in ("1.1.1.1", "8.8.8.8", "2001:4860:4860::8888"):
            self.assertFalse(ipprobe.is_private(ip), ip)


class TestClassify(unittest.TestCase):
    def test_hosting_wins_over_proxy(self):
        """机房 IP 常被数据源误标 proxy，应优先判为机房。"""
        self.assertEqual(ipprobe.classify_type({"proxy": True, "hosting": True}), ipprobe.TYPE_HOSTING)

    def test_proxy_when_not_hosting(self):
        self.assertEqual(ipprobe.classify_type({"proxy": True, "hosting": False}), ipprobe.TYPE_PROXY)

    def test_proxy_with_unknown_hosting(self):
        self.assertEqual(ipprobe.classify_type({"proxy": True}), ipprobe.TYPE_PROXY)

    def test_mobile(self):
        self.assertEqual(ipprobe.classify_type({"mobile": True, "hosting": False}), ipprobe.TYPE_MOBILE)

    def test_residential(self):
        self.assertEqual(ipprobe.classify_type({"hosting": False}), ipprobe.TYPE_RESIDENTIAL)

    def test_unknown(self):
        self.assertEqual(ipprobe.classify_type({}), ipprobe.TYPE_UNKNOWN)


class TestRiskScore(unittest.TestCase):
    def test_hosting_high(self):
        score = ipprobe.risk_score({"hosting": True})
        self.assertGreaterEqual(score, 55)
        self.assertEqual(ipprobe.risk_level(score), "medium")
        # 叠加云厂商关键词后进入高风险
        score2 = ipprobe.risk_score({"hosting": True, "asname": "AMAZON-02"})
        self.assertGreater(score2, score)
        self.assertEqual(ipprobe.risk_level(score2), "high")

    def test_residential_low(self):
        score = ipprobe.risk_score({"hosting": False, "proxy": False, "mobile": False})
        self.assertLessEqual(score, 10)
        self.assertEqual(ipprobe.risk_level(score), "low")

    def test_proxy_adds(self):
        base = ipprobe.risk_score({"hosting": True})
        with_proxy = ipprobe.risk_score({"hosting": True, "proxy": True})
        self.assertGreater(with_proxy, base)

    def test_clamped(self):
        score = ipprobe.risk_score({"hosting": True, "proxy": True, "mobile": True,
                                    "asname": "AMAZON"})
        self.assertLessEqual(score, 100)
        self.assertGreaterEqual(score, 0)

    def test_heuristic_when_no_privacy_fields(self):
        """数据源无隐私字段时，靠 ASN 名称推断。"""
        score = ipprobe.risk_score({"asname": "DigitalOcean LLC"})
        self.assertGreater(score, 40)
        score2 = ipprobe.risk_score({"asname": "China Mobile Communications"})
        self.assertEqual(ipprobe.risk_level(score2), "low")


class TestCountryMap(unittest.TestCase):
    def test_known(self):
        self.assertEqual(ipprobe.country_to_region("HK"), ("香港", "🇭🇰"))
        self.assertEqual(ipprobe.country_to_region("jp"), ("日本", "🇯🇵"))

    def test_unknown(self):
        self.assertEqual(ipprobe.country_to_region("ZZ"), ("", ""))


class TestProbeWithMocks(unittest.TestCase):
    def test_probe_success(self):
        fake = {
            "country": "美国", "country_code": "US", "region": "California",
            "city": "Los Angeles", "isp": "Cloudflare", "asn": "AS13335",
            "asname": "CLOUDFLARENET", "proxy": False, "hosting": True,
            "mobile": False, "has_privacy": True,
        }
        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "_query_ipapi", return_value=fake):
            r = ipprobe.probe("jp.example.com")
        self.assertEqual(r["ip"], "1.2.3.4")
        self.assertEqual(r["country_code"], "US")
        self.assertEqual(r["line_type"], ipprobe.TYPE_HOSTING)
        self.assertEqual(r["is_hosting"], 1)
        self.assertGreaterEqual(r["risk_score"], 55)
        self.assertEqual(r["error"], "")

    def test_probe_dns_failure(self):
        with mock.patch.object(ipprobe, "resolve_host", return_value=None):
            r = ipprobe.probe("nonexistent.invalid")
        self.assertIn("解析失败", r["error"])
        self.assertEqual(r["line_type"], ipprobe.TYPE_UNKNOWN)

    def test_probe_private_ip(self):
        with mock.patch.object(ipprobe, "resolve_host", return_value="192.168.1.1"):
            r = ipprobe.probe("router.lan")
        self.assertIn("内网", r["error"])

    def test_probe_query_failure(self):
        with mock.patch.object(ipprobe, "resolve_host", return_value="1.2.3.4"), \
                mock.patch.object(ipprobe, "_query_ipapi", return_value=None):
            r = ipprobe.probe("x.example.com")
        self.assertIn("查询失败", r["error"])

    def test_probe_ipinfo_provider(self):
        fake = {
            "country": "日本", "country_code": "JP", "region": "", "city": "Tokyo",
            "isp": "NTT", "asn": "AS4713", "asname": "OCN",
            "proxy": None, "hosting": None, "mobile": None, "has_privacy": False,
        }
        with mock.patch.object(ipprobe, "resolve_host", return_value="5.6.7.8"), \
                mock.patch.object(ipprobe, "_query_ipinfo", return_value=fake):
            r = ipprobe.probe("jp.example.com", provider=ipprobe.PROVIDER_IPINFO)
        self.assertEqual(r["country_code"], "JP")
        self.assertEqual(r["provider"], ipprobe.PROVIDER_IPINFO)


class TestRateLimiter(unittest.TestCase):
    def test_unlimited_when_zero(self):
        lim = ipprobe.RateLimiter(0)
        for _ in range(100):
            lim.acquire()  # 不应阻塞

    def test_allows_up_to_limit(self):
        import time
        lim = ipprobe.RateLimiter(5)
        t0 = time.time()
        for _ in range(5):
            lim.acquire()
        self.assertLess(time.time() - t0, 0.5)


if __name__ == "__main__":
    unittest.main()
