"""IP 情报：域名解析、归属地查询、风险评分与线路类型判定。

支持多个数据源，可在设置中切换：
- ip-api   免费，无需 Key，45 次/分钟；返回 country/city/isp/as/proxy/hosting/mobile
- ipinfo   需要 Token（免费 Lite 无配额限制，但只有国家与 ASN；
            付费版 Core/Plus 才有 privacy.is_hosting / is_proxy 与城市字段）

风险分数按可用字段加权计算，0-100，分数越高越容易被风控。
"""
import ipaddress
import json
import socket
import threading
import time
import urllib.error
import urllib.request

# 数据源标识
PROVIDER_IPAPI = "ip-api"
PROVIDER_IPINFO = "ipinfo"

# ip-api 免费接口限速：45 次/分钟，保守留余量
IPAPI_RATE_PER_MIN = 40
IPAPI_FIELDS = ("status,message,query,country,countryCode,regionName,city,isp,org,as,asname,"
                "proxy,hosting,mobile")

# 线路类型
TYPE_RESIDENTIAL = "residential"   # 家宽
TYPE_MOBILE = "mobile"             # 移动网络
TYPE_HOSTING = "hosting"           # 机房
TYPE_PROXY = "proxy"               # 代理/VPN 出口
TYPE_UNKNOWN = "unknown"

TYPE_LABELS = {
    TYPE_RESIDENTIAL: "家宽",
    TYPE_MOBILE: "移动网络",
    TYPE_HOSTING: "机房",
    TYPE_PROXY: "代理/VPN",
    TYPE_UNKNOWN: "未知",
}

# 常见云厂商/机房 ASN 关键词，用于无隐私字段时的启发式判定
_CLOUD_KEYWORDS = (
    "AMAZON", "AWS", "GOOGLE", "MICROSOFT", "AZURE", "DIGITALOCEAN", "VULTR",
    "LINODE", "AKAMAI", "CLOUDFLARE", "ORACLE", "ALIBABA", "ALICLOUD", "TENCENT",
    "HUAWEI CLOUD", "OVH", "HETZNER", "CONTABO", "SCALEWAY", "CHOOPA", "M247",
    "LEASEWEB", "VPS", "HOSTING", "SERVER", "DATA CENTER", "DATACENTER", "CLOUD",
)

# 常见移动运营商关键词
_MOBILE_KEYWORDS = ("MOBILE", "CELLULAR", "WIRELESS", "TELECOM", "CHINA UNICOM", "CMCC")


def resolve_host(host: str, timeout: float = 2.5) -> str | None:
    """把域名解析为 IP；纯 IP 直接返回。失败返回 None。"""
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return None
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    if v4:
        return v4[0]
    for i in infos:
        return i[4][0]
    return None


def is_private(ip: str) -> bool:
    """内网/保留地址，无需且无法查询。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local


class RateLimiter:
    """滑动窗口限流器，保证不超过数据源的每分钟配额。"""

    def __init__(self, per_minute: int = IPAPI_RATE_PER_MIN):
        self.per_minute = per_minute
        self._times: list[float] = []
        self._lock = threading.Lock()

    def acquire(self) -> None:
        if self.per_minute <= 0:
            return  # 不限速
        while True:
            with self._lock:
                now = time.time()
                self._times = [t for t in self._times if now - t < 60]
                if len(self._times) < self.per_minute:
                    self._times.append(now)
                    return
                wait = 60 - (now - self._times[0]) + 0.05
            time.sleep(max(wait, 0.05))


# ip-api 与 ipinfo 各用一个限流器（ipinfo 免费版无限制）
_ipapi_limiter = RateLimiter(IPAPI_RATE_PER_MIN)
_ipinfo_limiter = RateLimiter(0)


# ============================ 数据源：ip-api ============================

def _query_ipapi(ip: str, timeout: float) -> dict | None:
    url = f"http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}&lang=zh-CN"
    _ipapi_limiter.acquire()
    req = urllib.request.Request(url, headers={"User-Agent": "SBM/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    if data.get("status") != "success":
        return None
    as_field = str(data.get("as") or "")
    return {
        "country": data.get("country") or "",
        "country_code": (data.get("countryCode") or "").upper(),
        "region": data.get("regionName") or "",
        "city": data.get("city") or "",
        "isp": data.get("isp") or data.get("org") or "",
        "asn": as_field.split(" ")[0] if as_field else "",
        "asname": data.get("asname") or "",
        "proxy": bool(data.get("proxy")),
        "hosting": bool(data.get("hosting")),
        "mobile": bool(data.get("mobile")),
        "has_privacy": True,   # ip-api 始终返回 privacy 相关字段
    }


# ============================ 数据源：ipinfo ============================

def _query_ipinfo(ip: str, timeout: float, token: str) -> dict | None:
    """查询 ipinfo。

    有 Token 时优先 Core/Plus 新版接口（含 privacy/city）；
    无 Token 时回退老版免费接口 ipinfo.io/{ip}/json（含城市与 org，无隐私字段）。
    """
    if token:
        headers = {"Authorization": f"Bearer {token}", "User-Agent": "SBM/0.1"}
        for endpoint in ("lookup", "lite"):
            _ipinfo_limiter.acquire()
            req = urllib.request.Request(f"https://api.ipinfo.io/{endpoint}/{ip}", headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                continue
            if not isinstance(data, dict) or not data:
                continue
            if endpoint == "lookup":
                privacy = data.get("privacy") or {}
                asn_obj = data.get("asn") or {}
                asn_str = str(asn_obj.get("asn") or data.get("asn") or "")
                return {
                    "country": data.get("country") or "",
                    "country_code": (data.get("country_code") or "").upper(),
                    "region": data.get("region") or "",
                    "city": data.get("city") or "",
                    "isp": data.get("org") or asn_obj.get("name") or "",
                    "asn": asn_str if asn_str.startswith("AS") else (f"AS{asn_str}" if asn_str else ""),
                    "asname": asn_obj.get("name") or "",
                    "proxy": bool(privacy.get("vpn") or privacy.get("proxy") or privacy.get("tor")),
                    "hosting": bool(privacy.get("hosting")),
                    "mobile": bool(privacy.get("relay")),
                    "has_privacy": bool(privacy),
                }
            # Lite：只有国家与 ASN
            return {
                "country": data.get("country") or "",
                "country_code": (data.get("country_code") or "").upper(),
                "region": "", "city": "",
                "isp": data.get("as_name") or "",
                "asn": data.get("asn") or "",
                "asname": data.get("as_name") or "",
                "proxy": None, "hosting": None, "mobile": None,
                "has_privacy": False,
            }
    # 无 Token：老版免费接口（无需鉴权，含 city 与 org）
    _ipinfo_limiter.acquire()
    req = urllib.request.Request(f"https://ipinfo.io/{ip}/json",
                                 headers={"User-Agent": "SBM/0.1", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    if not isinstance(data, dict) or data.get("error"):
        return None
    org = str(data.get("org") or "")
    asn, _, asname = org.partition(" ")
    return {
        "country": data.get("country") or "",
        "country_code": (data.get("country") or "").upper(),
        "region": data.get("region") or "",
        "city": data.get("city") or "",
        "isp": asname or org,
        "asn": asn if asn.startswith("AS") else "",
        "asname": asname or org,
        "proxy": None, "hosting": None, "mobile": None,
        "has_privacy": False,
    }


# ============================ 统一对外接口 ============================

def lookup_ip(ip: str, provider: str = PROVIDER_IPAPI,
              token: str = "", timeout: float = 6.0) -> dict | None:
    """按数据源查询 IP 情报。失败返回 None。"""
    if is_private(ip):
        return None
    if provider == PROVIDER_IPINFO:
        return _query_ipinfo(ip, timeout, token)
    return _query_ipapi(ip, timeout)


def _heuristic_from_asn(asname: str) -> tuple[bool | None, bool | None]:
    """无隐私字段时，用 ASN 名称猜测 (hosting, mobile)。"""
    upper = (asname or "").upper()
    if any(k in upper for k in _MOBILE_KEYWORDS):
        return False, True
    if any(k in upper for k in _CLOUD_KEYWORDS):
        return True, False
    return None, None


def classify_type(info: dict) -> str:
    """判定线路类型，优先级：机房 > 代理 > 移动 > 家宽。

    注意：ip-api 等数据源会把部分数据中心 IP（如 8.8.8.8）同时标记为 proxy，
    这类误报很常见。因此当 hosting 与 proxy 同时为真时，优先判为机房——
    自建代理通常跑在机房 IP 上，用户更关心"是不是机房"这一事实。
    """
    if info.get("hosting"):
        return TYPE_HOSTING
    if info.get("proxy"):
        return TYPE_PROXY
    if info.get("mobile"):
        return TYPE_MOBILE
    if info.get("hosting") is False:
        return TYPE_RESIDENTIAL
    return TYPE_UNKNOWN


def risk_score(info: dict) -> int:
    """风险评分 0-100，越高越危险。

    优先使用数据源提供的 proxy/hosting/mobile；
    若数据源不含这些字段（如 ipinfo Lite），退化为 ASN 名称启发式。
    """
    hosting = info.get("hosting")
    proxy = info.get("proxy")
    mobile = info.get("mobile")
    if hosting is None and proxy is None:
        hosting, mobile = _heuristic_from_asn(str(info.get("asname") or info.get("isp") or ""))

    score = 0
    if hosting:
        score += 60
    if proxy:
        score += 35
    if mobile:
        score += 20
    if not hosting and not proxy and not mobile:
        score += 5  # 家宽基线（部分平台仍会标记）

    as_name = str(info.get("asname") or info.get("isp") or "").upper()
    for kw, add in (("AMAZON", 12), ("GOOGLE", 12), ("MICROSOFT", 12),
                    ("DIGITALOCEAN", 10), ("VULTR", 10), ("LINODE", 10),
                    ("ALIBABA", 8), ("TENCENT", 8), ("CLOUDFLARE", 10)):
        if kw in as_name:
            score += add
            break
    return max(0, min(100, score))


def risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def probe(host: str, provider: str = PROVIDER_IPAPI, token: str = "") -> dict:
    """完整探测一个节点地址：解析 → 查询 → 评分。"""
    result = {
        "ip": "", "country": "", "country_code": "", "region": "", "city": "",
        "isp": "", "asn": "", "asname": "",
        "is_proxy": 0, "is_hosting": 0, "is_mobile": 0,
        "line_type": TYPE_UNKNOWN, "risk_score": 0, "risk_level": "unknown",
        "error": "", "provider": provider,
    }
    ip = resolve_host(host)
    if not ip:
        result["error"] = "域名解析失败"
        return result
    result["ip"] = ip
    if is_private(ip):
        result["error"] = "内网或保留地址"
        return result

    info = lookup_ip(ip, provider=provider, token=token)
    if not info:
        result["error"] = f"{provider} 查询失败"
        return result

    # 数据源无隐私字段时用启发式补全，保证线路类型与风险分可用
    if info.get("hosting") is None and info.get("proxy") is None:
        hosting, mobile = _heuristic_from_asn(str(info.get("asname") or info.get("isp") or ""))
        info["hosting"] = hosting
        info["mobile"] = mobile
        info["proxy"] = False

    score = risk_score(info)
    result.update({
        "country": info.get("country") or "",
        "country_code": info.get("country_code") or "",
        "region": info.get("region") or "",
        "city": info.get("city") or "",
        "isp": info.get("isp") or "",
        "asn": info.get("asn") or "",
        "asname": info.get("asname") or "",
        "is_proxy": 1 if info.get("proxy") else 0,
        "is_hosting": 1 if info.get("hosting") else 0,
        "is_mobile": 1 if info.get("mobile") else 0,
        "line_type": classify_type(info),
        "risk_score": score,
        "risk_level": risk_level(score),
    })
    return result


# 国家代码 -> (中文地区名, 旗帜)
COUNTRY_MAP = {
    "HK": ("香港", "🇭🇰"), "TW": ("台湾", "🇹🇼"), "MO": ("澳门", "🇲🇴"),
    "JP": ("日本", "🇯🇵"), "KR": ("韩国", "🇰🇷"), "SG": ("新加坡", "🇸🇬"),
    "US": ("美国", "🇺🇸"), "CA": ("加拿大", "🇨🇦"), "GB": ("英国", "🇬🇧"),
    "DE": ("德国", "🇩🇪"), "FR": ("法国", "🇫🇷"), "NL": ("荷兰", "🇳🇱"),
    "AU": ("澳大利亚", "🇦🇺"), "NZ": ("新西兰", "🇳🇿"), "IN": ("印度", "🇮🇳"),
    "ID": ("印尼", "🇮🇩"), "MY": ("马来西亚", "🇲🇾"), "TH": ("泰国", "🇹🇭"),
    "VN": ("越南", "🇻🇳"), "PH": ("菲律宾", "🇵🇭"), "TR": ("土耳其", "🇹🇷"),
    "RU": ("俄罗斯", "🇷🇺"), "BR": ("巴西", "🇧🇷"), "AR": ("阿根廷", "🇦🇷"),
    "CL": ("智利", "🇨🇱"), "MX": ("墨西哥", "🇲🇽"), "ZA": ("南非", "🇿🇦"),
    "AE": ("阿联酋", "🇦🇪"), "IL": ("以色列", "🇮🇱"), "CH": ("瑞士", "🇨🇭"),
    "SE": ("瑞典", "🇸🇪"), "NO": ("挪威", "🇳🇴"), "FI": ("芬兰", "🇫🇮"),
    "DK": ("丹麦", "🇩🇰"), "PL": ("波兰", "🇵🇱"), "UA": ("乌克兰", "🇺🇦"),
    "IT": ("意大利", "🇮🇹"), "ES": ("西班牙", "🇪🇸"), "IE": ("爱尔兰", "🇮🇪"),
    "BE": ("比利时", "🇧🇪"), "AT": ("奥地利", "🇦🇹"), "CZ": ("捷克", "🇨🇿"),
    "RO": ("罗马尼亚", "🇷🇴"), "BG": ("保加利亚", "🇧🇬"), "HU": ("匈牙利", "🇭🇺"),
    "CN": ("中国", "🇨🇳"), "KZ": ("哈萨克斯坦", "🇰🇿"),
}


def country_to_region(code: str) -> tuple[str, str]:
    """国家代码转 (中文地区名, 旗帜)。"""
    return COUNTRY_MAP.get((code or "").upper(), ("", ""))
