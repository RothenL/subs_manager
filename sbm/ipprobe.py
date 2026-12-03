"""IP 情报：域名解析、归属地查询、原生/广播判定、风险评分与线路类型。

多数据源交叉验证，参考 xykt/IPQuality 的思路：
- ipapi   : ip-api.com 免费接口，返回 country/city/isp/as/proxy/hosting/mobile
- ipinfo  : ipinfo.io widget/demo 接口，**无需 Token** 即返回完整隐私字段
            privacy.vpn / proxy / tor / relay / hosting 与 asn.type
- ipinfo-token : 付费 Core 接口（填了 Token 才用），含 city 与 privacy

风险分数由多源加权并交叉验证，0-100，分数越高越容易被风控。
"""
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request

# 数据源标识
PROVIDER_IPAPI = "ip-api"
PROVIDER_IPINFO = "ipinfo"
# 交叉验证：同时查询多个源，综合结论
PROVIDER_BOTH = "both"

ALL_PROVIDERS = (PROVIDER_BOTH, PROVIDER_IPINFO, PROVIDER_IPAPI)

IPAPI_RATE_PER_MIN = 40
IPAPI_FIELDS = ("status,message,query,country,countryCode,regionName,city,isp,org,as,asname,"
                "proxy,hosting,mobile")

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36")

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

# 原生 / 广播
NATIVE_UNKNOWN = ""
NATIVE_TRUE = "native"        # 使用地与注册地一致
NATIVE_FALSE = "broadcast"    # 使用地与注册地不一致

NATIVE_LABELS = {NATIVE_TRUE: "原生", NATIVE_FALSE: "广播"}

# 常见云厂商/机房 ASN 关键词，用于无隐私字段时的启发式判定
_CLOUD_KEYWORDS = (
    "AMAZON", "AWS", "GOOGLE", "MICROSOFT", "AZURE", "DIGITALOCEAN", "VULTR",
    "LINODE", "AKAMAI", "CLOUDFLARE", "ORACLE", "ALIBABA", "ALICLOUD", "TENCENT",
    "HUAWEI CLOUD", "OVH", "HETZNER", "CONTABO", "SCALEWAY", "CHOOPA", "M247",
    "LEASEWEB", "VPS", "HOSTING", "SERVER", "DATA CENTER", "DATACENTER", "CLOUD",
)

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


_ipapi_limiter = RateLimiter(IPAPI_RATE_PER_MIN)
_ipinfo_limiter = RateLimiter(60)  # 保守限制，实测无硬性配额


def _http_json(url: str, headers: dict, timeout: float) -> dict | None:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    return data if isinstance(data, dict) else None


# ============================ 数据源：ip-api ============================

def _query_ipapi(ip: str, timeout: float) -> dict | None:
    url = f"http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}&lang=zh-CN"
    _ipapi_limiter.acquire()
    data = _http_json(url, {"User-Agent": "SBM/0.1"}, timeout)
    if not data or data.get("status") != "success":
        return None
    as_field = str(data.get("as") or "")
    return {
        "source": PROVIDER_IPAPI,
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
        "vpn": None, "tor": None, "relay": None, "anycast": None,
        # ip-api 不提供注册地，无法判定原生/广播
        "registered_cc": "",
        "has_privacy": True,
    }


# ============================ 数据源：ipinfo ============================

def _query_ipinfo_widget(ip: str, timeout: float) -> dict | None:
    """ipinfo.io/widget/demo/{ip}：无需 Token，返回完整隐私字段。

    注意：该接口有速率限制（超限返回 429），调用方应做降级处理。
    """
    _ipinfo_limiter.acquire()
    data = _http_json(f"https://ipinfo.io/widget/demo/{ip}",
                      {"User-Agent": BROWSER_UA, "Accept": "application/json",
                       "Referer": "https://ipinfo.io/"}, timeout)
    if not data:
        return None
    d = data.get("data") or {}
    if not d:
        return None
    privacy = d.get("privacy") or {}
    asn_obj = d.get("asn") or {}
    org = str(d.get("org") or "")
    asn_str = str(asn_obj.get("asn") or "")
    if not asn_str and org.startswith("AS"):
        asn_str = org.split(" ")[0]
    return {
        "source": PROVIDER_IPINFO,
        "country": d.get("country") or "",
        # widget 的 country 是 2 字母代码
        "country_code": (d.get("country") or "").upper(),
        "region": d.get("region") or "",
        "city": d.get("city") or "",
        "isp": d.get("company", {}).get("name") or asn_obj.get("name") or org,
        "asn": asn_str,
        "asname": asn_obj.get("name") or org,
        "proxy": bool(privacy.get("proxy")),
        "hosting": bool(privacy.get("hosting")),
        "mobile": bool(d.get("is_mobile")),
        "vpn": bool(privacy.get("vpn")),
        "tor": bool(privacy.get("tor")),
        "relay": bool(privacy.get("relay")),
        "anycast": bool(d.get("is_anycast")),
        "anonymous": bool(d.get("is_anonymous")),
        # widget 不返回注册地
        "registered_cc": "",
        "has_privacy": bool(privacy),
        "asn_type": asn_obj.get("type") or "",
        "company_type": (d.get("company") or {}).get("type") or "",
    }


def _query_ipinfo_core(ip: str, timeout: float, token: str) -> dict | None:
    """付费 Core 接口（含 city），失败返回 None。"""
    if not token:
        return None
    _ipinfo_limiter.acquire()
    data = _http_json(f"https://api.ipinfo.io/lookup/{ip}",
                      {"Authorization": f"Bearer {token}", "User-Agent": "SBM/0.1"}, timeout)
    if not data:
        return None
    privacy = data.get("privacy") or {}
    asn_obj = data.get("asn") or {}
    asn_str = str(asn_obj.get("asn") or data.get("asn") or "")
    return {
        "source": PROVIDER_IPINFO,
        "country": data.get("country") or "",
        "country_code": (data.get("country_code") or "").upper(),
        "region": data.get("region") or "",
        "city": data.get("city") or "",
        "isp": data.get("org") or asn_obj.get("name") or "",
        "asn": asn_str if asn_str.startswith("AS") else (f"AS{asn_str}" if asn_str else ""),
        "asname": asn_obj.get("name") or "",
        "proxy": bool(privacy.get("proxy")),
        "hosting": bool(privacy.get("hosting")),
        "mobile": bool(data.get("is_mobile")),
        "vpn": bool(privacy.get("vpn")),
        "tor": bool(privacy.get("tor")),
        "relay": bool(privacy.get("relay")),
        "anycast": bool(data.get("is_anycast")),
        "anonymous": bool(data.get("is_anonymous")),
        "registered_cc": (data.get("registered_country") or "").upper(),
        "has_privacy": bool(privacy),
        "asn_type": asn_obj.get("type") or "",
        "company_type": (data.get("company") or {}).get("type") or "",
    }


def _query_ipinfo(ip: str, timeout: float, token: str = "") -> dict | None:
    """ipinfo：优先付费接口（如有 Token），否则用 widget 免费接口。"""
    if token:
        core = _query_ipinfo_core(ip, timeout, token)
        if core:
            return core
    return _query_ipinfo_widget(ip, timeout)


# ============================ 注册地：RDAP ============================

# RDAP 由各 RIR 官方提供，免费无配额，用于判定原生/广播 IP。
# 但部分 RIR（如 ARIN）的实体数据缺少 adr 字段，此时返回空。
_rdap_limiter = RateLimiter(100)


def _rdap_country(ip: str, timeout: float = 6.0) -> str:
    """从 RDAP 提取 IP 的注册国家代码。失败返回空串。"""
    _rdap_limiter.acquire()
    data = _http_json(f"https://rdap.org/ip/{ip}",
                      {"User-Agent": "SBM/0.1", "Accept": "application/rdap+json"}, timeout)
    if not data:
        return ""
    if data.get("country"):
        return str(data["country"]).upper()[:2]

    def _from_entity(ent: dict) -> str:
        vcard = ent.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2:
            return ""
        for item in vcard[1]:
            if not (isinstance(item, list) and item and item[0] == "adr" and len(item) > 3):
                continue
            adr = item[3]
            if isinstance(adr, list) and len(adr) >= 7 and adr[6]:
                val = str(adr[6]).strip().upper()
                return val[:2] if len(val) == 2 else ""
            if isinstance(adr, str):
                m = re.search(r"\b([A-Z]{2})\b\s*$", adr)
                if m:
                    return m.group(1)
        return ""

    for ent in data.get("entities") or []:
        cc = _from_entity(ent)
        if cc:
            return cc
        for sub in ent.get("entities") or []:
            cc = _from_entity(sub)
            if cc:
                return cc
    return ""


# ============================ 多源合并 ============================

def merge_sources(results: list[dict]) -> dict:
    """合并多源结果：取信息最全的为主，隐私标记取"任一为真"。"""
    valid = [r for r in results if r]
    if not valid:
        return {}
    # 主源：优先带隐私字段且字段齐全的
    primary = max(valid, key=lambda r: (
        bool(r.get("has_privacy")), bool(r.get("registered_cc")),
        bool(r.get("city")), bool(r.get("asn"))))
    merged = dict(primary)
    merged["sources"] = [r.get("source") or PROVIDER_IPAPI for r in valid]

    # 布尔风险标记：任一源为真即视为真（保守策略，宁可误报不可漏报）
    for key in ("proxy", "hosting", "mobile", "vpn", "tor", "relay"):
        vals = [r.get(key) for r in valid if r.get(key) is not None]
        if vals:
            merged[key] = any(vals)

    # 补齐主源缺失的字段
    for key in ("country_code", "region", "city", "isp", "asn", "asname", "registered_cc"):
        if not merged.get(key):
            for r in valid:
                if r.get(key):
                    merged[key] = r[key]
                    break
    return merged


# ============================ 判定逻辑 ============================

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

    注意：数据源常把数据中心 IP（如 8.8.8.8）同时标记为 proxy，
    这类误报很常见。因此当 hosting 与 proxy 同时为真时优先判为机房——
    自建代理通常跑在机房 IP 上，用户更关心"是不是机房"这一事实。
    """
    if info.get("hosting"):
        return TYPE_HOSTING
    if info.get("proxy") or info.get("vpn") or info.get("tor") or info.get("relay"):
        return TYPE_PROXY
    if info.get("mobile"):
        return TYPE_MOBILE
    if info.get("hosting") is False:
        return TYPE_RESIDENTIAL
    return TYPE_UNKNOWN


def classify_native(info: dict) -> str:
    """原生/广播判定：比较"使用地"与"注册地"。

    使用地 == 注册地 → 原生 IP（native）
    使用地 != 注册地 → 广播 IP（broadcast）
    缺注册地信息时无法判定，返回空串。
    """
    used = (info.get("country_code") or "").upper()
    reg = (info.get("registered_cc") or "").upper()
    if not used or not reg:
        return NATIVE_UNKNOWN
    return NATIVE_TRUE if used == reg else NATIVE_FALSE


def risk_score(info: dict) -> int:
    """风险评分 0-100，越高越危险。

    多维度加权，数据源不提供隐私字段时退化为 ASN 名称启发式。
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
    if info.get("vpn"):
        score += 30
    if info.get("tor"):
        score += 45
    if info.get("relay"):
        score += 25
    if mobile:
        score += 20
    if info.get("abuser"):
        score += 25
    if not hosting and not proxy and not mobile and not info.get("vpn") and not info.get("tor"):
        score += 5  # 家宽基线（部分平台仍会标记）

    # 云厂商 ASN 额外加权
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


def probe(host: str, provider: str = PROVIDER_IPAPI, token: str = "",
          check_native: bool = False) -> dict:
    """完整探测一个节点地址：解析 → 多源查询 → 合并 → 判定 → 评分。

    check_native=True 时额外用 RDAP 查注册地，判定原生/广播 IP
    （每次多一次网络请求，较慢，按需开启）。
    """
    result = {
        "ip": "", "country": "", "country_code": "", "region": "", "city": "",
        "isp": "", "asn": "", "asname": "",
        "is_proxy": 0, "is_hosting": 0, "is_mobile": 0,
        "is_vpn": 0, "is_tor": 0, "is_relay": 0, "is_anycast": 0,
        "native": NATIVE_UNKNOWN, "registered_cc": "",
        "line_type": TYPE_UNKNOWN, "risk_score": 0, "risk_level": "unknown",
        "sources": "", "error": "", "provider": provider,
    }
    ip = resolve_host(host)
    if not ip:
        result["error"] = "域名解析失败"
        return result
    result["ip"] = ip
    if is_private(ip):
        result["error"] = "内网或保留地址"
        return result

    # 按 provider 选择数据源组合
    results: list[dict] = []
    if provider in (PROVIDER_BOTH, PROVIDER_IPINFO):
        results.append(_query_ipinfo(ip, 8.0, token))
    if provider in (PROVIDER_BOTH, PROVIDER_IPAPI):
        results.append(_query_ipapi(ip, 8.0))

    info = merge_sources(results)
    if not info:
        result["error"] = f"{provider} 查询失败"
        return result

    # 无隐私字段时用启发式补全
    if info.get("hosting") is None and info.get("proxy") is None:
        hosting, mobile = _heuristic_from_asn(str(info.get("asname") or info.get("isp") or ""))
        info["hosting"] = hosting
        info["mobile"] = mobile
        info["proxy"] = False

    # 注册地：数据源没给就按需走 RDAP
    if not info.get("registered_cc") and check_native:
        info["registered_cc"] = _rdap_country(ip)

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
        "is_vpn": 1 if info.get("vpn") else 0,
        "is_tor": 1 if info.get("tor") else 0,
        "is_relay": 1 if info.get("relay") else 0,
        "is_anycast": 1 if info.get("anycast") else 0,
        "native": classify_native(info),
        "registered_cc": info.get("registered_cc") or "",
        "line_type": classify_type(info),
        "risk_score": score,
        "risk_level": risk_level(score),
        "sources": ",".join(info.get("sources") or []),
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
