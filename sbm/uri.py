"""节点 URI / 订阅内容解析与生成。

支持的协议: ss, ssr, vmess, vless, trojan, hysteria2(hy2), hysteria, tuic, socks, http
支持的订阅格式: URI 列表(明文/base64)、Clash YAML、sing-box JSON

节点规范形式:
{
  "protocol": str, "name": str, "host": str, "port": int,
  "detail": {...协议特定字段...}, "raw": str(原始内容),
}
"""
import base64
import hashlib
import json
import re
from urllib.parse import unquote, quote

KNOWN_SCHEMES = {
    "ss", "ssr", "vmess", "vless", "trojan",
    "hysteria", "hysteria2", "hy2", "tuic", "socks", "socks5", "http", "https",
}

_DEFAULT_PORTS = {
    "ss": 443, "ssr": 443, "vmess": 443, "vless": 443, "trojan": 443,
    "hysteria": 443, "hysteria2": 443, "tuic": 443,
    "socks": 1080, "http": 8080,
}


# ---------- 工具 ----------
def b64d(s: str) -> str:
    """宽松 base64 解码（自动补齐、URL safe）。失败返回原串。"""
    s = s.strip().replace("-", "+").replace("_", "/").replace("\n", "").replace("\r", "")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", errors="replace")
    except Exception:
        return s


def b64e(s: str) -> str:
    """URL-safe base64 编码（无填充，SIP002 风格）。"""
    raw = base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii")
    return raw.rstrip("=")


def b64e_pad(s: str) -> str:
    """标准 base64 编码（带填充）。"""
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def _to_int(v, default=None):
    try:
        return int(str(v).strip())
    except (ValueError, TypeError):
        return default


def _parse_params(query: str) -> dict:
    """解析 URI query 参数。"""
    out = {}
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        out[unquote(k)] = unquote(v)
    return out


def _split_hostport(s: str, protocol: str):
    """拆分 host:port，支持 IPv6 [::]:443。port 缺省时用协议默认值。"""
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = _to_int(rest[1:]) if rest.startswith(":") else _DEFAULT_PORTS.get(protocol)
        return host, port
    if ":" in s:
        host, _, p = s.rpartition(":")
        port = _to_int(p)
        if port is None:  # IPv6 未加括号的情况
            return s, _DEFAULT_PORTS.get(protocol)
        return host, port
    return s, _DEFAULT_PORTS.get(protocol)


def _is_likely_b64(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9+/_=-]+", s)) and not s.startswith(":")


# ---------- 各协议解析 ----------
def _parse_ss(uri: str) -> dict | None:
    body = uri[5:]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    name = unquote(frag).strip() or "SS"
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        if ":" in userinfo and not _is_likely_b64(userinfo):
            method, _, password = unquote(userinfo).partition(":")
        else:
            decoded = b64d(userinfo)
            if ":" not in decoded:
                return None
            method, _, password = decoded.partition(":")
        host, port = _split_hostport(hostport, "ss")
    else:
        decoded = b64d(body)
        if "@" not in decoded or ":" not in decoded:
            return None
        userinfo, _, hostport = decoded.rpartition("@")
        if ":" not in userinfo:
            return None
        method, _, password = userinfo.partition(":")
        host, port = _split_hostport(hostport, "ss")
    if not host or not port:
        return None
    params = _parse_params(query)
    detail = {"method": method, "password": password}
    plugin = params.get("plugin", "")
    if plugin:
        plug, _, opts = plugin.partition(";")
        detail["plugin"] = plug
        if opts:
            detail["plugin_opts"] = opts
    return _mk("ss", name, host, port, detail, uri)


def _parse_ssr(uri: str) -> dict | None:
    decoded = b64d(uri[6:])
    main, _, param_str = decoded.partition("/?")
    parts = main.split(":")
    if len(parts) != 6:
        return None
    host, port, protocol, method, obfs, b64pass = parts
    port = _to_int(port)
    if not host or not port:
        return None
    params = _parse_params(param_str)
    password = b64d(b64pass)
    name = b64d(params.get("remarks", "")) or f"SSR {host}"
    detail = {
        "method": method, "password": password, "protocol": protocol,
        "obfs": obfs,
        "protocol_param": b64d(params.get("protoparam", "")),
        "obfs_param": b64d(params.get("obfsparam", "")),
        "group": b64d(params.get("group", "")),
    }
    return _mk("ssr", name, host, port, detail, uri)


def _parse_vmess(uri: str) -> dict | None:
    body = uri[8:]
    # 形式1: base64 JSON
    decoded = b64d(body)
    if decoded.lstrip().startswith("{"):
        try:
            j = json.loads(decoded)
        except ValueError:
            return None
        host = str(j.get("add") or "")
        port = _to_int(j.get("port"))
        if not host or not port:
            return None
        detail = {
            "id": str(j.get("id") or ""), "aid": str(j.get("aid", "0")),
            "scy": str(j.get("scy") or "auto"), "net": str(j.get("net") or "tcp"),
            "type": str(j.get("type") or "none"), "host": str(j.get("host") or ""),
            "path": str(j.get("path") or ""), "tls": str(j.get("tls") or ""),
            "sni": str(j.get("sni") or ""), "alpn": str(j.get("alpn") or ""),
            "fp": str(j.get("fp") or ""),
        }
        return _mk("vmess", str(j.get("ps") or "VMess"), host, port, detail, uri)
    # 形式2: uuid@host:port?params#name
    return _parse_userinfo_style(uri, "vmess", default_detail=lambda p: {
        "id": p.get("uuid", ""), "aid": p.get("alterId", "0"),
        "scy": p.get("encryption", "auto"), "net": p.get("network", "tcp"),
        "type": p.get("headerType", "none"), "host": p.get("host", ""),
        "path": p.get("path", ""), "tls": "tls" if p.get("security") == "tls" else "",
        "sni": p.get("sni", ""), "alpn": p.get("alpn", ""), "fp": p.get("fp", ""),
    }, cred="id")


def _parse_userinfo_style(uri: str, protocol: str, default_detail, cred="", allow_no_user=False) -> dict | None:
    """解析 user@host:port?params#name 形式（vless/trojan/hy2/tuic/socks/http）。"""
    body = uri.split("://", 1)[1]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
    elif allow_no_user:
        userinfo, hostport = "", body
    else:
        return None
    host, port = _split_hostport(hostport, protocol)
    if not host or not port:
        return None
    params = _parse_params(query)
    detail = default_detail(params)
    if cred and not detail.get(cred):
        detail[cred] = unquote(userinfo)
    if "allowInsecure" in params or "allow_insecure" in params:
        detail["allow_insecure"] = params.get("allowInsecure") or params.get("allow_insecure") or ""
    name = unquote(frag).strip() or protocol.upper()
    return _mk(protocol, name, host, port, detail, uri)


def _parse_vless(uri: str) -> dict | None:
    def d(p):
        return {
            "id": p.get("uuid", ""), "encryption": p.get("encryption", "none"),
            "security": p.get("security", ""), "sni": p.get("sni", ""),
            "fp": p.get("fp", ""), "pbk": p.get("pbk", ""), "sid": p.get("sid", ""),
            "spx": p.get("spx", ""), "flow": p.get("flow", ""),
            "net": p.get("type", "tcp"), "host": p.get("host", ""),
            "path": p.get("path", ""), "serviceName": p.get("serviceName", ""),
            "alpn": p.get("alpn", ""),
        }
    return _parse_userinfo_style(uri, "vless", d, cred="id")


def _parse_trojan(uri: str) -> dict | None:
    def d(p):
        detail = {
            "password": unquote(p.get("password", "")) or "",
            "security": p.get("security", "tls"),
            "sni": p.get("sni", p.get("peer", "")),
            "fp": p.get("fp", ""), "alpn": p.get("alpn", ""),
            "net": p.get("type", "tcp"), "host": p.get("host", ""),
            "path": p.get("path", ""),
        }
        return detail
    return _parse_userinfo_style(uri, "trojan", d, cred="password")


def _parse_hy2(uri: str) -> dict | None:
    def d(p):
        return {
            "auth": "", "sni": p.get("sni", ""), "insecure": p.get("insecure", ""),
            "obfs": p.get("obfs", ""), "obfs_password": p.get("obfs-password", ""),
            "up": p.get("up", ""), "down": p.get("down", ""),
            "alpn": p.get("alpn", ""), "mport": p.get("mport", ""),
        }
    node = _parse_userinfo_style(uri, "hysteria2", d, cred="auth")
    if node:
        # hy2 URI 的 userinfo 即密码
        body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        cred = body.rpartition("@")[0]
        if cred and not node["detail"].get("auth"):
            node["detail"]["auth"] = unquote(cred)
    return node


def _parse_hysteria(uri: str) -> dict | None:
    body = uri.split("://", 1)[1]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    host, port = _split_hostport(body, "hysteria")
    if not host or not port:
        return None
    p = _parse_params(query)
    detail = {
        "auth": p.get("auth", ""), "up": p.get("upmbps", ""), "down": p.get("downmbps", ""),
        "obfs": p.get("obfs", ""), "obfs_password": p.get("obfs-password", ""),
        "alpn": p.get("alpn", "h3"), "sni": p.get("peer", p.get("sni", "")),
        "insecure": p.get("insecure", ""),
    }
    return _mk("hysteria", unquote(frag).strip() or "Hysteria", host, port, detail, uri)


def _parse_tuic(uri: str) -> dict | None:
    def d(p):
        return {
            "uuid": "", "password": "",
            "congestion_control": p.get("congestion_control", "bbr"),
            "alpn": p.get("alpn", "h3"), "sni": p.get("sni", ""),
            "udp_relay_mode": p.get("udp_relay_mode", "native"),
        }
    node = _parse_userinfo_style(uri, "tuic", d)
    if node:
        body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        cred = body.rpartition("@")[0]
        uuid, _, password = unquote(cred).partition(":")
        node["detail"]["uuid"] = uuid
        node["detail"]["password"] = password
    return node


def _parse_socks(uri: str) -> dict | None:
    def d(p):
        return {}
    node = _parse_userinfo_style(uri, "socks", d, allow_no_user=True)
    if node:
        body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        cred = body.rpartition("@")[0]
        user, _, pwd = unquote(cred).partition(":")
        if user:
            node["detail"]["username"] = user
        if pwd:
            node["detail"]["password"] = pwd
    return node


def _parse_http(uri: str) -> dict | None:
    scheme = "https" if uri.startswith("https://") else "http"
    def d(p):
        return {"tls": scheme == "https"}
    node = _parse_userinfo_style(uri, scheme, d, allow_no_user=True)
    if node:
        body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        cred = body.rpartition("@")[0]
        user, _, pwd = unquote(cred).partition(":")
        if user:
            node["detail"]["username"] = user
        if pwd:
            node["detail"]["password"] = pwd
    return node


def _mk(protocol, name, host, port, detail, raw) -> dict:
    return {
        "protocol": protocol, "name": name.strip(), "host": str(host).strip(),
        "port": int(port), "detail": {k: v for k, v in detail.items() if v not in ("", None)},
        "raw": raw.strip(),
    }


_PARSERS = {
    "ss": _parse_ss, "ssr": _parse_ssr, "vmess": _parse_vmess,
    "vless": _parse_vless, "trojan": _parse_trojan,
    "hysteria": _parse_hysteria,
    "hysteria2": _parse_hy2, "hy2": _parse_hy2,
    "tuic": _parse_tuic, "socks": _parse_socks, "socks5": _parse_socks,
    "http": _parse_http, "https": _parse_http,
}


def parse_uri(uri: str) -> dict | None:
    """解析单条节点 URI。无法识别返回 None。"""
    uri = uri.strip()
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", uri)
    if not m:
        return None
    scheme = m.group(1).lower()
    fn = _PARSERS.get(scheme)
    if not fn:
        return None
    if scheme in ("http", "https"):
        # 订阅内容里的 http(s) 行必须带凭据或显式端口才算节点，避免误认订阅链接
        rest = uri.split("://", 1)[1].split("#", 1)[0]
        netloc = rest.split("?", 1)[0].split("/", 1)[0]
        if "@" not in netloc and ":" not in netloc.rsplit("]", 1)[-1]:
            return None
    try:
        node = fn(uri)
    except Exception:
        return None
    if node and scheme in ("hy2", "socks5"):
        node["protocol"] = {"hy2": "hysteria2", "socks5": "socks"}[scheme]
    return node


# ---------- 订阅内容解析 ----------
def parse_uri_list(text: str) -> list[dict]:
    """解析多行 URI 文本。"""
    nodes, skipped = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        node = parse_uri(line)
        if node:
            nodes.append(node)
        elif "://" in line:
            skipped += 1
    return nodes


def parse_content(text: str, depth: int = 0):
    """自动识别订阅格式并解析，返回 (节点列表, 格式名)。"""
    text = (text or "").strip()
    if not text:
        return [], "empty"
    # 1) JSON（sing-box）
    if text[0] in "[{":
        try:
            j = json.loads(text)
        except ValueError:
            j = None
        if isinstance(j, dict) and isinstance(j.get("outbounds"), list):
            from .clashio import parse_singbox
            return parse_singbox(j), "singbox"
        if isinstance(j, list):
            nodes = []
            for item in j:
                if isinstance(item, str) and "://" in item:
                    n = parse_uri(item)
                    if n:
                        nodes.append(n)
            if nodes:
                return nodes, "uri-list"
    # 2) Clash YAML
    if re.search(r"(?m)^\s*proxies\s*:", text) or text.startswith("proxies:"):
        from .clashio import parse_clash_proxies
        nodes = parse_clash_proxies(text)
        if nodes:
            return nodes, "clash"
    # 3) URI 列表（明文）
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    scheme_lines = [l for l in lines if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", l)]
    if scheme_lines and len(scheme_lines) == len(lines):
        nodes = parse_uri_list("\n".join(lines))
        if nodes:
            return nodes, "uri-list"
        # 每行都是 URI 但全部解析失败 → 继续尝试 base64
    if scheme_lines and not all(re.match(r"^(vmess|ssr)://", l) for l in scheme_lines):
        # 少数行是 URI 但混杂其他内容：尽力解析
        nodes = parse_uri_list("\n".join(lines))
        if nodes:
            return nodes, "mixed"
    # 4) 整体 base64
    if depth < 2:
        compact = "".join(text.split())
        if re.fullmatch(r"[A-Za-z0-9+/\-_=.]+", compact) and len(compact) >= 24:
            decoded = b64d(compact)
            if "://" in decoded:
                nodes, fmt = parse_content(decoded, depth + 1)
                if nodes:
                    return nodes, "base64-" + fmt
    return [], "unknown"


# ---------- 去重键 ----------
def dedup_key(node: dict) -> str:
    d = node.get("detail") or {}
    cred = d.get("password") or d.get("uuid") or d.get("id") or d.get("auth") or ""
    extra = d.get("method") or d.get("scy") or ""
    h = hashlib.sha1(f"{node['protocol']}|{cred}|{extra}".encode()).hexdigest()[:10]
    return f"{node['protocol']}|{node['host']}|{node['port']}|{h}"


# ---------- URI 生成（用于 base64/v2ray 订阅导出） ----------
def build_uri(node: dict) -> str:
    """将节点重新生成为 URI；字段缺失时回退到原始 raw。"""
    p, host, port = node["protocol"], node["host"], node["port"]
    d = node.get("detail") or {}
    name = node.get("name") or ""
    try:
        if p == "ss":
            userinfo = b64e(f"{d.get('method','aes-256-gcm')}:{d.get('password','')}")
            plugin = ""
            if d.get("plugin"):
                plugin = "?plugin=" + quote(d["plugin"] + (";" + d["plugin_opts"] if d.get("plugin_opts") else ""))
            return f"ss://{userinfo}@{host}:{port}{plugin}#{quote(name)}"
        if p == "ssr":
            main = ":".join([
                host, str(port), d.get("protocol", "origin"), d.get("method", "aes-256-cfb"),
                d.get("obfs", "plain"), b64e_pad(d.get("password", "")),
            ])
            params = "&".join(filter(None, [
                "remarks=" + b64e_pad(name),
                b64e_pad("group=" + d.get("group", "")) if d.get("group") else "",
                "obfsparam=" + b64e_pad(d.get("obfs_param", "")) if d.get("obfs_param") else "",
                "protoparam=" + b64e_pad(d.get("protocol_param", "")) if d.get("protocol_param") else "",
            ]))
            return "ssr://" + b64e_pad(f"{main}/?{params}")
        if p == "vmess":
            j = {
                "v": "2", "ps": name, "add": host, "port": str(port),
                "id": d.get("id", ""), "aid": str(d.get("aid", "0")),
                "scy": d.get("scy", "auto"), "net": d.get("net", "tcp"),
                "type": d.get("type", "none"), "host": d.get("host", ""),
                "path": d.get("path", ""), "tls": d.get("tls", ""),
                "sni": d.get("sni", ""), "alpn": d.get("alpn", ""), "fp": d.get("fp", ""),
            }
            return "vmess://" + b64e_pad(json.dumps(j, ensure_ascii=False, separators=(",", ":")))
        if p == "vless":
            params = []
            if d.get("encryption"): params.append("encryption=" + quote(d["encryption"]))
            if d.get("security"): params.append("security=" + quote(d["security"]))
            if d.get("sni"): params.append("sni=" + quote(d["sni"]))
            if d.get("fp"): params.append("fp=" + quote(d["fp"]))
            if d.get("pbk"): params.append("pbk=" + quote(d["pbk"]))
            if d.get("sid"): params.append("sid=" + quote(d["sid"]))
            if d.get("spx"): params.append("spx=" + quote(d["spx"]))
            if d.get("flow"): params.append("flow=" + quote(d["flow"]))
            if d.get("net") and d["net"] != "tcp": params.append("type=" + quote(d["net"]))
            if d.get("host"): params.append("host=" + quote(d["host"]))
            if d.get("path"): params.append("path=" + quote(d["path"]))
            if d.get("serviceName"): params.append("serviceName=" + quote(d["serviceName"]))
            if d.get("alpn"): params.append("alpn=" + quote(d["alpn"]))
            if d.get("allow_insecure") in ("1", "true", True): params.append("allowInsecure=1")
            q = ("?" + "&".join(params)) if params else ""
            return f"vless://{d.get('id','')}@{host}:{port}{q}#{quote(name)}"
        if p == "trojan":
            params = []
            if d.get("sni"): params.append("sni=" + quote(d["sni"]))
            if d.get("net") and d["net"] != "tcp": params.append("type=" + quote(d["net"]))
            if d.get("host"): params.append("host=" + quote(d["host"]))
            if d.get("path"): params.append("path=" + quote(d["path"]))
            if d.get("fp"): params.append("fp=" + quote(d["fp"]))
            if d.get("alpn"): params.append("alpn=" + quote(d["alpn"]))
            if d.get("allow_insecure") in ("1", "true", True): params.append("allowInsecure=1")
            q = ("?" + "&".join(params)) if params else ""
            return f"trojan://{quote(d.get('password',''))}@{host}:{port}{q}#{quote(name)}"
        if p == "hysteria2":
            params = []
            if d.get("sni"): params.append("sni=" + quote(d["sni"]))
            if d.get("insecure") in ("1", "true", True): params.append("insecure=1")
            if d.get("obfs"): params.append("obfs=" + quote(d["obfs"]))
            if d.get("obfs_password"): params.append("obfs-password=" + quote(d["obfs_password"]))
            if d.get("mport"): params.append("mport=" + quote(d["mport"]))
            q = ("?" + "&".join(params)) if params else ""
            auth = quote(d.get("auth", "")) + "@" if d.get("auth") else ""
            return f"hy2://{auth}{host}:{port}{q}#{quote(name)}"
        if p == "hysteria":
            params = []
            if d.get("auth"): params.append("auth=" + quote(d["auth"]))
            if d.get("up"): params.append("upmbps=" + quote(d["up"]))
            if d.get("down"): params.append("downmbps=" + quote(d["down"]))
            if d.get("obfs"): params.append("obfs=" + quote(d["obfs"]))
            if d.get("obfs_password"): params.append("obfs-password=" + quote(d["obfs_password"]))
            if d.get("sni"): params.append("peer=" + quote(d["sni"]))
            if d.get("insecure") in ("1", "true", True): params.append("insecure=1")
            q = ("?" + "&".join(params)) if params else ""
            return f"hysteria://{host}:{port}{q}#{quote(name)}"
        if p == "tuic":
            params = []
            if d.get("congestion_control"): params.append("congestion_control=" + quote(d["congestion_control"]))
            if d.get("alpn"): params.append("alpn=" + quote(d["alpn"]))
            if d.get("sni"): params.append("sni=" + quote(d["sni"]))
            if d.get("udp_relay_mode"): params.append("udp_relay_mode=" + quote(d["udp_relay_mode"]))
            if d.get("allow_insecure") in ("1", "true", True): params.append("allow_insecure=1")
            q = ("?" + "&".join(params)) if params else ""
            cred = quote(d.get("uuid", "")) + ":" + quote(d.get("password", ""))
            return f"tuic://{cred}@{host}:{port}{q}#{quote(name)}"
        if p in ("socks", "http", "https"):
            cred = ""
            if d.get("username"):
                cred = quote(d["username"]) + (":" + quote(d.get("password", "")) if d.get("password") else "") + "@"
            scheme = "http" if p == "http" else ("https" if p == "https" else "socks")
            return f"{scheme}://{cred}{host}:{port}#{quote(name)}"
    except Exception:
        pass
    return node.get("raw") or ""
