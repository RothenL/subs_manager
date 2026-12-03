"""Clash / sing-box 配置的导入解析与导出生成（含 Clash 规则前置/后置）。"""
import json

from . import config, region, yamlite

# Clash type -> 本应用协议名
_TYPE_MAP = {
    "ss": "ss", "ssr": "ssr", "vmess": "vmess", "vless": "vless",
    "trojan": "trojan", "hysteria2": "hysteria2", "hysteria": "hysteria",
    "tuic": "tuic", "socks5": "socks", "http": "http",
}

_NETS = ("ws", "h2", "grpc", "httpupgrade")


def _t(opts, key, default=""):
    """从 dict 安全取值。"""
    if not isinstance(opts, dict):
        return default
    v = opts.get(key, default)
    return v if v is not None else default


def _join_list(v) -> str:
    if isinstance(v, list):
        return ",".join(str(x) for x in v)
    return str(v or "")


# ---------------- 导入：Clash YAML ----------------

def _clash_transport(detail: dict, p: dict) -> None:
    """从 Clash 代理字典提取传输层配置到 detail。"""
    net = str(_t(p, "network", "tcp")).lower()
    if net in _NETS:
        detail["net"] = net
    if net == "ws":
        ws = _t(p, "ws-opts", {})
        if _t(ws, "path"):
            detail["path"] = _t(ws, "path")
        host = _t(_t(ws, "headers", {}), "Host")
        if host:
            detail["host"] = host
    elif net == "h2":
        h2 = _t(p, "h2-opts", {})
        if _t(h2, "path"):
            detail["path"] = _t(h2, "path")
        hosts = _t(h2, "host", [])
        if hosts:
            detail["host"] = _join_list(hosts)
    elif net == "grpc":
        detail["serviceName"] = _t(_t(p, "grpc-opts", {}), "grpc-service-name")
    if p.get("tls"):
        detail["tls"] = "tls"
    sni = _t(p, "servername") or _t(p, "sni")
    if sni:
        detail["sni"] = sni
    if _t(p, "skip-cert-verify"):
        detail["allow_insecure"] = "1"
    alpn = _join_list(_t(p, "alpn"))
    if alpn:
        detail["alpn"] = alpn
    fp = _t(p, "client-fingerprint")
    if fp:
        detail["fp"] = fp


def clash_proxy_to_node(p: dict) -> dict | None:
    """单个 Clash proxy 字典 -> 节点。不支持的类型返回 None。"""
    t = str(_t(p, "type")).lower()
    proto = _TYPE_MAP.get(t)
    if not proto:
        return None
    host = str(_t(p, "server")).strip()
    port = p.get("port")
    try:
        port = int(port)
    except (ValueError, TypeError):
        return None
    if not host or not port:
        return None
    name = str(_t(p, "name")).strip() or host
    d: dict = {}
    if proto == "ss":
        d = {"method": _t(p, "cipher"), "password": _t(p, "password")}
        plugin = _t(p, "plugin")
        if plugin:
            d["plugin"] = plugin
            opts = _t(p, "plugin-opts", {})
            if isinstance(opts, dict):
                pairs = ";".join(f"{k}={v}" for k, v in opts.items() if v is not None)
                if pairs:
                    d["plugin_opts"] = pairs
    elif proto == "ssr":
        d = {"method": _t(p, "cipher"), "password": _t(p, "password"),
             "protocol": _t(p, "protocol"), "protocol_param": _t(p, "protocol-param"),
             "obfs": _t(p, "obfs"), "obfs_param": _t(p, "obfs-param"),
             "group": _t(p, "group")}
    elif proto == "vmess":
        d = {"id": _t(p, "uuid"), "aid": str(_t(p, "alterId", "0")),
             "scy": _t(p, "cipher", "auto"), "type": _t(p, "type") or "none"}
        _clash_transport(d, p)
    elif proto == "vless":
        d = {"id": _t(p, "uuid"), "encryption": "none", "flow": _t(p, "flow")}
        ro = _t(p, "reality-opts", {})
        if ro:
            d["security"] = "reality"
            d["pbk"] = _t(ro, "public-key")
            d["sid"] = _t(ro, "short-id")
            spx = _t(ro, "spider-x") or _t(ro, "spx")
            if spx:
                d["spx"] = spx
        elif p.get("tls"):
            d["security"] = "tls"
        _clash_transport(d, p)
    elif proto == "trojan":
        d = {"password": _t(p, "password"), "security": "tls"}
        _clash_transport(d, p)
        if not d.get("net"):
            d["net"] = "tcp"
    elif proto == "hysteria2":
        d = {"auth": _t(p, "password"), "sni": _t(p, "sni"),
             "obfs": _t(p, "obfs"), "obfs_password": _t(p, "obfs-password"),
             "up": _t(p, "up"), "down": _t(p, "down")}
        if p.get("skip-cert-verify"):
            d["insecure"] = "1"
        alpn = _join_list(_t(p, "alpn"))
        if alpn:
            d["alpn"] = alpn
        fp = _t(p, "client-fingerprint")
        if fp:
            d["fp"] = fp
    elif proto == "hysteria":
        d = {"auth": _t(p, "auth-str"), "up": _t(p, "up"), "down": _t(p, "down"),
             "obfs": _t(p, "obfs"), "obfs_password": _t(p, "obfs-password"),
             "alpn": _join_list(_t(p, "alpn")) or "h3", "sni": _t(p, "sni")}
        if p.get("skip-cert-verify"):
            d["insecure"] = "1"
    elif proto == "tuic":
        d = {"uuid": _t(p, "uuid"), "password": _t(p, "password"),
             "congestion_control": _t(p, "congestion-controller", "bbr"),
             "alpn": _join_list(_t(p, "alpn")) or "h3", "sni": _t(p, "sni"),
             "udp_relay_mode": _t(p, "udp-relay-mode", "native")}
        if p.get("skip-cert-verify"):
            d["allow_insecure"] = "1"
    elif proto == "socks":
        d = {"username": _t(p, "username"), "password": _t(p, "password")}
        if p.get("tls"):
            d["tls"] = "true"
    elif proto == "http":
        d = {"username": _t(p, "username"), "password": _t(p, "password")}
        if p.get("tls") or p.get("sni"):
            d["tls"] = "true"
    detail = {k: v for k, v in d.items() if v not in ("", None)}
    return {"protocol": proto, "name": name, "host": host, "port": port,
            "detail": detail, "raw": json.dumps(p, ensure_ascii=False)}


def parse_clash_proxies(text: str) -> list[dict]:
    """解析 Clash YAML 文本中的 proxies。"""
    try:
        data = yamlite.loads(text)
    except (ValueError, IndexError):
        return []
    if not isinstance(data, dict):
        return []
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        return []
    nodes = []
    for p in proxies:
        if isinstance(p, dict):
            n = clash_proxy_to_node(p)
            if n:
                nodes.append(n)
    return nodes


# ---------------- 导入：sing-box JSON ----------------

def _sb_transport(d: dict, tr: dict) -> None:
    t = str(_t(tr, "type", "tcp")).lower()
    net_map = {"ws": "ws", "grpc": "grpc", "httpupgrade": "httpupgrade", "http": "h2"}
    if t in net_map:
        d["net"] = net_map[t]
    if t == "ws":
        if _t(tr, "path"):
            d["path"] = _t(tr, "path")
        host = _t(_t(tr, "headers", {}), "Host")
        if host:
            d["host"] = host
    elif t == "grpc":
        if _t(tr, "service_name"):
            d["serviceName"] = _t(tr, "service_name")


def parse_singbox(j: dict) -> list[dict]:
    """解析 sing-box 配置中的 outbounds 为节点。"""
    nodes = []
    for ob in j.get("outbounds", []):
        if not isinstance(ob, dict):
            continue
        t = _t(ob, "type")
        host = _t(ob, "server")
        try:
            port = int(_t(ob, "server_port"))
        except (ValueError, TypeError):
            continue
        if not host or not port:
            continue
        name = _t(ob, "tag") or host
        d: dict = {}
        if t == "shadowsocks":
            proto = "ss"
            d = {"method": _t(ob, "method"), "password": _t(ob, "password")}
        elif t == "vmess":
            proto = "vmess"
            d = {"id": _t(ob, "uuid"), "aid": str(_t(ob, "alter_id", "0")),
                 "scy": _t(ob, "security", "auto")}
            _sb_transport(d, _t(ob, "transport", {}))
        elif t == "vless":
            proto = "vless"
            d = {"id": _t(ob, "uuid"), "flow": _t(ob, "flow")}
            _sb_transport(d, _t(ob, "transport", {}))
        elif t == "trojan":
            proto = "trojan"
            d = {"password": _t(ob, "password")}
            _sb_transport(d, _t(ob, "transport", {}))
        elif t == "hysteria2":
            proto = "hysteria2"
            d = {"auth": _t(ob, "password")}
            obfs = ob.get("obfs")
            if isinstance(obfs, dict):
                d["obfs"] = _t(obfs, "type")
                d["obfs_password"] = _t(obfs, "password")
            elif obfs:
                d["obfs"] = str(obfs)
            if _t(ob, "up"):
                d["up"] = _t(ob, "up")
            if _t(ob, "down"):
                d["down"] = _t(ob, "down")
        elif t == "tuic":
            proto = "tuic"
            d = {"uuid": _t(ob, "uuid"), "password": _t(ob, "password"),
                 "congestion_control": _t(ob, "congestion_control", "bbr")}
        else:
            continue
        tls = ob.get("tls")
        if isinstance(tls, dict):
            d["sni"] = _t(tls, "server_name")
            if tls.get("enabled"):
                d["tls"] = "tls"
                if tls.get("insecure"):
                    d["allow_insecure"] = "1"
            reality = tls.get("reality")
            if isinstance(reality, dict):
                d["security"] = "reality"
                d["pbk"] = _t(reality, "public_key")
                d["sid"] = _t(reality, "short_id")
        detail = {k: v for k, v in d.items() if v not in ("", None)}
        nodes.append({"protocol": proto, "name": name, "host": host, "port": port,
                      "detail": detail, "raw": json.dumps(ob, ensure_ascii=False)})
    return nodes


# ---------------- 导出：Clash proxy 字典 ----------------

def _transport_fields(d: dict, out: dict) -> None:
    """把 detail 中的传输层字段写入 Clash proxy 字典。"""
    net = d.get("net")
    if net in _NETS:
        out["network"] = net
    if net == "ws":
        ws: dict = {}
        if d.get("path"):
            ws["path"] = d["path"]
        if d.get("host"):
            ws["headers"] = {"Host": d["host"]}
        if ws:
            out["ws-opts"] = ws
    elif net == "h2":
        h2: dict = {}
        if d.get("host"):
            h2["host"] = [d["host"]]
        if d.get("path"):
            h2["path"] = d["path"]
        if h2:
            out["h2-opts"] = h2
    elif net == "grpc":
        if d.get("serviceName"):
            out["grpc-opts"] = {"grpc-service-name": d["serviceName"]}
    if d.get("tls") or d.get("security") in ("tls", "reality"):
        out["tls"] = True
    if d.get("sni"):
        out["servername"] = d["sni"]
    if d.get("fp"):
        out["client-fingerprint"] = d["fp"]
    if d.get("alpn"):
        out["alpn"] = [x for x in str(d["alpn"]).split(",") if x]
    if str(d.get("allow_insecure")) in ("1", "true", "True"):
        out["skip-cert-verify"] = True


def _intel_metadata(node: dict) -> dict:
    """把节点的 IP 情报整理成附加字段；无情报时返回空字典。"""
    lvl_labels = {"low": "低风险", "medium": "中风险", "high": "高风险"}
    type_labels = {"residential": "家宽", "mobile": "移动网络",
                   "hosting": "机房", "proxy": "代理/VPN"}
    native_labels = {"native": "原生", "broadcast": "广播"}
    meta: dict = {}
    if node.get("ip"):
        meta["ip"] = node["ip"]
    loc = " ".join(x for x in (node.get("ip_country"), node.get("ip_city")) if x)
    if loc:
        meta["location"] = loc
    # 原生 / 广播
    nat = native_labels.get(node.get("native") or "")
    if nat:
        reg = node.get("ip_reg_cc") or ""
        meta["ip-type"] = f"{nat}({reg})" if reg else nat
    if node.get("ip_isp"):
        meta["isp"] = node["ip_isp"]
    if node.get("ip_asn"):
        meta["asn"] = node["ip_asn"]
    if node.get("line_type"):
        meta["line-type"] = type_labels.get(node["line_type"], node["line_type"])
    score = node.get("risk_score", -1)
    if isinstance(score, int) and score >= 0:
        meta["risk-score"] = score
        meta["risk"] = lvl_labels.get(node.get("risk_level", ""), node.get("risk_level", ""))
    # 风险因子
    flags = [label for key, label in
             (("is_vpn", "VPN"), ("is_tor", "Tor"), ("is_anycast", "Anycast"))
             if node.get(key)]
    if flags:
        meta["flags"] = "/".join(flags)
    if node.get("ip_sources"):
        meta["sources"] = node["ip_sources"]
    return meta


def node_to_clash_proxy(node: dict) -> dict:
    p = node["protocol"]
    d = node.get("detail") or {}
    out: dict = {"name": node["name"], "type": p, "server": node["host"], "port": node["port"]}
    # IP 情报写入 metadata，便于客户端/用户查看（mihomo 忽略未知字段）
    meta = _intel_metadata(node)
    if meta:
        out["sbm-intel"] = meta
    if p == "ss":
        out["cipher"] = d.get("method", "aes-256-gcm")
        out["password"] = d.get("password", "")
        if d.get("plugin"):
            out["plugin"] = d["plugin"]
            opts: dict = {}
            for pair in str(d.get("plugin_opts", "")).split(";"):
                k, _, v = pair.partition("=")
                if k:
                    if k == "obfs":
                        opts["mode"] = v
                    elif k == "obfs-host":
                        opts["host"] = v
                    elif k == "mode":
                        opts["mode"] = v
                    else:
                        opts[k] = v
            if opts:
                out["plugin-opts"] = opts
    elif p == "ssr":
        out["cipher"] = d.get("method", "aes-256-cfb")
        out["password"] = d.get("password", "")
        out["protocol"] = d.get("protocol", "origin")
        if d.get("protocol_param"):
            out["protocol-param"] = d["protocol_param"]
        out["obfs"] = d.get("obfs", "plain")
        if d.get("obfs_param"):
            out["obfs-param"] = d["obfs_param"]
    elif p == "vmess":
        out["uuid"] = d.get("id", "")
        out["alterId"] = int(str(d.get("aid", "0")) or 0)
        out["cipher"] = d.get("scy", "auto")
        _transport_fields(d, out)
    elif p == "vless":
        out["uuid"] = d.get("id", "")
        if d.get("flow"):
            out["flow"] = d["flow"]
        ro: dict = {}
        if d.get("pbk"):
            ro["public-key"] = d["pbk"]
        if d.get("sid"):
            ro["short-id"] = d["sid"]
        if d.get("spx"):
            ro["spider-x"] = d["spx"]
        if ro:
            out["reality-opts"] = ro
        _transport_fields(d, out)
    elif p == "trojan":
        out["password"] = d.get("password", "")
        _transport_fields(d, out)
    elif p == "hysteria2":
        out["password"] = d.get("auth", "")
        if d.get("sni"):
            out["sni"] = d["sni"]
        if str(d.get("insecure")) in ("1", "true", "True"):
            out["skip-cert-verify"] = True
        if d.get("obfs"):
            out["obfs"] = d["obfs"]
        if d.get("obfs_password"):
            out["obfs-password"] = d["obfs_password"]
        if d.get("up"):
            out["up"] = d["up"]
        if d.get("down"):
            out["down"] = d["down"]
    elif p == "hysteria":
        out["auth-str"] = d.get("auth", "")
        for a, b in (("up", "up"), ("down", "down"), ("obfs", "obfs"),
                     ("obfs_password", "obfs-password"), ("sni", "sni")):
            if d.get(a):
                out[b] = d[a]
        if d.get("alpn"):
            out["alpn"] = [x for x in str(d["alpn"]).split(",") if x]
        if str(d.get("insecure")) in ("1", "true", "True"):
            out["skip-cert-verify"] = True
    elif p == "tuic":
        out["uuid"] = d.get("uuid", "")
        out["password"] = d.get("password", "")
        out["congestion-controller"] = d.get("congestion_control", "bbr")
        if d.get("alpn"):
            out["alpn"] = [x for x in str(d["alpn"]).split(",") if x]
        if d.get("sni"):
            out["sni"] = d["sni"]
        out["udp-relay-mode"] = d.get("udp_relay_mode", "native")
    elif p == "socks":
        # Clash/mihomo 没有 "socks" 类型，必须写 "socks5"
        out["type"] = "socks5"
        if d.get("username"):
            out["username"] = d["username"]
        if d.get("password"):
            out["password"] = d["password"]
        out["udp"] = True
    elif p in ("http", "https"):
        # Clash/mihomo 没有 "https" 代理类型，HTTPS 走 http + tls
        out["type"] = "http"
        if p == "https" or d.get("tls"):
            out["tls"] = True
        if d.get("username"):
            out["username"] = d["username"]
        if d.get("password"):
            out["password"] = d["password"]
    return out


# ---------------- 导出：完整配置 ----------------

def _dedupe_names(nodes: list[dict]) -> list[dict]:
    """导出时重名节点自动加序号。"""
    seen: dict[str, int] = {}
    for n in nodes:
        base = n["name"] or f"{n['protocol']}-{n['host']}"
        cnt = seen.get(base, 0) + 1
        seen[base] = cnt
        n["name"] = base if cnt == 1 else f"{base} #{cnt}"
    return nodes


def build_clash_config(nodes: list[dict], settings: dict) -> dict:
    """生成完整 mihomo/Clash 配置：代理组按地区分组，规则=前置+默认+后置。"""
    nodes = _dedupe_names([dict(n) for n in nodes])
    proxies = [node_to_clash_proxy(n) for n in nodes]
    all_names = [n["name"] for n in nodes]

    # 地区分组
    region_nodes: dict[str, list[str]] = {}
    for n in nodes:
        key = f"{n['flag']} {n['region']}" if n.get("region") else ""
        region_nodes.setdefault(key, []).append(n["name"])
    group_names = []
    url = "http://www.gstatic.com/generate_204"
    for key, names in region_nodes.items():
        if key and len(names) >= 1:
            group_names.append(key)
    groups = [
        {"name": config.GROUP_SELECT, "type": "select",
         "proxies": [config.GROUP_AUTO, "DIRECT"] + group_names + all_names},
        {"name": config.GROUP_AUTO, "type": "url-test", "url": url,
         "interval": 300, "tolerance": 50, "proxies": all_names or ["DIRECT"]},
    ]
    for key, names in sorted(region_nodes.items()):
        if key and len(names) >= 1:
            groups.append({"name": key, "type": "url-test", "url": url,
                           "interval": 300, "proxies": names})

    s = settings
    rules = (
        list(s.get("clash.prepend_rules") or [])
        + list(config.DEFAULT_RULES)
        + list(s.get("clash.append_rules") or [])
        + [f"MATCH,{config.GROUP_SELECT}"]
    )
    return {
        "port": s.get("clash.port", 7890),
        "socks-port": s.get("clash.socks_port", 7891),
        "allow-lan": bool(s.get("clash.allow_lan", False)),
        "mode": s.get("clash.mode", "rule"),
        "log-level": s.get("clash.log_level", "info"),
        "external-controller": s.get("clash.external_controller", "127.0.0.1:9090"),
        "unified-delay": True,
        "dns": {
            "enable": bool(s.get("clash.dns_enable", True)),
            "enhanced-mode": "fake-ip",
            "nameserver": ["223.5.5.5", "119.29.29.29"],
        },
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
    }


def build_singbox_config(nodes: list[dict], settings: dict) -> dict:
    """生成基础 sing-box 配置（出站 + 选择器/自动测速组）。"""
    nodes = _dedupe_names([dict(n) for n in nodes])
    all_names = [n["name"] for n in nodes]
    outbounds: list[dict] = [
        {"tag": config.GROUP_SELECT, "type": "selector",
         "outbounds": [config.GROUP_AUTO, "direct"] + all_names},
        {"tag": config.GROUP_AUTO, "type": "urltest", "url": "http://www.gstatic.com/generate_204",
         "interval": "5m", "outbounds": all_names or ["direct"]},
        {"tag": "direct", "type": "direct"},
    ]
    for n in nodes:
        ob = _node_to_singbox(n)
        if ob:
            outbounds.append(ob)
    return {
        "log": {"level": "warn"},
        "outbounds": outbounds,
        "route": {"final": config.GROUP_SELECT, "auto_detect_interface": True},
    }


def _node_to_singbox(n: dict) -> dict | None:
    p = n["protocol"]
    d = n.get("detail") or {}
    tls = {"enabled": True, "insecure": str(d.get("allow_insecure") or d.get("insecure")) in ("1", "true", "True")}
    if d.get("sni"):
        tls["server_name"] = d["sni"]
    if d.get("alpn"):
        tls["alpn"] = [x for x in str(d["alpn"]).split(",") if x]
    out: dict = {"tag": n["name"], "server": n["host"], "server_port": n["port"]}
    meta = _intel_metadata(n)
    if meta:
        out["_sbm"] = meta
    if p == "ss":
        out.update({"type": "shadowsocks", "method": d.get("method", "aes-256-gcm"),
                    "password": d.get("password", "")})
    elif p == "vmess":
        out.update({"type": "vmess", "uuid": d.get("id", ""),
                    "security": d.get("scy", "auto"), "alter_id": int(str(d.get("aid", "0")) or 0)})
    elif p == "vless":
        out.update({"type": "vless", "uuid": d.get("id", "")})
        if d.get("flow"):
            out["flow"] = d["flow"]
        if d.get("pbk"):
            tls["reality"] = {"public_key": d["pbk"], "short_id": d.get("sid", "")}
            tls["enabled"] = True
        tls["utls"] = {"enabled": True, "fingerprint": d.get("fp") or "chrome"}
    elif p == "trojan":
        out.update({"type": "trojan", "password": d.get("password", "")})
    elif p == "hysteria2":
        out.update({"type": "hysteria2", "password": d.get("auth", "")})
        if d.get("obfs"):
            out["obfs"] = {"type": d["obfs"], "password": d.get("obfs_password", "")}
    elif p == "tuic":
        out.update({"type": "tuic", "uuid": d.get("uuid", ""),
                    "password": d.get("password", ""),
                    "congestion_control": d.get("congestion_control", "bbr")})
    else:
        return None
    tr: dict = {}
    net = d.get("net")
    if net == "ws":
        tr = {"type": "ws"}
        if d.get("path"):
            tr["path"] = d["path"]
        if d.get("host"):
            tr["headers"] = {"Host": d["host"]}
    elif net == "grpc":
        tr = {"type": "grpc", "service_name": d.get("serviceName", "")}
    if tr:
        out["transport"] = tr
    if p in ("vmess", "vless", "trojan", "hysteria2", "tuic") and (d.get("tls") or d.get("security") in ("tls", "reality")):
        out["tls"] = tls
    elif p == "ss" and d.get("tls"):
        out["tls"] = tls
    return out
