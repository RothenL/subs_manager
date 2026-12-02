"""HTTP 服务：REST API + 静态前端 + 订阅链接端点。零第三方依赖。"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import auth, config
from .db import DB
from .prober import Prober
from .scheduler import log
from .store import Store
from .tester import UDP_PROTOCOLS, Tester

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}
MAX_BODY = 5 * 1024 * 1024

# 无需登录即可访问的路径（登录接口本身、订阅链接端点、前端静态资源）
PUBLIC_PATHS = {
    "/login",
    "/api/auth/status",
    "/api/auth/login",
    "/api/auth/logout",
    "/favicon.ico",
}
PUBLIC_PREFIXES = ("/sub/",)
# 静态资源后缀：登录页需要它们才能正常渲染，不能要求先登录
PUBLIC_STATIC_EXTS = (".css", ".js", ".svg", ".png", ".ico", ".woff", ".woff2", ".ttf")


class SBMServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, store: Store):
        super().__init__(addr, Handler)
        self.store = store
        self.tester = Tester(store)
        self.prober = Prober(store)
        self.sessions = auth.SessionStore()


class Handler(BaseHTTPRequestHandler):
    server_version = f"SBM/{config.VERSION}"
    protocol_version = "HTTP/1.1"

    # ---------- 基础 ----------
    def log_message(self, fmt, *args):  # 静默访问日志
        pass

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data, status: int = 200) -> None:
        ok = status < 400
        payload = {"ok": ok, "data" if ok else "error": data}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _raw(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self._send(status, body, ctype, extra)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _query(self) -> dict:
        qs = parse_qs(urlparse(self.path).query)
        return {k: v[0] for k, v in qs.items()}

    @property
    def store(self) -> Store:
        return self.server.store

    # ---------- 认证 ----------
    def _auth_enabled(self) -> bool:
        """是否启用鉴权：配置了密码哈希才算启用。"""
        return bool(self.store.settings().get("auth.password_hash"))

    def _session_token(self) -> str | None:
        return auth.parse_cookies(self.headers.get("Cookie")).get(auth.SESSION_COOKIE)

    def _is_authenticated(self) -> bool:
        return self.server.sessions.valid(self._session_token())

    def _is_public(self, path: str) -> bool:
        if path in PUBLIC_PATHS:
            return True
        if any(path.startswith(p) for p in PUBLIC_PREFIXES):
            return True
        # 静态资源放行：登录页依赖 style.css / app.js，否则样式会失效
        # 只放行 web 目录下的静态文件，不涉及任何业务数据
        if path.lower().endswith(PUBLIC_STATIC_EXTS):
            return True
        return False

    def _deny(self, path: str) -> None:
        """未登录：API 返回 401，页面重定向到登录页。"""
        if path.startswith("/api/"):
            self._json("未登录或会话已过期", 401)
            return
        self._send(302, b"", "text/plain; charset=utf-8",
                   {"Location": "/login", "Cache-Control": "no-store"})

    # ---------- 路由 ----------
    def _route(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            # 鉴权拦截：启用密码后，除白名单外一律要求登录
            if self._auth_enabled() and not self._is_public(path) and not self._is_authenticated():
                self._deny(path)
                return
            for m, pattern, fn in _ROUTES:
                if m != method:
                    continue
                match = re.fullmatch(pattern, path)
                if match:
                    fn(self, match, self._body(), self._query())
                    return
            self._json("接口不存在", 404)
        except Exception as e:  # noqa: BLE001
            log(f"API 异常 {method} {path}: {e!r}")
            self._json(f"服务器错误: {e}", 500)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PATCH(self):
        self._route("PATCH")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")

    def do_HEAD(self):
        self._route("GET")


# ---------- API 处理函数 ----------
def _h_overview(h, m, b, q):
    h._json(h.store.overview())


def _h_subs_list(h, m, b, q):
    h._json(h.store.list_subs())


def _h_sub_create(h, m, b, q):
    url = str(b.get("url") or "").strip()
    if b.get("kind") == "manual" or (not url and b.get("content")):
        sub, added, updated, fmt = h.store.import_manual(
            b.get("content") or "", b.get("name") or "手动订阅", b.get("sub_id"))
        if not sub:
            h._json(f"导入失败：未解析出节点（{fmt}）", 400)
            return
        h._json({"sub": sub, "added": added, "updated": updated})
        return
    if not url:
        h._json("请填写订阅 URL", 400)
        return
    if not re.match(r"^https?://", url, re.I):
        h._json("URL 必须以 http:// 或 https:// 开头", 400)
        return
    sub = h.store.create_sub(
        b.get("name") or url.split("//", 1)[1][:40], url,
        interval_min=b.get("interval_min") or 0, remarks=b.get("remarks") or "")
    # 后台立即拉取一次
    def _bg():
        ok, msg = h.store.refresh_sub(sub["id"])
        log(f"新增订阅 #{sub['id']} 拉取{'成功' if ok else '失败'}: {msg}")
    threading.Thread(target=_bg, daemon=True).start()
    h._json({"sub": sub, "message": "已创建，正在后台拉取"})


def _h_sub_import(h, m, b, q):
    content = str(b.get("content") or "")
    if not content.strip():
        h._json("请粘贴节点或订阅内容", 400)
        return
    sub, added, updated, fmt = h.store.import_manual(
        content, b.get("name") or "手动导入", b.get("sub_id"))
    if not sub:
        h._json(f"导入失败：未解析出节点（{fmt}）", 400)
        return
    h._json({"sub": sub, "added": added, "updated": updated})


def _h_sub_update(h, m, b, q):
    sid = int(m.group(1))
    sub = h.store.get_sub(sid)
    if not sub:
        h._json("订阅不存在", 404)
        return
    if sub["kind"] == "manual":
        h._json("手动订阅无需拉取更新", 400)
        return
    ok, msg = h.store.refresh_sub(sid)
    h._json({"ok": ok, "message": msg, "sub": h.store.get_sub(sid)}, 200 if ok else 502)


def _h_sub_patch(h, m, b, q):
    sub = h.store.update_sub(int(m.group(1)), b)
    h._json(sub if sub else "订阅不存在", 200 if sub else 404)


def _h_sub_delete(h, m, b, q):
    ok = h.store.delete_sub(int(m.group(1)))
    h._json("已删除" if ok else "订阅不存在", 200 if ok else 404)


def _h_nodes_list(h, m, b, q):
    alive = q.get("alive")
    probed = q.get("probed")
    rows = h.store.list_nodes(
        sub_id=int(q["sub_id"]) if q.get("sub_id") else None,
        alive=int(alive) if alive not in (None, "") else None,
        region_name=q.get("region") or "",
        q=q.get("q") or "",
        hidden=int(q["hidden"]) if q.get("hidden") not in (None, "") else None,
        line_type=q.get("line_type") or "",
        risk_level=q.get("risk_level") or "",
        probed=int(probed) if probed not in (None, "") else None,
        limit=min(int(q.get("limit") or 500), 5000),
        offset=int(q.get("offset") or 0),
        order=q.get("order") or "id")
    names = h.store.sub_names()
    for r in rows:
        r.pop("raw", None)
        r.pop("detail", None)
        r["sub_name"] = names.get(r["sub_id"], "?")
    h._json(rows)


def _h_node_patch(h, m, b, q):
    n = h.store.update_node(int(m.group(1)), b)
    if not n:
        h._json("节点不存在", 404)
        return
    n.pop("raw", None)
    h._json(n)


def _h_node_delete(h, m, b, q):
    ok = h.store.delete_node(int(m.group(1)))
    h._json("已删除" if ok else "节点不存在", 200 if ok else 404)


def _h_nodes_batch(h, m, b, q):
    ids = [int(i) for i in (b.get("ids") or [])]
    action = b.get("action")
    if not ids:
        h._json("未选择节点", 400)
        return
    if action == "delete":
        h._json({"deleted": h.store.delete_nodes(ids)})
    elif action == "hide":
        h._json({"hidden": h.store.set_nodes_hidden(ids, True)})
    elif action == "unhide":
        h._json({"hidden": h.store.set_nodes_hidden(ids, False)})
    else:
        h._json("不支持的操作", 400)


def _h_probe_start(h, m, b, q):
    """启动 IP 详细探测。ids 为空表示全部节点。"""
    job, err = h.server.prober.start(node_ids=b.get("ids") or None)
    if err:
        h._json(err, 400)
        return
    h._json(job)


def _h_probe_status(h, m, b, q):
    h._json(h.server.prober.status())


def _h_regions(h, m, b, q):
    h._json(h.store.region_stats())


def _h_test_start(h, m, b, q):
    job, err = h.server.tester.start(
        node_ids=b.get("ids"), sub_id=b.get("sub_id"),
    )
    if err:
        h._json(err, 400)
        return
    h._json(job)


def _h_test_status(h, m, b, q):
    h._json(h.server.tester.status())


def _h_settings_get(h, m, b, q):
    s = h.store.settings()
    # 绝不把密码哈希返回给前端，仅告知是否已设置
    auth_enabled = bool(s.get("auth.password_hash"))
    s.pop("auth.password_hash", None)
    s["auth.enabled"] = auth_enabled
    h._json({"settings": s, "default_rules": config.DEFAULT_RULES,
             "version": config.VERSION, "udp_protocols": sorted(UDP_PROTOCOLS)})


def _h_settings_put(h, m, b, q):
    # 认证字段只能通过专用接口修改，避免绕过旧密码校验
    payload = {k: v for k, v in (b or {}).items() if not str(k).startswith("auth.")}
    updated = h.store.update_settings(payload)
    auth_enabled = bool(updated.get("auth.password_hash"))
    updated.pop("auth.password_hash", None)
    updated["auth.enabled"] = auth_enabled
    h._json(updated)


def _h_exports_list(h, m, b, q):
    h._json(h.store.list_exports())


def _h_export_create(h, m, b, q):
    target = b.get("target")
    if target not in ("clash", "base64", "v2ray", "singbox"):
        h._json("目标格式必须是 clash/base64/v2ray/singbox", 400)
        return
    exp = h.store.create_export(
        b.get("name") or "导出配置", target,
        include_subs=b.get("include_subs") or [],
        alive_only=bool(b.get("alive_only")),
        include_hidden=bool(b.get("include_hidden")),
        name_filter=b.get("name_filter") or "",
        regions=b.get("regions") or [])
    h._json(exp)


def _h_export_patch(h, m, b, q):
    exp = h.store.update_export(m.group(1), b)
    h._json(exp if exp else "导出配置不存在", 200 if exp else 404)


def _h_export_delete(h, m, b, q):
    ok = h.store.delete_export(m.group(1))
    h._json("已删除" if ok else "导出配置不存在", 200 if ok else 404)


def _h_login_page(h, m, b, q):
    """登录页：已登录则直接回首页，未设置密码则提示先配置。"""
    if not h._auth_enabled():
        h._send(302, b"", "text/plain; charset=utf-8", {"Location": "/"})
        return
    if h._is_authenticated():
        h._send(302, b"", "text/plain; charset=utf-8", {"Location": "/"})
        return
    import os
    fname = os.path.join(config.WEB_DIR, "login.html")
    if not os.path.isfile(fname):
        h._raw(500, "登录页缺失".encode("utf-8"), "text/plain; charset=utf-8")
        return
    with open(fname, "rb") as f:
        h._raw(200, f.read(), "text/html; charset=utf-8", {"Cache-Control": "no-store"})


def _h_auth_status(h, m, b, q):
    """登录状态：前端据此决定是否跳转登录页。"""
    enabled = h._auth_enabled()
    authed = h._is_authenticated()
    username = h.store.settings().get("auth.username") or "admin"
    h._json({"enabled": enabled, "authenticated": authed,
             "username": username if authed else ""})


def _h_login(h, m, b, q):
    s = h.store.settings()
    if not s.get("auth.password_hash"):
        h._json("尚未设置密码，请先在设置中配置", 400)
        return
    username = str(b.get("username") or "").strip()
    password = str(b.get("password") or "")
    stored_user = str(s.get("auth.username") or "admin")
    # 用户名用常量时间比较，避免通过响应时间推断
    import hmac as _hmac
    user_ok = _hmac.compare_digest(username.encode(), stored_user.encode())
    pass_ok = auth.verify_password(password, s.get("auth.password_hash"))
    if not (user_ok and pass_ok):
        log(f"登录失败：来自 {h.client_address[0]} 用户名 {username!r}")
        h._json("用户名或密码错误", 401)
        return
    token = h.server.sessions.create()
    h._send(200, json.dumps({"ok": True, "data": {"redirect": "/"}},
                            ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
            {"Set-Cookie": f"{auth.SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={auth.SESSION_TTL}",
             "Cache-Control": "no-store"})
    log(f"登录成功：来自 {h.client_address[0]} 用户名 {username!r}")


def _h_logout(h, m, b, q):
    h.server.sessions.revoke(h._session_token())
    h._send(200, json.dumps({"ok": True, "data": "已退出登录"},
                            ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
            {"Set-Cookie": f"{auth.SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
             "Cache-Control": "no-store"})


def _h_password_change(h, m, b, q):
    """修改密码：需已登录；验证旧密码（未设置密码时可不填）。"""
    s = h.store.settings()
    stored = s.get("auth.password_hash") or ""
    old = str(b.get("old_password") or "")
    new = str(b.get("new_password") or "")
    if len(new) < 6:
        h._json("新密码至少 6 位", 400)
        return
    if stored and not auth.verify_password(old, stored):
        h._json("原密码错误", 403)
        return
    username = str(b.get("username") or s.get("auth.username") or "admin").strip() or "admin"
    h.store.update_settings({
        "auth.username": username,
        "auth.password_hash": auth.hash_password(new),
    })
    # 改密后让所有会话失效，强制重新登录
    h.server.sessions.revoke_all()
    log(f"密码已更新（用户名 {username!r}），全部会话已失效")
    h._json({"ok": True, "message": "密码已更新，请重新登录"})


def _h_password_disable(h, m, b, q):
    """清除密码以关闭鉴权（需提供当前密码）。"""
    s = h.store.settings()
    stored = s.get("auth.password_hash") or ""
    if stored and not auth.verify_password(str(b.get("password") or ""), stored):
        h._json("密码错误", 403)
        return
    h.store.update_settings({"auth.password_hash": ""})
    h.server.sessions.revoke_all()
    log("鉴权已关闭（密码被清除）")
    h._json({"ok": True, "message": "鉴权已关闭"})


def _h_preview(h, m, b, q):
    target = q.get("target") or "clash"
    if target not in ("clash", "base64", "v2ray", "singbox"):
        h._json("不支持的目标格式", 400)
        return
    exp = {"include_subs": "[]", "alive_only": 1 if q.get("alive_only") == "1" else 0,
           "include_hidden": 0, "name_filter": q.get("name_filter") or "",
           "regions": "[]", "target": target}
    content, ctype, _ = h.store.render_nodes(h.store.export_nodes(exp), target)
    h._raw(200, content.encode("utf-8"), ctype)


def _h_sub_link(h, m, b, q):
    """订阅链接端点：GET /sub/<token>?target=xxx（target 可覆盖导出配置默认值）。"""
    token = m.group(1)
    exp = h.store.get_export(token)
    if not exp:
        h._raw(404, "subscription token not found".encode(), "text/plain; charset=utf-8")
        return
    target = q.get("target")
    if target in ("clash", "base64", "v2ray", "singbox") and target != exp["target"]:
        exp = dict(exp)
        exp["target"] = target
    content, ctype, filename = h.store.render_export(token) if target is None else \
        h.store.render_nodes(h.store.export_nodes(exp), target)
    h._raw(200, content.encode("utf-8"), ctype,
           {"Profile-Update-Interval": "24",
            "Content-Disposition": f'inline; filename="{filename}"'})


def _h_static(h, m, b, q):
    import os
    path = urlparse(h.path).path
    if path in ("/", "/index.html"):
        path = "/index.html"
    fname = os.path.normpath(os.path.join(config.WEB_DIR, path.lstrip("/")))
    if not fname.startswith(os.path.normpath(config.WEB_DIR)) or not os.path.isfile(fname):
        h._raw(404, b"Not Found", "text/plain; charset=utf-8")
        return
    ext = os.path.splitext(fname)[1].lower()
    ctype = STATIC_TYPES.get(ext, "application/octet-stream")
    with open(fname, "rb") as f:
        h._raw(200, f.read(), ctype)


_ROUTES = [
    ("GET", r"/login", _h_login_page),
    ("GET", r"/api/auth/status", _h_auth_status),
    ("POST", r"/api/auth/login", _h_login),
    ("POST", r"/api/auth/logout", _h_logout),
    ("POST", r"/api/auth/password", _h_password_change),
    ("POST", r"/api/auth/disable", _h_password_disable),
    ("GET", r"/api/overview", _h_overview),
    ("GET", r"/api/subs", _h_subs_list),
    ("POST", r"/api/subs", _h_sub_create),
    ("POST", r"/api/subs/import", _h_sub_import),
    ("PATCH", r"/api/subs/(\d+)", _h_sub_patch),
    ("DELETE", r"/api/subs/(\d+)", _h_sub_delete),
    ("POST", r"/api/subs/(\d+)/refresh", _h_sub_update),
    ("GET", r"/api/nodes", _h_nodes_list),
    ("PATCH", r"/api/nodes/(\d+)", _h_node_patch),
    ("DELETE", r"/api/nodes/(\d+)", _h_node_delete),
    ("POST", r"/api/nodes/batch", _h_nodes_batch),
    ("GET", r"/api/regions", _h_regions),
    ("POST", r"/api/test", _h_test_start),
    ("GET", r"/api/test/status", _h_test_status),
    ("POST", r"/api/probe", _h_probe_start),
    ("GET", r"/api/probe/status", _h_probe_status),
    ("GET", r"/api/settings", _h_settings_get),
    ("PUT", r"/api/settings", _h_settings_put),
    ("GET", r"/api/exports", _h_exports_list),
    ("POST", r"/api/exports", _h_export_create),
    ("PATCH", r"/api/exports/([A-Za-z0-9_\-]+)", _h_export_patch),
    ("DELETE", r"/api/exports/([A-Za-z0-9_\-]+)", _h_export_delete),
    ("GET", r"/api/preview", _h_preview),
    ("GET", r"/sub/([A-Za-z0-9_\-]+)", _h_sub_link),
    ("GET", r"/.*", _h_static),
]


def create_server(host: str, port: int, store: Store) -> SBMServer:
    return SBMServer((host, port), store)
