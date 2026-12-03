"""业务逻辑层：订阅管理、节点管理、去重、导出渲染。"""
import gzip
import json as _json
import secrets
from datetime import datetime
from urllib import request as _rq
from urllib.parse import urlparse

from . import clashio, config, region, uri, yamlite
from .db import DB, now


def fetch_url(url: str, ua: str, timeout: float) -> str:
    """拉取订阅内容（跟随重定向，支持 gzip）。"""
    req = _rq.Request(url, headers={
        "User-Agent": ua,
        "Accept": "*/*",
        "Accept-Encoding": "identity",
    })
    with _rq.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
        if resp.headers.get("Content-Encoding", "").lower() == "gzip":
            data = gzip.decompress(data)
        charset = resp.headers.get_content_charset() or "utf-8"
    return data.decode(charset, errors="replace")


def _parse_time(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


class Store:
    def __init__(self, db: DB | None = None):
        self.db = db or DB()
        self._updating: set[int] = set()  # 正在更新的订阅，防重入

    # ==================== 设置 ====================
    def settings(self) -> dict:
        return self.db.all_settings()

    def update_settings(self, patch: dict) -> dict:
        allowed = set(config.DEFAULT_SETTINGS)
        for k, v in patch.items():
            if k not in allowed:
                continue
            if k.startswith("clash.") and k.endswith("_rules"):
                if isinstance(v, str):
                    v = [ln.strip() for ln in v.splitlines() if ln.strip()]
                else:
                    v = [str(x).strip() for x in (v or []) if str(x).strip()]
            self.db.set_setting(k, v)
        return self.settings()

    # ==================== 订阅 ====================
    def list_subs(self) -> list[dict]:
        return self.db.query("SELECT * FROM subs ORDER BY id")

    def get_sub(self, sid: int) -> dict | None:
        return self.db.query_one("SELECT * FROM subs WHERE id=?", (sid,))

    def create_sub(self, name: str, url: str = "", kind: str = "remote",
                   interval_min: int = 0, remarks: str = "") -> dict:
        sid = self.db.execute(
            "INSERT INTO subs(name,url,kind,interval_min,remarks,created_at) VALUES(?,?,?,?,?,?)",
            (name.strip() or "未命名订阅", url.strip(), kind, int(interval_min or 0),
             remarks or "", now()))
        return self.get_sub(sid)

    def update_sub(self, sid: int, patch: dict) -> dict | None:
        sub = self.get_sub(sid)
        if not sub:
            return None
        fields = {}
        if "name" in patch:
            fields["name"] = str(patch["name"]).strip() or sub["name"]
        if "url" in patch:
            fields["url"] = str(patch["url"]).strip()
        if "interval_min" in patch:
            fields["interval_min"] = int(patch["interval_min"] or 0)
        if "enabled" in patch:
            fields["enabled"] = 1 if patch["enabled"] else 0
        if "remarks" in patch:
            fields["remarks"] = str(patch["remarks"])
        for k, v in fields.items():
            self.db.execute(f"UPDATE subs SET {k}=? WHERE id=?", (v, sid))
        return self.get_sub(sid)

    def delete_sub(self, sid: int) -> bool:
        sub = self.get_sub(sid)
        if not sub:
            return False
        self.db.execute("DELETE FROM nodes WHERE sub_id=?", (sid,))
        self.db.execute("DELETE FROM subs WHERE id=?", (sid,))
        # 从导出配置的 include_subs 中移除
        for exp in self.list_exports():
            subs = _json.loads(exp["include_subs"] or "[]")
            if sid in subs:
                subs = [s for s in subs if s != sid]
                self.db.execute("UPDATE exports SET include_subs=? WHERE token=?",
                                (_json.dumps(subs), exp["token"]))
        return True

    def refresh_sub(self, sid: int) -> tuple[bool, str]:
        """拉取并更新订阅。返回 (是否成功, 消息)。"""
        sub = self.get_sub(sid)
        if not sub:
            return False, "订阅不存在"
        if not sub["url"]:
            return False, "手动订阅无 URL"
        if sid in self._updating:
            return False, "正在更新中"
        self._updating.add(sid)
        try:
            s = self.settings()
            try:
                text = fetch_url(sub["url"], s.get("fetch_ua"), float(s.get("fetch_timeout", 15)))
            except Exception as e:  # noqa: BLE001
                msg = f"拉取失败: {e}"
                self.db.execute("UPDATE subs SET last_status=? WHERE id=?", (msg, sid))
                return False, msg
            nodes, fmt = uri.parse_content(text)
            if not nodes:
                msg = f"解析失败（{fmt}）：未能识别出节点"
                self.db.execute("UPDATE subs SET last_status=? WHERE id=?", (msg, sid))
                return False, msg
            added, updated, skipped = self._upsert_nodes(sid, nodes)
            self._remove_stale(sid, nodes)
            count = self.db.query_one("SELECT COUNT(*) AS c FROM nodes WHERE sub_id=?", (sid,))["c"]
            msg = f"ok: +{added} 更新{updated} 跳过{skipped} 共{count} 节点 ({fmt})"
            self.db.execute(
                "UPDATE subs SET last_update=?, last_status=?, node_count=? WHERE id=?",
                (now(), msg, count, sid))
            return True, msg
        finally:
            self._updating.discard(sid)

    def _upsert_nodes(self, sid: int, nodes: list[dict]) -> tuple[int, int, int]:
        """节点入库（订阅内去重 + 可选全局去重）。返回 (新增, 更新, 跳过)。"""
        s = self.settings()
        global_dedup = bool(s.get("dedup_enabled", True))
        added = updated = skipped = 0
        existing = {r["dedup_key"]: r for r in
                    self.db.query("SELECT id,dedup_key FROM nodes WHERE sub_id=?", (sid,))}
        seen_keys: set[str] = set()
        for n in nodes:
            key = uri.dedup_key(n)
            if key in seen_keys:
                skipped += 1
                continue
            seen_keys.add(key)
            reg, flag = region.detect(n["name"])
            if key in existing:
                self.db.execute(
                    "UPDATE nodes SET name=?,host=?,port=?,detail=?,raw=?,dedup_key=?,region=?,flag=? WHERE id=?",
                    (n["name"], n["host"], n["port"], _json.dumps(n["detail"], ensure_ascii=False),
                     n["raw"][:2000], key, reg, flag, existing[key]["id"]))
                updated += 1
            else:
                if global_dedup:
                    dup = self.db.query_one(
                        "SELECT id FROM nodes WHERE dedup_key=? AND sub_id<>?", (key, sid))
                    if dup:
                        skipped += 1
                        continue
                self.db.execute(
                    "INSERT INTO nodes(sub_id,name,protocol,host,port,detail,raw,dedup_key,region,flag,created_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (sid, n["name"], n["protocol"], n["host"], n["port"],
                     _json.dumps(n["detail"], ensure_ascii=False), n["raw"][:2000],
                     key, reg, flag, now()))
                added += 1
        return added, updated, skipped

    def _remove_stale(self, sid: int, nodes: list[dict]) -> int:
        """删除订阅更新后已消失的节点。"""
        if not self.settings().get("remove_stale", True):
            return 0
        keys = [uri.dedup_key(n) for n in nodes]
        if not keys:
            return 0
        placeholders = ",".join("?" * len(keys))
        n = self.db.query_one(
            f"SELECT COUNT(*) AS c FROM nodes WHERE sub_id=? AND dedup_key NOT IN ({placeholders})",
            [sid] + keys)["c"]
        if n:
            self.db.execute(
                f"DELETE FROM nodes WHERE sub_id=? AND dedup_key NOT IN ({placeholders})",
                [sid] + keys)
        return n

    def import_manual(self, content: str, name: str = "手动导入", sub_id: int | None = None):
        """手动导入节点：解析文本并入库。sub_id 为空时新建手动订阅。"""
        nodes, fmt = uri.parse_content(content)
        if not nodes:
            return None, 0, 0, fmt
        if sub_id:
            sub = self.get_sub(sub_id)
            if not sub:
                return None, 0, 0, "订阅不存在"
        else:
            sub = self.create_sub(name, "", kind="manual")
        added, updated, skipped = self._upsert_nodes(sub["id"], nodes)
        count = self.db.query_one("SELECT COUNT(*) AS c FROM nodes WHERE sub_id=?", (sub["id"],))["c"]
        self.db.execute("UPDATE subs SET last_update=?, last_status=?, node_count=? WHERE id=?",
                        (now(), f"ok: 手动导入 +{added} 更新{updated}", count, sub["id"]))
        return self.get_sub(sub["id"]), added, updated, fmt

    def due_subs(self) -> list[dict]:
        """需要定时更新的订阅。"""
        out = []
        for sub in self.list_subs():
            if sub["kind"] != "remote" or not sub["enabled"] or sub["interval_min"] <= 0:
                continue
            t = _parse_time(sub["last_update"])
            if t is None or (datetime.now() - t).total_seconds() >= sub["interval_min"] * 60:
                out.append(sub)
        return out

    # ==================== 节点 ====================
    def list_nodes(self, sub_id=None, alive=None, region_name="", q="",
                   hidden=None, limit=500, offset=0, order="id",
                   line_type="", risk_level="", probed=None) -> list[dict]:
        sql = "SELECT * FROM nodes WHERE 1=1"
        params: list = []
        if sub_id:
            sql += " AND sub_id=?"
            params.append(sub_id)
        if alive is not None:
            sql += " AND alive=?"
            params.append(alive)
        if region_name:
            sql += " AND region=?"
            params.append(region_name)
        if hidden is not None:
            sql += " AND hidden=?"
            params.append(hidden)
        if line_type:
            sql += " AND line_type=?"
            params.append(line_type)
        if risk_level:
            sql += " AND risk_level=?"
            params.append(risk_level)
        if probed is not None:
            # probed=1 已探测成功（有 IP），probed=0 未探测
            sql += " AND ip<>''" if probed else " AND ip=''"
        if q:
            sql += " AND (name LIKE ? OR host LIKE ? OR ip LIKE ?)"
            params.extend([f"%{q}%", f"%{q}%", f"%{q}%"])
        order_sql = {
            "id": "id ASC", "-id": "id DESC", "name": "name ASC",
            "latency": "CASE WHEN alive=1 THEN 0 ELSE 1 END, latency ASC, id ASC",
            "risk": "CASE WHEN risk_score<0 THEN 1 ELSE 0 END, risk_score ASC, id ASC",
        }.get(order, "id ASC")
        sql += f" ORDER BY {order_sql} LIMIT ? OFFSET ?"
        params += [int(limit), int(offset)]
        return self.db.query(sql, params)

    def get_node(self, nid: int) -> dict | None:
        return self.db.query_one("SELECT * FROM nodes WHERE id=?", (nid,))

    def update_node(self, nid: int, patch: dict) -> dict | None:
        n = self.get_node(nid)
        if not n:
            return None
        if "name" in patch:
            name = str(patch["name"]).strip() or n["name"]
            reg, flag = region.detect(name)
            self.db.execute("UPDATE nodes SET name=?,region=?,flag=? WHERE id=?",
                            (name, reg, flag, nid))
        if "hidden" in patch:
            self.db.execute("UPDATE nodes SET hidden=? WHERE id=?",
                            (1 if patch["hidden"] else 0, nid))
        return self.get_node(nid)

    def delete_node(self, nid: int) -> bool:
        n = self.get_node(nid)
        if not n:
            return False
        self.db.execute("DELETE FROM nodes WHERE id=?", (nid,))
        return True

    def delete_nodes(self, ids: list[int]) -> int:
        if not ids:
            return 0
        placeholders = ",".join("?" * len(ids))
        before = self.db.query_one("SELECT COUNT(*) AS c FROM nodes")["c"]
        self.db.execute(f"DELETE FROM nodes WHERE id IN ({placeholders})", ids)
        after = self.db.query_one("SELECT COUNT(*) AS c FROM nodes")["c"]
        return before - after

    def set_nodes_hidden(self, ids: list[int], hidden: bool) -> int:
        if not ids:
            return 0
        placeholders = ",".join("?" * len(ids))
        self.db.execute(f"UPDATE nodes SET hidden=? WHERE id IN ({placeholders})",
                        [1 if hidden else 0] + list(ids))
        return len(ids)

    def region_stats(self) -> list[dict]:
        return self.db.query(
            "SELECT region, flag, COUNT(*) AS c FROM nodes WHERE region<>''"
            " GROUP BY region, flag ORDER BY c DESC")

    def overview(self) -> dict:
        subs = self.list_subs()
        row = self.db.query_one(
            "SELECT COUNT(*) AS total,"
            " SUM(CASE WHEN alive=1 THEN 1 ELSE 0 END) AS alive,"
            " SUM(CASE WHEN alive=-1 THEN 1 ELSE 0 END) AS dead,"
            " SUM(CASE WHEN alive=0 THEN 1 ELSE 0 END) AS unknown,"
            " SUM(CASE WHEN hidden=1 THEN 1 ELSE 0 END) AS hidden FROM nodes")
        regions = self.region_stats()
        return {
            "subs": len(subs),
            "remote_subs": sum(1 for s in subs if s["kind"] == "remote"),
            "manual_subs": sum(1 for s in subs if s["kind"] == "manual"),
            "nodes": row["total"] or 0,
            "alive": row["alive"] or 0,
            "dead": row["dead"] or 0,
            "unknown": row["unknown"] or 0,
            "hidden": row["hidden"] or 0,
            "regions": len(regions),
        }

    def sub_names(self) -> dict[int, str]:
        return {s["id"]: s["name"] for s in self.list_subs()}

    # ==================== 导出 ====================
    def list_exports(self) -> list[dict]:
        return self.db.query("SELECT * FROM exports ORDER BY created_at DESC, token")

    def get_export(self, token: str) -> dict | None:
        return self.db.query_one("SELECT * FROM exports WHERE token=?", (token,))

    def create_export(self, name: str, target: str, include_subs=None,
                      alive_only=False, include_hidden=False, name_filter="",
                      regions=None) -> dict:
        token = secrets.token_urlsafe(12)
        self.db.execute(
            "INSERT INTO exports(token,name,target,include_subs,alive_only,include_hidden,name_filter,regions,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (token, name.strip() or "导出配置", target,
             _json.dumps([int(x) for x in (include_subs or [])]),
             1 if alive_only else 0, 1 if include_hidden else 0,
             name_filter or "", _json.dumps(list(regions or [])), now()))
        return self.get_export(token)

    def update_export(self, token: str, patch: dict) -> dict | None:
        exp = self.get_export(token)
        if not exp:
            return None
        fields = {}
        if "name" in patch:
            fields["name"] = str(patch["name"]).strip() or exp["name"]
        if "target" in patch and patch["target"] in ("clash", "base64", "v2ray", "singbox"):
            fields["target"] = patch["target"]
        if "include_subs" in patch:
            fields["include_subs"] = _json.dumps([int(x) for x in (patch["include_subs"] or [])])
        if "alive_only" in patch:
            fields["alive_only"] = 1 if patch["alive_only"] else 0
        if "include_hidden" in patch:
            fields["include_hidden"] = 1 if patch["include_hidden"] else 0
        if "name_filter" in patch:
            fields["name_filter"] = str(patch["name_filter"])
        if "regions" in patch:
            fields["regions"] = _json.dumps(list(patch["regions"] or []))
        for k, v in fields.items():
            self.db.execute(f"UPDATE exports SET {k}=? WHERE token=?", (v, token))
        return self.get_export(token)

    def delete_export(self, token: str) -> bool:
        if not self.get_export(token):
            return False
        self.db.execute("DELETE FROM exports WHERE token=?", (token,))
        return True

    def export_nodes(self, exp: dict) -> list[dict]:
        """按导出配置筛选节点并转成标准节点形式。"""
        include_subs = _json.loads(exp["include_subs"] or "[]")
        regions = _json.loads(exp["regions"] or "[]")
        alive_only = bool(exp["alive_only"])
        include_hidden = bool(exp["include_hidden"])
        nf = (exp["name_filter"] or "").strip()
        out = []
        for r in self.db.query("SELECT * FROM nodes ORDER BY id"):
            if include_subs and r["sub_id"] not in include_subs:
                continue
            if regions and r["region"] not in regions:
                continue
            if alive_only and r["alive"] != 1:
                continue
            if not include_hidden and r["hidden"]:
                continue
            if nf and nf.lower() not in r["name"].lower():
                continue
            out.append({
                "protocol": r["protocol"], "name": r["name"], "host": r["host"],
                "port": r["port"], "detail": _json.loads(r["detail"] or "{}"),
                "raw": r["raw"], "region": r["region"], "flag": r["flag"],
                # IP 情报（导出时写入注释/元数据）
                "ip": r.get("ip") or "", "ip_country": r.get("ip_country") or "",
                "ip_cc": r.get("ip_cc") or "", "ip_city": r.get("ip_city") or "",
                "ip_isp": r.get("ip_isp") or "", "ip_asn": r.get("ip_asn") or "",
                "line_type": r.get("line_type") or "",
                "risk_score": r.get("risk_score", -1),
                "risk_level": r.get("risk_level") or "",
                "native": r.get("native") or "",
                "ip_reg_cc": r.get("ip_reg_cc") or "",
                "is_vpn": r.get("is_vpn", 0), "is_tor": r.get("is_tor", 0),
                "is_anycast": r.get("is_anycast", 0),
                "ip_sources": r.get("ip_sources") or "",
            })
        return out

    def render_nodes(self, nodes: list[dict], target: str) -> tuple[str, str, str]:
        """把节点列表渲染为指定格式，返回 (内容, Content-Type, 文件名)。"""
        s = self.settings()
        if target == "clash":
            cfg = clashio.build_clash_config(nodes, s)
            return yamlite.dumps(cfg), "text/yaml; charset=utf-8", "config.yaml"
        if target == "singbox":
            cfg = clashio.build_singbox_config(nodes, s)
            content = _json.dumps(cfg, ensure_ascii=False, indent=2)
            return content, "application/json; charset=utf-8", "config.json"
        # base64 / v2ray
        lines = "\n".join(filter(None, (uri.build_uri(n) for n in nodes)))
        import base64
        body = base64.b64encode(lines.encode()).decode()
        return body, "text/plain; charset=utf-8", "nodes.txt"

    def render_export(self, token: str) -> tuple[str, str, str] | None:
        """按导出配置渲染订阅内容，返回 (内容, Content-Type, 文件名)。"""
        exp = self.get_export(token)
        if not exp:
            return None
        return self.render_nodes(self.export_nodes(exp), exp["target"])
