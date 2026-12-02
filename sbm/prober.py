"""IP 情报探测任务：后台并发解析 + 查询，实时上报进度。"""
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import ipprobe, region
from .db import now

# 并发数不宜过高：ip-api 限流由 ipprobe 内部管控
WORKERS = 8


class ProbeJob:
    """一次探测任务的状态容器。"""

    def __init__(self):
        self.running = False
        self.total = 0
        self.done = 0
        self.ok = 0
        self.failed = 0
        self.started_at = ""
        self.finished = True
        self.error = ""


class Prober:
    def __init__(self, store):
        self.store = store
        self.job = ProbeJob()
        self._lock = threading.Lock()

    def status(self) -> dict:
        with self._lock:
            j = self.job
            return {"running": j.running, "total": j.total, "done": j.done,
                    "ok": j.ok, "failed": j.failed, "started_at": j.started_at,
                    "finished": j.finished, "error": j.error}

    def start(self, node_ids=None) -> tuple[dict | None, str | None]:
        """启动探测。node_ids 为空表示全部节点。"""
        with self._lock:
            if self.job.running:
                return None, "已有探测任务在运行"
        if node_ids:
            rows = [r for r in (self.store.get_node(int(i)) for i in node_ids) if r]
        else:
            rows = self.store.list_nodes(limit=100000)
        if not rows:
            return None, "没有可探测的节点"
        with self._lock:
            self.job = ProbeJob()
            self.job.running = True
            self.job.finished = False
            self.job.total = len(rows)
            self.job.started_at = now()
        threading.Thread(target=self._run, args=(rows,), daemon=True,
                         name="sbm-probe").start()
        return self.status(), None

    def _run(self, rows) -> None:
        settings = self.store.settings()
        provider = settings.get("probe.provider") or ipprobe.PROVIDER_IPAPI
        token = settings.get("probe.ipinfo_token") or ""
        use_ip_region = bool(settings.get("probe.use_ip_region", True))
        try:
            with ThreadPoolExecutor(max_workers=WORKERS) as ex:
                futures = {ex.submit(self._probe_one, r, provider, token, use_ip_region): r
                           for r in rows}
                for fut in as_completed(futures):
                    ok = fut.result()
                    with self._lock:
                        self.job.done += 1
                        if ok:
                            self.job.ok += 1
                        else:
                            self.job.failed += 1
        except Exception as e:  # noqa: BLE001
            with self._lock:
                self.job.error = f"探测异常: {e}"
        finally:
            with self._lock:
                self.job.running = False
                self.job.finished = True

    def _probe_one(self, row: dict, provider: str, token: str, use_ip_region: bool) -> bool:
        """探测单个节点并写回数据库。返回是否成功获得情报。"""
        try:
            info = ipprobe.probe(row["host"], provider=provider, token=token)
        except Exception as e:  # noqa: BLE001
            self.store.db.execute(
                "UPDATE nodes SET ip_error=?, last_probe=? WHERE id=?",
                (f"探测异常: {e}", now(), row["id"]))
            return False

        if info.get("error"):
            self.store.db.execute(
                "UPDATE nodes SET ip=?, ip_error=?, last_probe=? WHERE id=?",
                (info.get("ip", ""), info["error"], now(), row["id"]))
            return False

        # 用 IP 归属地校正名称猜测的地区
        cn_name, flag = ipprobe.country_to_region(info["country_code"])
        name_region, name_flag = region.detect(row["name"])
        if use_ip_region and cn_name:
            final_region, final_flag = cn_name, flag
        else:
            final_region, final_flag = name_region, name_flag

        self.store.db.execute(
            "UPDATE nodes SET ip=?, ip_country=?, ip_cc=?, ip_region=?, ip_city=?,"
            " ip_isp=?, ip_asn=?, line_type=?, risk_score=?, risk_level=?,"
            " region=?, flag=?, ip_error='', last_probe=? WHERE id=?",
            (info["ip"], info["country"], info["country_code"], info["region"],
             info["city"], info["isp"], info["asn"], info["line_type"],
             info["risk_score"], info["risk_level"], final_region, final_flag,
             now(), row["id"]))
        return True
