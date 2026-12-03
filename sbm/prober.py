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
        self.cached = 0      # 命中缓存数（省下的请求）
        self.started_at = ""
        self.finished = True
        self.error = ""


class Prober:
    def __init__(self, store):
        self.store = store
        self.job = ProbeJob()
        self._lock = threading.Lock()
        # 同一 IP 在本次任务内的并发去重：避免多节点同 IP 时重复请求
        self._inflight: dict[str, threading.Lock] = {}
        self._inflight_guard = threading.Lock()

    def status(self) -> dict:
        with self._lock:
            j = self.job
            return {"running": j.running, "total": j.total, "done": j.done,
                    "ok": j.ok, "failed": j.failed, "cached": j.cached,
                    "started_at": j.started_at,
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
        check_native = bool(settings.get("probe.check_native", False))
        try:
            with ThreadPoolExecutor(max_workers=WORKERS) as ex:
                futures = {ex.submit(self._probe_one, r, provider, token,
                                     use_ip_region, check_native): r for r in rows}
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

    def _probe_one(self, row: dict, provider: str, token: str,
                   use_ip_region: bool, check_native: bool) -> bool:
        """探测单个节点并写回数据库。返回是否成功获得情报。

        优先命中缓存；同 IP 并发请求会串行化，避免重复打接口。
        """
        try:
            info = self._probe_with_cache(row["host"], provider, token, check_native)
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
            " native=?, ip_reg_cc=?, is_vpn=?, is_tor=?, is_relay=?, is_anycast=?,"
            " ip_sources=?, region=?, flag=?, ip_error='', last_probe=? WHERE id=?",
            (info["ip"], info["country"], info["country_code"], info["region"],
             info["city"], info["isp"], info["asn"], info["line_type"],
             info["risk_score"], info["risk_level"],
             info.get("native", ""), info.get("registered_cc", ""),
             info.get("is_vpn", 0), info.get("is_tor", 0),
             info.get("is_relay", 0), info.get("is_anycast", 0),
             info.get("sources", ""),
             final_region, final_flag, now(), row["id"]))
        return True

    # ---------- 缓存 ----------
    def _probe_with_cache(self, host: str, provider: str, token: str,
                          check_native: bool) -> dict:
        """带缓存与并发去重的探测。

        1. 先解析域名拿到 IP（本地操作，很便宜）
        2. 命中未过期缓存 → 直接返回（计入 cached 统计）
        3. 否则拿该 IP 的排他锁，串行化同 IP 的并发请求
        4. 锁内再查一次缓存，仍无则真正请求并写缓存
        """
        ip = ipprobe.resolve_host(host)
        if not ip:
            return {"error": "域名解析失败", "ip": ""}
        if ipprobe.is_private(ip):
            return {"error": "内网或保留地址", "ip": ip}

        # 缓存键包含 provider 与是否判定原生，切换配置后不会误用旧结果
        cache_key = f"{provider}|{'native' if check_native else 'plain'}|{ip}"
        max_age = self._cache_seconds()
        if max_age > 0:
            hit = self.store.db.cache_get(cache_key, max_age)
            if hit:
                with self._lock:
                    self.job.cached += 1
                return hit

        # 同 IP 串行化：多个节点共用同一 IP 时只发一次请求
        with self._lock_for_ip(cache_key):
            if max_age > 0:
                hit = self.store.db.cache_get(cache_key, max_age)
                if hit:
                    with self._lock:
                        self.job.cached += 1
                    return hit
            info = ipprobe.probe(ip, provider=provider, token=token,
                                 check_native=check_native)
            # 只缓存成功结果，失败不缓存以便下次重试
            if max_age > 0 and not info.get("error"):
                try:
                    self.store.db.cache_put(cache_key, provider, info)
                except Exception:  # noqa: BLE001
                    pass
            return info

    def _cache_seconds(self) -> int:
        try:
            hours = float(self.store.settings().get("probe.cache_hours", 168) or 0)
        except (TypeError, ValueError):
            hours = 168
        return max(0, int(hours * 3600))

    def _lock_for_ip(self, key: str) -> threading.Lock:
        with self._inflight_guard:
            lock = self._inflight.get(key)
            if lock is None:
                lock = threading.Lock()
                self._inflight[key] = lock
            return lock
