"""节点测活：TCP 连通性 + 延迟测量（线程池并发）。"""
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from .db import now

# 基于 UDP 的协议无法用 TCP 探测，标记为"未测试"
UDP_PROTOCOLS = {"hysteria", "hysteria2", "tuic"}


class Tester:
    def __init__(self, store):
        self.store = store
        self._lock = threading.Lock()
        self.job: dict = {"id": 0, "running": False, "total": 0, "done": 0,
                          "alive": 0, "dead": 0, "skipped": 0, "started_at": "", "finished": True}

    # ---------- 对外 ----------
    def start(self, node_ids=None, sub_id=None) -> tuple[dict | None, str | None]:
        """启动一次测试。返回 (job, 错误信息)。"""
        with self._lock:
            if self.job["running"]:
                return None, "已有测试任务在运行"
        if node_ids:
            rows = [self.store.get_node(int(i)) for i in node_ids]
            rows = [r for r in rows if r]
        elif sub_id:
            rows = self.store.list_nodes(sub_id=int(sub_id))
        else:
            rows = self.store.list_nodes()
        if not rows:
            return None, "没有可测试的节点"
        s = self.store.settings()
        timeout = float(s.get("test_timeout", 3))
        concurrency = max(1, min(int(s.get("test_concurrency", 32)), 128))
        scope = f"sub:{sub_id}" if sub_id else (f"ids:{len(rows)}" if node_ids else "all")
        job_id = self.store.db.execute(
            "INSERT INTO test_jobs(scope,total,started_at) VALUES(?,?,?)",
            (scope, len(rows), now()))
        self.job = {"id": job_id, "running": True, "total": len(rows), "done": 0,
                    "alive": 0, "dead": 0, "skipped": 0, "started_at": now(), "finished": False}
        threading.Thread(target=self._run, args=(rows, timeout, concurrency),
                        daemon=True, name="sbm-test").start()
        return dict(self.job), None

    def status(self) -> dict:
        return dict(self.job)

    # ---------- 内部 ----------
    def _run(self, rows, timeout, concurrency):
        try:
            with ThreadPoolExecutor(max_workers=concurrency) as ex:
                futures = [ex.submit(self._test_one, r, timeout) for r in rows]
                for fut in as_completed(futures):
                    result = fut.result()
                    self.job["done"] += 1
                    if result == "alive":
                        self.job["alive"] += 1
                    elif result == "dead":
                        self.job["dead"] += 1
                    else:
                        self.job["skipped"] += 1
        finally:
            self.job["running"] = False
            self.job["finished"] = True
            self.store.db.execute(
                "UPDATE test_jobs SET done=?,alive_cnt=?,dead_cnt=?,finished=1 WHERE id=?",
                (self.job["done"], self.job["alive"], self.job["dead"], self.job["id"]))

    def _test_one(self, row: dict, timeout: float) -> str:
        db = self.store.db
        if row["protocol"] in UDP_PROTOCOLS:
            db.execute("UPDATE nodes SET alive=0, latency=0, last_test=? WHERE id=?",
                       (now(), row["id"]))
            return "skip"
        t0 = time.perf_counter()
        try:
            with socket.create_connection((row["host"], row["port"]), timeout=timeout):
                latency = int((time.perf_counter() - t0) * 1000)
            db.execute("UPDATE nodes SET alive=1, latency=?, last_test=? WHERE id=?",
                       (latency, now(), row["id"]))
            return "alive"
        except OSError:
            db.execute("UPDATE nodes SET alive=-1, latency=0, last_test=? WHERE id=?",
                       (now(), row["id"]))
            return "dead"
