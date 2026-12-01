"""定时更新调度器：后台线程周期检查到期订阅并拉取更新。"""
import threading
import traceback
from datetime import datetime

from . import config


def log(msg: str) -> None:
    """简易日志：控制台 + 文件。"""
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        with open(config.LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    try:
        print(line, flush=True)
    except OSError:
        pass


class Scheduler:
    CHECK_INTERVAL = 30  # 秒

    def __init__(self, store):
        self.store = store
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True, name="sbm-scheduler")
        self._thread.start()
        log("调度器已启动：每 30 秒检查一次到期订阅")

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.CHECK_INTERVAL):
            try:
                due = self.store.due_subs()
                for sub in due:
                    log(f"定时更新订阅 #{sub['id']} {sub['name']}")
                    ok, msg = self.store.refresh_sub(sub["id"])
                    log(f"订阅 #{sub['id']} 更新{'成功' if ok else '失败'}: {msg}")
            except Exception:  # noqa: BLE001
                log("调度器异常:\n" + traceback.format_exc())
