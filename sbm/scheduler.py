"""定时更新调度器：后台线程周期检查到期订阅并拉取更新。"""
import sys
import threading
import traceback
from datetime import datetime

from . import config


def _ensure_utf8_stdio() -> None:
    """控制台编码不支持中文（如 Windows 的 cp1252）时，切换为 UTF-8。

    这一步在导入期完成，保证后续所有 print 都不会因编码问题崩溃。
    容错：某些环境（如被重定向的管道）不支持 reconfigure，忽略即可。
    """
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if enc in ("utf8", "utf_8", ""):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


_ensure_utf8_stdio()


def log(msg: str) -> None:
    """简易日志：控制台 + 文件。任何输出失败都不能影响主流程。"""
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        with open(config.LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    try:
        print(line, flush=True)
    except (UnicodeEncodeError, ValueError, OSError):
        # 最后的兜底：转义成 ASCII 也要把信息吐出来
        try:
            print(line.encode("ascii", "backslashreplace").decode("ascii"), flush=True)
        except (UnicodeEncodeError, ValueError, OSError):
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
