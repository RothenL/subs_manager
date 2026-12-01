#!/usr/bin/env python3
"""SBM 订阅节点管理器 - 入口。

用法:
    python run.py [--host 127.0.0.1] [--port 8787] [--no-browser]
"""
import argparse
import threading
import webbrowser

from sbm import config
from sbm.db import DB
from sbm.scheduler import Scheduler, log
from sbm.server import create_server
from sbm.store import Store


def main() -> None:
    ap = argparse.ArgumentParser(description="SBM 订阅节点管理器")
    ap.add_argument("--host", default=None, help="监听地址（默认取设置/127.0.0.1）")
    ap.add_argument("--port", type=int, default=None, help="监听端口（默认取设置/8787）")
    ap.add_argument("--db", default=None, help="SQLite 数据库路径（默认 data/sbm.db）")
    ap.add_argument("--no-browser", action="store_true", help="启动后不打开浏览器")
    args = ap.parse_args()

    config.ensure_dirs()
    store = Store(DB(args.db) if args.db else None)
    s = store.settings()
    host = args.host or s.get("listen_host") or config.DEFAULT_HOST
    port = args.port or int(s.get("listen_port") or config.DEFAULT_PORT)

    server = create_server(host, port, store)
    Scheduler(store).start()

    url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}"
    log(f"SBM 订阅节点管理器 v{config.VERSION} 已启动: {url}")
    if host == "0.0.0.0":
        log("警告: 正在监听所有网卡，局域网内任何设备均可访问本服务")
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("收到退出信号，正在关闭…")
    finally:
        server.server_close()
        store.db.close()
        log("已退出")


if __name__ == "__main__":
    main()
