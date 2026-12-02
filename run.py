#!/usr/bin/env python3
"""SBM 订阅节点管理器 - 入口。

用法:
    python run.py [--host 127.0.0.1] [--port 8787] [--db PATH] [--no-browser]

环境变量（容器部署用，优先级低于命令行参数）:
    SBM_HOST     监听地址，默认 127.0.0.1
    SBM_PORT     监听端口，默认 8787
    SBM_DB       数据库文件路径，默认 data/sbm.db
    SBM_DATA_DIR 数据目录，可整体重定向（默认 <项目>/data）
"""
import argparse
import os
import threading
import webbrowser

from sbm import config
from sbm.db import DB
from sbm.scheduler import Scheduler, log
from sbm.server import create_server
from sbm.store import Store


def _warn_ephemeral_data() -> None:
    """容器内若数据目录未挂载卷，提示数据会在容器删除后丢失。

    判断方式：读取环境变量 SBM_DATA_DIR，若为容器默认的 /data 且该路径
    没有对应的挂载点，则给出明确警告。
    """
    data_dir = os.environ.get("SBM_DATA_DIR")
    if not data_dir:
        return  # 非容器环境，数据在项目目录下，无需提示
    try:
        # 容器内 /proc/self/mountinfo 能看到真实挂载点
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            mounts = [line.split()[4] for line in f if len(line.split()) > 4]
    except OSError:
        return  # 非 Linux 或无法读取，跳过
    real = os.path.realpath(data_dir)
    if real in mounts:
        return  # 已挂载，数据安全
    log("=" * 62)
    log(f"警告: 数据目录 {data_dir} 未挂载持久化卷！")
    log("容器被删除或重建后，数据库与节点信息将全部丢失。")
    log("请使用以下方式启动（compose 已默认配置）：")
    log("  docker run -v $(pwd)/data:/data ...")
    log("  docker compose up -d")
    log("=" * 62)


def main() -> None:
    ap = argparse.ArgumentParser(description="SBM 订阅节点管理器")
    ap.add_argument("--host", default=None, help="监听地址（默认取环境变量/设置/127.0.0.1）")
    ap.add_argument("--port", type=int, default=None, help="监听端口（默认取环境变量/设置/8787）")
    ap.add_argument("--db", default=None, help="SQLite 数据库路径（默认取环境变量/data/sbm.db）")
    ap.add_argument("--no-browser", action="store_true", help="启动后不打开浏览器")
    args = ap.parse_args()

    # 数据目录可用环境变量整体重定向（容器里指向挂载卷）
    data_dir = os.environ.get("SBM_DATA_DIR")
    if data_dir:
        config.DATA_DIR = os.path.abspath(data_dir)
        config.DB_PATH = os.path.join(config.DATA_DIR, "sbm.db")
        config.LOG_PATH = os.path.join(config.DATA_DIR, "sbm.log")

    config.ensure_dirs()
    db_path = args.db or os.environ.get("SBM_DB") or None
    store = Store(DB(db_path) if db_path else None)
    s = store.settings()
    host = args.host or os.environ.get("SBM_HOST") or s.get("listen_host") or config.DEFAULT_HOST
    port = args.port or int(os.environ.get("SBM_PORT") or 0) or int(s.get("listen_port") or config.DEFAULT_PORT)

    server = create_server(host, port, store)
    Scheduler(store).start()

    url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}"
    log(f"SBM 订阅节点管理器 v{config.VERSION} 已启动: {url}")
    # 打印真实数据路径，便于确认数据存在哪里、是否被正确挂载
    log(f"数据目录: {config.DATA_DIR}（数据库 {store.db.path}）")
    _warn_ephemeral_data()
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
