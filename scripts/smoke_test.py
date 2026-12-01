#!/usr/bin/env python3
"""冒烟测试：以子进程启动服务，轮询 API，确认可用后关闭。

跨平台（Windows / Linux / macOS 均可在 CI 中运行），不依赖 curl。
用法: python scripts/smoke_test.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

PORT = int(os.environ.get("SMOKE_PORT", "8799"))
BASE = f"http://127.0.0.1:{PORT}"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get(path: str, timeout: float = 5.0):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as resp:
        return resp.status, resp.read()


def main() -> int:
    env = dict(os.environ, SBM_HOST="127.0.0.1", SBM_PORT=str(PORT))
    proc = subprocess.Popen(
        [sys.executable, "run.py", "--no-browser"],
        cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        deadline = time.time() + 30
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                print("服务进程提前退出，输出如下：")
                print(proc.stdout.read() if proc.stdout else "")
                return 1
            try:
                status, _ = get("/api/overview", timeout=2)
                if status == 200:
                    ready = True
                    break
            except (urllib.error.URLError, ConnectionError, OSError):
                time.sleep(0.5)
        if not ready:
            print("30 秒内服务未就绪")
            return 1

        status, body = get("/api/overview")
        data = json.loads(body)
        assert data.get("ok") is True, f"overview 响应异常: {data}"
        print("API /api/overview ->", data["data"])

        status, body = get("/")
        assert status == 200 and b"SBM" in body, "首页未正确返回"
        print("GET / ->", status, f"{len(body)} bytes")

        status, body = get("/style.css")
        assert status == 200 and b"--cyan" in body, "样式表异常"
        print("GET /style.css ->", status, f"{len(body)} bytes")

        status, body = get("/app.js")
        assert status == 200, "前端脚本异常"
        print("GET /app.js ->", status, f"{len(body)} bytes")

        print("冒烟测试通过")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
