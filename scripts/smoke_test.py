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


def _force_utf8_stdio() -> None:
    """CI 的 Windows 控制台可能是 cp1252，中文输出会抛 UnicodeEncodeError。

    这里把标准流重配成 UTF-8（errors=replace 兜底），避免编码问题掩盖真实错误。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def say(*args) -> None:
    """安全打印：任何流都可能不可写或编码受限。"""
    try:
        print(*args, flush=True)
    except (UnicodeEncodeError, ValueError, OSError):
        text = " ".join(str(a) for a in args)
        sys.stdout.write(text.encode("ascii", "replace").decode("ascii") + "\n")
        sys.stdout.flush()


def get(path: str, timeout: float = 5.0):
    """带瞬态端口占用重试的 GET（Windows 高频短连接偶发 WinError 10048）。"""
    for attempt in range(3):
        try:
            with urllib.request.urlopen(BASE + path, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", None)
            if (isinstance(reason, OSError)
                    and getattr(reason, "errno", None) in (98, 10048)
                    and attempt < 2):
                time.sleep(0.2)
                continue
            raise
    raise RuntimeError("unreachable")


def main() -> int:
    _force_utf8_stdio()
    env = dict(os.environ, SBM_HOST="127.0.0.1", SBM_PORT=str(PORT))
    # 子进程用 UTF-8 输出，避免父进程按 cp1252 解码中文日志时报错
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("PYTHONUNBUFFERED", "1")

    # stderr 并入 stdout；输出落到临时文件而非管道，避免缓冲区写满导致子进程阻塞
    log_path = os.path.join(ROOT, "smoke_server.log")
    log_file = open(log_path, "w+", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        [sys.executable, "run.py", "--no-browser"],
        cwd=ROOT, env=env,
        stdout=log_file, stderr=subprocess.STDOUT,
    )

    def dump_log(prefix: str) -> None:
        try:
            log_file.flush()
            with open(log_path, encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            content = "(无法读取服务日志)"
        say(prefix)
        say(content if content.strip() else "(服务无任何输出)")

    try:
        deadline = time.time() + 30
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                dump_log(f"服务进程提前退出 (exit={proc.returncode})，输出如下：")
                return 1
            try:
                status, _ = get("/api/overview", timeout=2)
                if status == 200:
                    ready = True
                    break
            except (urllib.error.URLError, ConnectionError, OSError):
                time.sleep(0.5)
        if not ready:
            dump_log("30 秒内服务未就绪，服务输出如下：")
            return 1

        status, body = get("/api/overview")
        data = json.loads(body)
        assert data.get("ok") is True, f"overview 响应异常: {data}"
        say("API /api/overview ->", data["data"])

        status, body = get("/")
        assert status == 200 and b"SBM" in body, "首页未正确返回"
        say("GET / ->", status, f"{len(body)} bytes")

        status, body = get("/style.css")
        assert status == 200 and b"--cyan" in body, "样式表异常"
        say("GET /style.css ->", status, f"{len(body)} bytes")

        status, body = get("/app.js")
        assert status == 200, "前端脚本异常"
        say("GET /app.js ->", status, f"{len(body)} bytes")

        say("冒烟测试通过")
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        log_file.close()
        try:
            os.remove(log_path)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
