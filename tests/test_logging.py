"""日志与编码相关测试：确保在非 UTF-8 控制台下也不会崩溃。

CI 的 Windows runner 默认控制台编码是 cp1252，中文 print 会抛 UnicodeEncodeError。
这类问题曾导致服务启动即崩溃，这里做回归防护。
"""
import io
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, ".")

from sbm import config, scheduler  # noqa: E402


class TestLogging(unittest.TestCase):
    def setUp(self):
        # 不用 mkdtemp：在部分 Windows 环境下其安全描述符会导致新文件无法创建
        config.ensure_dirs()
        self.logfile = os.path.join(config.DATA_DIR, f"test_log_{os.getpid()}.log")
        self._orig_log = config.LOG_PATH
        config.LOG_PATH = self.logfile

    def tearDown(self):
        config.LOG_PATH = self._orig_log
        try:
            os.remove(self.logfile)
        except OSError:
            pass

    def test_log_writes_file(self):
        scheduler.log("测试消息 test-message")
        with open(self.logfile, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("测试消息 test-message", content)

    def test_log_survives_ascii_stdout(self):
        """stdout 只能编码 ASCII 时，log() 不能抛异常。"""
        buf = io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict")
        with redirect_stdout(buf):
            try:
                scheduler.log("中文日志不会让进程崩溃")
            except UnicodeEncodeError:
                self.fail("log() 在 ASCII 控制台下抛出了 UnicodeEncodeError")
        # 兜底分支仍应写出可读内容（转义后的 ASCII）
        buf.flush()
        out = buf.buffer.getvalue().decode("ascii", "replace")
        self.assertTrue(out.strip(), "ASCII 兜底输出为空")

    def test_log_never_raises_on_closed_stream(self):
        """stdout 不可写时也不能抛出。"""
        class Broken(io.StringIO):
            def write(self, s):
                raise OSError("stream closed")
        with redirect_stdout(Broken()):
            try:
                scheduler.log("不会崩溃")
            except Exception as e:  # noqa: BLE001
                self.fail(f"log() 在输出流异常时抛出: {e!r}")

    def test_utf8_stdio_helper_is_safe(self):
        """_ensure_utf8_stdio 可重复调用且不抛异常。"""
        for _ in range(3):
            scheduler._ensure_utf8_stdio()


if __name__ == "__main__":
    unittest.main()
