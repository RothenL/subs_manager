"""认证：密码哈希、会话 Cookie 管理。

设计要点：
- 密码用 PBKDF2-HMAC-SHA256 + 随机盐存储，绝不明文落库
- 登录成功后下发随机会话 Cookie（服务端内存维护，重启失效）
- 比较使用 hmac.compare_digest 防时序攻击
- 未配置密码时（首次启动），鉴权默认关闭，避免把用户锁在门外
"""
import hashlib
import hmac
import os
import secrets
import threading
import time

# PBKDF2 迭代次数：兼顾安全与本地应用登录速度。
# 可通过环境变量调低（仅用于测试，生产勿改）。
PBKDF2_ITERATIONS = int(os.environ.get("SBM_PBKDF2_ITERATIONS", "260000"))
SESSION_COOKIE = "sbm_session"
SESSION_TTL = 7 * 24 * 3600  # 7 天


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """生成 'pbkdf2_sha256$迭代次数$盐$哈希' 格式的密码串。"""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("ascii"), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    """校验密码，格式非法一律返回 False。"""
    if not stored or not password:
        return False
    try:
        algo, iterations, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("ascii"), int(iterations)).hex()
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(digest, expected)


class SessionStore:
    """内存会话表：token -> 过期时间戳。线程安全。"""

    def __init__(self, ttl: int = SESSION_TTL):
        self._sessions: dict[str, float] = {}
        self._lock = threading.Lock()
        self.ttl = ttl

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._purge_locked()
            self._sessions[token] = time.time() + self.ttl
        return token

    def valid(self, token: str | None) -> bool:
        if not token:
            return False
        with self._lock:
            exp = self._sessions.get(token)
            if exp is None:
                return False
            if exp < time.time():
                self._sessions.pop(token, None)
                return False
            return True

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def revoke_all(self) -> None:
        with self._lock:
            self._sessions.clear()

    def count(self) -> int:
        with self._lock:
            self._purge_locked()
            return len(self._sessions)

    def _purge_locked(self) -> None:
        now = time.time()
        for k in [k for k, exp in self._sessions.items() if exp < now]:
            self._sessions.pop(k, None)


def parse_cookies(header: str | None) -> dict[str, str]:
    """解析 Cookie 请求头。"""
    out: dict[str, str] = {}
    if not header:
        return out
    for part in header.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k] = v
    return out
