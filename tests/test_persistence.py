"""数据持久化测试：确认重启后订阅与节点不丢失。"""
import os
import sys
import unittest

sys.path.insert(0, ".")

from sbm import config  # noqa: E402
from sbm.db import DB  # noqa: E402
from sbm.store import Store  # noqa: E402

CONTENT = "\n".join([
    "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:443#香港01",
    "trojan://pw@jp.example.com:443?sni=example.com#日本02",
])


class TestPersistence(unittest.TestCase):
    def setUp(self):
        config.ensure_dirs()
        self.dbfile = os.path.join(config.DATA_DIR, f"test_persist_{os.getpid()}.db")
        self._cleanup()

    def tearDown(self):
        self._cleanup()

    def _cleanup(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(self.dbfile + suffix)
            except OSError:
                pass

    def test_data_survives_reopen(self):
        """关闭连接后重新打开同一个库，数据应完整保留。"""
        # 第一次：写入数据
        store1 = Store(DB(self.dbfile))
        sub, added, _, _ = store1.import_manual(CONTENT, "持久化订阅")
        self.assertEqual(added, 2)
        store1.update_settings({"fetch_ua": "custom-ua/1.0"})
        node_id = store1.list_nodes()[0]["id"]
        store1.update_node(node_id, {"name": "香港改名"})
        store1.db.execute(
            "UPDATE nodes SET ip='9.9.9.9', line_type='hosting', risk_score=80,"
            " risk_level='high' WHERE id=?", (node_id,))
        count1 = store1.db.query_one("SELECT COUNT(*) AS c FROM nodes")["c"]
        store1.db.close()

        # 第二次：重新打开，验证数据仍在
        store2 = Store(DB(self.dbfile))
        try:
            count2 = store2.db.query_one("SELECT COUNT(*) AS c FROM nodes")["c"]
            self.assertEqual(count1, count2, "重启后节点数量不一致")

            subs = store2.list_subs()
            self.assertEqual(len(subs), 1)
            self.assertEqual(subs[0]["name"], "持久化订阅")

            node = store2.get_node(node_id)
            self.assertIsNotNone(node)
            self.assertEqual(node["name"], "香港改名")
            self.assertEqual(node["ip"], "9.9.9.9")
            self.assertEqual(node["risk_score"], 80)
            self.assertEqual(node["line_type"], "hosting")

            self.assertEqual(store2.settings()["fetch_ua"], "custom-ua/1.0")
        finally:
            store2.db.close()

    def test_password_survives_reopen(self):
        """密码哈希应持久化，重启后仍可登录。"""
        from sbm import auth
        store1 = Store(DB(self.dbfile))
        store1.update_settings({"auth.username": "admin",
                                "auth.password_hash": auth.hash_password("secret123")})
        store1.db.close()

        store2 = Store(DB(self.dbfile))
        try:
            s = store2.settings()
            self.assertEqual(s["auth.username"], "admin")
            self.assertTrue(auth.verify_password("secret123", s["auth.password_hash"]))
        finally:
            store2.db.close()

    def test_migration_adds_columns_to_old_db(self):
        """模拟旧版数据库（缺少 IP 情报列），打开后应自动补列且不丢数据。"""
        import sqlite3
        conn = sqlite3.connect(self.dbfile)
        conn.executescript("""
            CREATE TABLE nodes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sub_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                detail TEXT NOT NULL DEFAULT '{}', raw TEXT NOT NULL DEFAULT '',
                dedup_key TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
                flag TEXT NOT NULL DEFAULT '', alive INTEGER NOT NULL DEFAULT 0,
                latency INTEGER NOT NULL DEFAULT 0, last_test TEXT NOT NULL DEFAULT '',
                hidden INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO nodes(sub_id,name,protocol,host,port,dedup_key,created_at)
            VALUES (1,'旧节点','ss','1.2.3.4',443,'k1','2026-01-01 00:00:00');
        """)
        conn.commit()
        conn.close()

        store = Store(DB(self.dbfile))
        try:
            node = store.list_nodes()[0]
            self.assertEqual(node["name"], "旧节点", "迁移过程不应丢失旧数据")
            # 新列应存在且有默认值
            self.assertEqual(node["ip"], "")
            self.assertEqual(node["risk_score"], -1)
            self.assertEqual(node["line_type"], "")
        finally:
            store.db.close()


class TestDockerfileNoVolume(unittest.TestCase):
    def test_dockerfile_has_no_volume_directive(self):
        """Dockerfile 不应声明 VOLUME，否则会造成匿名卷导致数据看似丢失。

        注意：Dockerfile 被 .dockerignore 排除在构建上下文之外，
        因此在 Docker 构建阶段（builder 跑测试）它不存在——此时跳过，
        只有在完整检出（本地 / CI）时才执行检查。
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, "Dockerfile")
        if not os.path.exists(path):
            self.skipTest("Dockerfile 不在当前上下文（.dockerignore 排除，容器内属正常）")
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
        for lineno, line in enumerate(lines, 1):
            code = line.strip()
            if code.startswith("#"):
                continue
            self.assertFalse(
                code.upper().startswith("VOLUME"),
                f"Dockerfile 第 {lineno} 行声明了 VOLUME，会导致数据写进匿名卷：{code}")


if __name__ == "__main__":
    unittest.main()
