"""全局配置与路径常量。零第三方依赖，全部使用标准库。"""
import os

APP_NAME = "SBM 订阅节点管理器"
VERSION = "0.1.0"

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "sbm.db")
WEB_DIR = os.path.join(ROOT_DIR, "web")
LOG_PATH = os.path.join(DATA_DIR, "sbm.log")

DEFAULT_PORT = 8787
DEFAULT_HOST = "127.0.0.1"

# 设置项默认值（存于 settings 表，键使用点号分隔）
DEFAULT_SETTINGS = {
    "listen_host": DEFAULT_HOST,
    "listen_port": DEFAULT_PORT,
    "fetch_ua": "clash-verge/v2.0.0",
    "fetch_timeout": 15,
    "test_timeout": 3.0,
    "test_concurrency": 32,
    "dedup_enabled": True,
    "remove_stale": True,
    "clash.port": 7890,
    "clash.socks_port": 7891,
    "clash.allow_lan": False,
    "clash.mode": "rule",
    "clash.log_level": "info",
    "clash.external_controller": "127.0.0.1:9090",
    "clash.dns_enable": True,
    "clash.prepend_rules": [],
    "clash.append_rules": [],
    # 认证：password_hash 为空表示未设置密码（此时鉴权关闭）
    "auth.username": "admin",
    "auth.password_hash": "",
    # IP 情报数据源：ip-api（免费无 Key）、ipinfo（widget 免费 / 填 Token 走付费接口）、both（交叉验证）
    "probe.provider": "ip-api",
    "probe.ipinfo_token": "",
    "probe.use_ip_region": True,
    # 是否额外用 RDAP 判定原生/广播 IP（每次多一次请求，较慢）
    "probe.check_native": False,
    # IP 情报缓存有效期（小时），0 表示不缓存
    "probe.cache_hours": 168,
}

# 默认规则（介于前置规则与后置规则之间，MATCH 恒为最后一条）
DEFAULT_RULES = [
    "DOMAIN-SUFFIX,local,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT",
    "IP-CIDR,192.168.0.0/16,DIRECT",
    "IP-CIDR,10.0.0.0/8,DIRECT",
    "IP-CIDR,172.16.0.0/12,DIRECT",
    "DOMAIN-SUFFIX,google.com,🚀 节点选择",
    "DOMAIN-SUFFIX,youtube.com,🚀 节点选择",
    "DOMAIN-SUFFIX,github.com,🚀 节点选择",
    "DOMAIN-SUFFIX,openai.com,🚀 节点选择",
    "GEOIP,CN,DIRECT",
]

GROUP_SELECT = "🚀 节点选择"
GROUP_AUTO = "♻️ 自动选择"

PROXY_GROUP_ICONS = {
    "select": "🚀 节点选择",
    "auto": "♻️ 自动选择",
}


def ensure_dirs() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
