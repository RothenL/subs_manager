"""节点地区识别：根据节点名称中的关键词/旗帜 emoji 推断地区。"""

# (地区名, 旗帜 emoji, 匹配关键词列表)
# 顺序即优先级：先长词/中文，后缩写，避免 "US" 误命中 "RUSSIA" 等。
_REGIONS = [
    ("香港", "🇭🇰", ["香港", "HK", "Hong Kong", "HongKong", "深港", "HKG", "沙田", "荃湾", "彌敦"]),
    ("台湾", "🇹🇼", ["台湾", "臺灣", "台北", "台中", "新北", "TW", "Taiwan", "TPE", "彰化", "新竹"]),
    ("澳门", "🇲🇴", ["澳门", "澳門", "MO", "Macao", "Macau"]),
    ("日本", "🇯🇵", ["日本", "东京", "東京", "大阪", "埼玉", "JP", "Japan", "Tokyo", "Osaka", "TYO", "NRT", "KIX"]),
    ("韩国", "🇰🇷", ["韩国", "韓國", "首尔", "首爾", "春川", "KR", "Korea", "Seoul", "ICN"]),
    ("新加坡", "🇸🇬", ["新加坡", "狮城", "SG", "Singapore", "SIN", "SGP", "樟宜"]),
    ("马来西亚", "🇲🇾", ["马来西亚", "馬來西亞", "大马", "吉隆坡", "MY", "Malaysia", "KUL"]),
    ("泰国", "🇹🇭", ["泰国", "泰國", "曼谷", "TH", "Thailand", "Bangkok", "BKK"]),
    ("越南", "🇻🇳", ["越南", "河内", "胡志明", "VN", "Vietnam"]),
    ("菲律宾", "🇵🇭", ["菲律宾", "菲律賓", "PH", "Philippines", "马尼拉", "MNL"]),
    ("印尼", "🇮🇩", ["印尼", "印度尼西亚", "雅加达", "ID", "Indonesia", "Jakarta"]),
    ("印度", "🇮🇳", ["印度", "孟买", "IN", "India", "Mumbai", "DEL", "班加罗尔"]),
    ("土耳其", "🇹🇷", ["土耳其", "TR", "Turkey", "Istanbul", "伊斯坦布尔"]),
    ("哈萨克斯坦", "🇰🇿", ["哈萨克", "哈薩克", "KZ", "Kazakhstan"]),
    ("俄罗斯", "🇷🇺", ["俄罗斯", "俄羅斯", "莫斯科", "圣彼得堡", "RU", "Russia", "Moscow", "LED"]),
    ("英国", "🇬🇧", ["英国", "英國", "伦敦", "倫敦", "UK", "GB", "Britain", "London", "LHR"]),
    ("法国", "🇫🇷", ["法国", "法國", "巴黎", "FR", "France", "Paris", "CDG"]),
    ("德国", "🇩🇪", ["德国", "德國", "法兰克福", "法蘭克福", "DE", "Germany", "Frankfurt", "FRA"]),
    ("荷兰", "🇳🇱", ["荷兰", "荷蘭", "阿姆斯特丹", "NL", "Netherlands", "Amsterdam", "AMS"]),
    ("西班牙", "🇪🇸", ["西班牙", "ES", "Spain", "马德里", "Madrid"]),
    ("意大利", "🇮🇹", ["意大利", "意大利", "IT", "Italy", "米兰", "Milan", "MXP"]),
    ("瑞士", "🇨🇭", ["瑞士", "CH", "Switzerland", "苏黎世", "Zurich"]),
    ("瑞典", "🇸🇪", ["瑞典", "SE", "Sweden", "Stockholm"]),
    ("波兰", "🇵🇱", ["波兰", "PL", "Poland", "Warsaw", "华沙"]),
    ("乌克兰", "🇺🇦", ["乌克兰", "烏克蘭", "UA", "Ukraine", "Kyiv", "基辅"]),
    ("芬兰", "🇫🇮", ["芬兰", "FI", "Finland", "Helsinki"]),
    ("爱尔兰", "🇮🇪", ["爱尔兰", "IE", "Ireland", "Dublin"]),
    ("比利时", "🇧🇪", ["比利时", "BE", "Belgium", "Brussels"]),
    ("捷克", "🇨🇿", ["捷克", "CZ", "Czech", "Prague", "布拉格"]),
    ("奥地利", "🇦🇹", ["奥地利", "AT", "Austria", "Vienna", "维也纳"]),
    ("罗马尼亚", "🇷🇴", ["罗马尼亚", "RO", "Romania", "布加勒斯特"]),
    ("保加利亚", "🇧🇬", ["保加利亚", "BG", "Bulgaria", "索菲亚"]),
    ("以色列", "🇮🇱", ["以色列", "IL", "Israel", "特拉维夫"]),
    ("阿联酋", "🇦🇪", ["阿联酋", "迪拜", "AE", "Dubai", "UAE", "阿布扎比"]),
    ("美国", "🇺🇸", ["美国", "美國", "US", "USA", "United States", "洛杉矶", "Los Angeles", "圣何塞", "San Jose",
                "西雅图", "Seattle", "芝加哥", "Chicago", "凤凰城", "Dallas", "达拉斯", "纽约", "New York", "LAX", "SJC"]),
    ("加拿大", "🇨🇦", ["加拿大", "CA", "Canada", "多伦多", "Toronto", "温哥华", "Vancouver", "YVR"]),
    ("墨西哥", "🇲🇽", ["墨西哥", "MX", "Mexico"]),
    ("巴西", "🇧🇷", ["巴西", "BR", "Brazil", "圣保罗", "Sao Paulo"]),
    ("阿根廷", "🇦🇷", ["阿根廷", "AR", "Argentina"]),
    ("智利", "🇨🇱", ["智利", "CL", "Chile"]),
    ("澳大利亚", "🇦🇺", ["澳大利亚", "澳洲", "悉尼", "墨尔本", "AU", "Australia", "Sydney", "Melbourne", "Perth", "SYD"]),
    ("新西兰", "🇳🇿", ["新西兰", "NZ", "New Zealand", "奥克兰"]),
    ("南非", "🇿🇦", ["南非", "ZA", "South Africa", "Johannesburg"]),
    ("中国", "🇨🇳", ["中国", "大陆", "回国", "国内", "CN", "China", "北京", "上海", "广州", "深圳", "杭州", "江苏"]),
]

# emoji 字符中包含地区缩写字母，如 🇭🇰
_EMOJI_MAP = {flag: (name_r, flag) for name_r, flag, _ in _REGIONS}

# 短缩写关键词（纯 ASCII 且 ≤3 字符）使用词边界匹配，避免 "PLUS" 命中 "US"
import re as _re


def _kw_hit(keyword: str, text_up: str) -> bool:
    if keyword.isascii() and len(keyword) <= 3:
        return _re.search(r"(?<![A-Z0-9])" + _re.escape(keyword) + r"(?![A-Z0-9])", text_up) is not None
    return keyword.upper() in text_up


def detect(name: str) -> tuple[str, str]:
    """识别地区，返回 (地区名, 旗帜 emoji)。无法识别时返回 ('','')。"""
    if not name:
        return "", ""
    # 1) 名称中已带旗帜 emoji
    for flag, (name_r, f) in _EMOJI_MAP.items():
        if flag in name:
            return name_r, f
    # 2) 关键词匹配（大小写不敏感，短缩写按词边界）
    up = name.upper()
    for name_r, flag, kws in _REGIONS:
        for kw in kws:
            if _kw_hit(kw, up):
                return name_r, flag
    return "", ""


ALL_REGIONS = [(n, f) for n, f, _ in _REGIONS]
