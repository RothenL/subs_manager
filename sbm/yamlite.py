"""极简 YAML 子集解析/生成器（零依赖，面向 Clash 配置）。

解析支持: 块状映射/序列、流式 [..] {..}、单/双引号标量、注释、| 与 > 块字符串
生成支持: dict / list / str / int / float / bool / None
不支持:   锚点与别名、多文档、标签（此类行按普通标量容错处理）
"""
import json
import re

_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(\d+\.\d*|\.\d+|\d+[eE][+-]?\d+)$")


# ============================ 解析 ============================

def _strip_comment(s: str) -> str:
    """去掉行内注释（引号感知）。"""
    quote = None
    i = 0
    while i < len(s):
        c = s[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        else:
            if c in "\"'":
                quote = c
            elif c == "#" and (i == 0 or s[i - 1] in " \t"):
                return s[:i].rstrip()
        i += 1
    return s.rstrip()


def _prepare(text: str) -> list[tuple[int, str]]:
    lines = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if "\t" in raw:
            raw = raw.replace("\t", "  ")
        stripped = _strip_comment(raw.lstrip(" "))
        if not stripped.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, stripped.strip()))
    return lines


def _plain_scalar(s: str):
    s = s.strip()
    if s in ("null", "~", "Null", "NULL", ""):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(s):
        return int(s)
    if _FLOAT_RE.match(s):
        return float(s)
    return s


def _read_quoted(s: str, i: int) -> tuple[str, int]:
    """从 s[i] 处读取引号字符串，返回 (内容, 下一个位置)。"""
    q = s[i]
    j = i + 1
    if q == "'":
        while j < len(s):
            if s[j] == "'":
                if j + 1 < len(s) and s[j + 1] == "'":
                    j += 2
                    continue
                return s[i + 1:j].replace("''", "'"), j + 1
            j += 1
        raise ValueError("unterminated single quote")
    # 双引号：借助 json（转义规则兼容常见情况）
    j = i + 1
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == '"':
            try:
                return json.loads(s[i:j + 1]), j + 1
            except ValueError:
                return s[i + 1:j], j + 1
        j += 1
    raise ValueError("unterminated double quote")


def _flow_value(s: str, i: int):
    """解析流式结构中的一个值，返回 (值, 下一位置)。"""
    while i < len(s) and s[i] in " \t":
        i += 1
    if i >= len(s):
        return None, i
    c = s[i]
    if c in "[{":
        return _flow_container(s, i)
    if c in "\"'":
        return _read_quoted(s, i)
    j = i
    while j < len(s) and s[j] not in ",]}":
        j += 1
    return _plain_scalar(s[i:j]), j


def _flow_container(s: str, i: int):
    is_seq = s[i] == "["
    i += 1
    seq, mapping = [], {}
    while True:
        while i < len(s) and s[i] in " \t\n":
            i += 1
        if i >= len(s):
            raise ValueError("unterminated flow container")
        if s[i] in ("]" if is_seq else "}"):
            return (seq if is_seq else mapping), i + 1
        if is_seq:
            val, i = _flow_value(s, i)
            seq.append(val)
        else:
            # 键读到 ':' 为止（支持引号键）
            if s[i] in "\"'":
                key, i = _read_quoted(s, i)
            else:
                j = i
                while j < len(s) and s[j] not in ":,}":
                    j += 1
                key = _plain_scalar(s[i:j])
                i = j
            while i < len(s) and s[i] in " \t":
                i += 1
            if i >= len(s) or s[i] != ":":
                raise ValueError("expected ':' in flow mapping")
            val, i = _flow_value(s, i + 1)
            mapping[key if key is not None else "null"] = val
        while i < len(s) and s[i] in " \t":
            i += 1
        if i < len(s) and s[i] == ",":
            i += 1
        elif i < len(s) and s[i] in "]}":
            continue
        elif i >= len(s):
            raise ValueError("unterminated flow container")
        else:
            raise ValueError(f"unexpected char {s[i]!r} in flow")


def _scalar_or_flow(s: str):
    s = s.strip()
    if s and s[0] in "\"'":
        v, pos = _read_quoted(s, 0)
        if s[pos:].strip() == "":
            return v
    if s.startswith("[") or s.startswith("{"):
        v, pos = _flow_container(s, 0)
        return v
    return _plain_scalar(s)


def _split_key(content: str) -> tuple[str | None, str]:
    """把 'key: value' 拆成 (key, value)。无冒号返回 (None, content)。"""
    quote = None
    for i, c in enumerate(content):
        if quote:
            if c == "\\" and quote == '"':
                continue
            if c == quote:
                quote = None
        else:
            if c in "\"'":
                quote = c
            elif c == ":" and (i + 1 >= len(content) or content[i + 1] in " \t"):
                key = content[:i].strip()
                if key and (key[0] in "\"'"):
                    k, _ = _read_quoted(key, 0)
                    key = k
                return key, content[i + 1:].strip()
    return None, content


def _is_item(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_block(lines: list[tuple[int, str]], i: int, indent: int):
    """解析一个块（映射或序列），返回 (值, 下一行号)。"""
    if i >= len(lines) or lines[i][0] != indent:
        return None, i
    if _is_item(lines[i][1]):
        return _parse_seq(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_seq(lines, i, indent):
    seq = []
    while i < len(lines) and lines[i][0] == indent and _is_item(lines[i][1]):
        content = lines[i][1]
        rest = content[1:].strip()
        if not rest:
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                val, i = _parse_block(lines, i + 1, lines[i + 1][0])
            else:
                val, i = None, i + 1
            seq.append(val)
            continue
        rest_col = indent + (len(content) - len(content[1:].lstrip()))
        # 收集属于本项的行
        j = i + 1
        while j < len(lines) and lines[j][0] > indent:
            j += 1
        sub = [(rest_col, rest)] + lines[i + 1:j]
        if rest[0] in "[{":
            val = _scalar_or_flow(rest)
        elif _split_key(rest)[0] is not None:
            val, _ = _parse_map(sub, 0, rest_col)
        else:
            val = _scalar_or_flow(rest)
        seq.append(val)
        i = j
    return seq, i


def _parse_map(lines, i, indent):
    result = {}
    while i < len(lines) and lines[i][0] == indent and not _is_item(lines[i][1]):
        content = lines[i][1]
        key, rest = _split_key(content)
        if key is None:
            i += 1  # 容错：跳过无法识别的行
            continue
        if rest:
            if rest[0] in "|>":
                # 块字符串
                j = i + 1
                block = []
                while j < len(lines) and lines[j][0] > indent:
                    block.append((lines[j][0], lines[j][1]))
                    j += 1
                base = min((b[0] for b in block), default=indent + 1)
                texts = [" " * (b[0] - base) + b[1] for b in block]
                result[key] = ("\n".join(texts) + "\n") if rest[0] == "|" else " ".join(texts)
                i = j
            else:
                result[key] = _scalar_or_flow(rest)
                i += 1
        else:
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                result[key], i = _parse_block(lines, i + 1, lines[i + 1][0])
            elif i + 1 < len(lines) and lines[i + 1][0] == indent and _is_item(lines[i + 1][1]):
                result[key], i = _parse_seq(lines, i + 1, indent)
            else:
                result[key] = None
                i += 1
    return result, i


def loads(text: str):
    """解析 YAML 文本，失败抛 ValueError。"""
    lines = _prepare(text)
    if not lines:
        return {}
    val, i = _parse_block(lines, 0, lines[0][0])
    if i < len(lines):
        # 顶层之外的剩余行：可能是并列结构，忽略之
        pass
    return val


# ============================ 生成 ============================

def _needs_quote(s: str) -> bool:
    if s == "":
        return True
    if _INT_RE.match(s) or _FLOAT_RE.match(s) or s in (
            "true", "false", "True", "False", "TRUE", "FALSE", "null", "~", "yes", "no", "on", "off"):
        return True
    if s != s.strip():
        return True
    if any(ch in s for ch in ":#{}[],&*!|>'\"%@`\\\n\t"):
        return True
    if s[0] in "-?<":
        return True
    if ": " in s or s.endswith(":"):
        return True
    return False


def _scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if _needs_quote(s):
        return json.dumps(s, ensure_ascii=False)
    return s


def _emit(value, level: int, out: list[str]) -> None:
    pad = "  " * level
    if isinstance(value, dict):
        for k, v in value.items():
            key = _scalar(k).replace(":", "_", 1) if isinstance(k, str) and ":" in k and not _needs_quote(k) else _scalar(k)
            if isinstance(v, dict):
                if v:
                    out.append(f"{pad}{key}:")
                    _emit(v, level + 1, out)
                else:
                    out.append(f"{pad}{key}: {{}}")
            elif isinstance(v, list):
                if v:
                    out.append(f"{pad}{key}:")
                    _emit(v, level + 1, out)
                else:
                    out.append(f"{pad}{key}: []")
            else:
                out.append(f"{pad}{key}: {_scalar(v)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                if not item:
                    out.append(f"{pad}- {{}}")
                    continue
                sub: list[str] = []
                _emit(item, level + 1, sub)
                out.append(f"{pad}- " + sub[0].strip())
                out.extend(sub[1:])
            elif isinstance(item, list):
                out.append(f"{pad}-")
                _emit(item, level + 1, out)
            else:
                out.append(f"{pad}- {_scalar(item)}")


def dumps(obj) -> str:
    out: list[str] = []
    _emit(obj, 0, out)
    return "\n".join(out) + "\n"
