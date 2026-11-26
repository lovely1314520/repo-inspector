"""单文件识别规则（纯函数，不依赖请求 / 网页 / GitHub 拉取）。

对外只暴露两个函数：
- inspect_file(content, filename)  → 单个文件的识别结果（风险列表 + 风险等级 + 文件类型标记）
- classify_filename(filename)      → 只看文件名/后缀的类型标记，供文档检查复用

约束：
1. 入参只有文本内容和文件名，不读文件系统、不联网、不碰全局状态；
2. 规则与页面共用同一套，改这里就等于改网页判定，不需要第二份实现；
3. 本模块不 import repo_fetcher / requests / fastapi，保证可以脱离服务单独测试。
"""

import re
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 文件名与后缀常量
# ---------------------------------------------------------------------------

WINDOWS_SCRIPT_SUFFIXES = (".bat", ".cmd", ".ps1", ".vbs")

README_NAMES = {"readme.md", "readme.markdown", "readme.rst", "readme.txt", "readme"}
DEPENDENCY_NAMES = {"pyproject.toml", "requirements.txt", "package.json", "go.mod", "cargo.toml"}
STARTUP_NAMES = {"start.sh", "run.sh", "main.py", "app.py", "index.js"}

ENV_NAME = ".env"

HARDCODE_DEDUCT_PER_HIT = 5
HARDCODE_DEDUCT_CAP = 25
SECRET_DEDUCT_PER_HIT = 10
ENV_NON_EMPTY_DEDUCT = 30
ENV_EMPTY_DEDUCT = 5
SENSITIVE_DEDUCT_CAP = 40

LEVEL_ORDER = {"high": 0, "medium": 1, "low": 2}

# 风险类型与固定文案（前端按【风险类型】｜风险等级｜匹配文件路径｜风险说明｜整改建议渲染）
TYPE_HARDCODE = "硬编码绝对路径"
TYPE_SECRET = "疑似密钥"
TYPE_ENV = ".env入库"
TYPE_WINDOWS = "Windows专属脚本"

DESC_HARDCODE = "写死了C:\\或者/Users这类本机路径，换一台电脑、服务器部署直接报错，没法迁移。"
ADVICE_HARDCODE = "改成从环境变量读取路径，不要写死在代码里。"
DESC_SECRET = "密钥明文写在代码里，一旦仓库公开，密钥会被别人抓取滥用，造成账号、资源损失。"
ADVICE_SECRET = "密钥放到.env，加入.gitignore，不要提交到仓库。"
DESC_ENV = "环境配置文件被提交，里面大概率包含密钥、密码等敏感信息。"
ADVICE_ENV = "把.env加入.gitignore，只上传.env.example模板。"
DESC_ENV_EMPTY = "环境配置文件被提交但内容为空，接入方容易漏配变量，排查困难。"
DESC_WINDOWS = "项目包含Windows专属脚本，在Linux/macOS环境无法直接运行，跨平台接入受限。"
ADVICE_WINDOWS = "补充跨平台启动方式，或在README中标注仅支持Windows。"

NOTE_COMMENT = "（命中在注释里，仅提示，不扣分）"
NOTE_PLACEHOLDER = "（命中带示例/测试字样，仅提示，不扣分）"
NOTE_DOC = "（命中在说明文档里，仅提示，不扣分）"

# 纯说明文档后缀：这类文件里的路径/密钥多半是示例，命中只提示、不扣分
DOC_ONLY_SUFFIXES = (".md", ".markdown", ".txt", ".rst")

# 硬编码路径：Windows 盘符、macOS/Linux 用户目录绝对路径
HARDCODE_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"[A-Za-z]:\\[^\s\"'<>|]*"), "硬编码 Windows 绝对路径"),
    (re.compile(r"[A-Za-z]:/[^\s\"'<>|]*"), "硬编码 Windows 绝对路径（斜杠写法）"),
    (re.compile(r"/Users/[^\s\"'`:]+"), "硬编码 macOS 用户目录路径"),
    (re.compile(r"/home/[^\s\"'`:]+"), "硬编码 Linux 用户目录路径"),
]

# 敏感信息：sk- 风格密钥、AKID、Bearer Token、私钥头
SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{16,}"), "疑似 sk- 风格 API Key"),
    (re.compile(r"AKID[A-Za-z0-9]{10,}"), "疑似腾讯云 SecretId（AKID）"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}"), "疑似 Bearer Token 明文"),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "私钥文件头"),
]

# 示例/占位特征：命中这些词的密钥降为低风险且不扣分
PLACEHOLDER_WORDS = ("example", "demo", "test", "sample", "placeholder", "your_", "xxxx")

# 注释标记按后缀区分
HASH_COMMENT_SUFFIXES = (".py", ".sh", ".toml", ".yml", ".yaml", ".cfg", ".ini", ".conf", ".env", ".r", ".rb")
SLASH_COMMENT_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cpp", ".hpp", ".cs", ".go", ".rs", ".php", ".css", ".scss")
BAT_COMMENT_PREFIXES = ("rem ", "rem\t", "::")
SQL_COMMENT_PREFIXES = ("--",)

# 文件类型标记的优先级：README > .env > Windows 脚本 > 依赖清单 > 启动脚本 > 其他
KIND_README = "readme"
KIND_ENV = "env"
KIND_WINDOWS = "windows_script"
KIND_DEPENDENCY = "dependency"
KIND_STARTUP = "startup"
KIND_OTHER = "other"


# ---------------------------------------------------------------------------
# 对外函数
# ---------------------------------------------------------------------------

def classify_filename(filename: str) -> Dict:
    """只看文件名：返回后缀、类型标记（各标记互不排斥）与一个主类型 kind。"""
    path = filename or ""
    name = path.rsplit("/", 1)[-1]
    lower_name = name.lower()
    suffix = _suffix(name)

    is_readme = lower_name in README_NAMES
    is_env = lower_name == ENV_NAME
    is_windows_script = suffix in WINDOWS_SCRIPT_SUFFIXES
    is_dependency = lower_name in DEPENDENCY_NAMES
    is_startup = lower_name in STARTUP_NAMES

    if is_readme:
        kind = KIND_README
    elif is_env:
        kind = KIND_ENV
    elif is_windows_script:
        kind = KIND_WINDOWS
    elif is_dependency:
        kind = KIND_DEPENDENCY
    elif is_startup:
        kind = KIND_STARTUP
    else:
        kind = KIND_OTHER

    return {
        "name": name,
        "suffix": suffix,
        "kind": kind,
        "is_readme": is_readme,
        "is_env": is_env,
        "is_windows_script": is_windows_script,
        "is_dependency": is_dependency,
        "is_startup": is_startup,
    }


def inspect_file(content: Optional[str], filename: str) -> Dict:
    """识别单个文件：风险列表 + 风险等级 + 文件类型标记。

    返回结构：
        {
          "filename": 原样传入的文件名（可带目录），
          "file_type": classify_filename 的结果，
          "risks": [ {risk_type, level, category, deduct, line, location, hit, desc, advice}, ... ],
          "risk_level": none / low / medium / high（取 risks 中最高的一档）,
          "deduct": {"hardcode": 本文件硬编码扣分, "sensitive": 本文件敏感信息扣分},
        }

    category 为内部归类：
        windows  → Windows 脚本标记（不扣分）
        hardcode → 硬编码路径
        secret   → 密钥 / .env 入库（计入敏感信息扣分）
    content 为 None 表示文件没有取到正文（二进制或超限），只按文件名判定。
    """
    path = filename or ""
    file_type = classify_filename(path)
    suffix = file_type["suffix"]
    name = file_type["name"]

    risks: List[Dict] = []

    # 1) Windows 脚本：仅标记中风险，不扣分；正文仍要继续扫（脚本里最容易写死路径）
    if file_type["is_windows_script"]:
        risks.append(_risk(TYPE_WINDOWS, "medium", "windows", path, path, None,
                           DESC_WINDOWS, ADVICE_WINDOWS, 0))

    if content is None:
        return _result(path, file_type, risks)

    # 2) .env 文件判定：非空=高危扣 30，空 env=低风险扣 5；内部内容不再重复按密钥扫描
    if file_type["is_env"]:
        empty = not content.strip()
        risks.append(_risk(
            TYPE_ENV, "low" if empty else "high", "secret", path, path, None,
            DESC_ENV_EMPTY if empty else DESC_ENV, ADVICE_ENV,
            ENV_EMPTY_DEDUCT if empty else ENV_NON_EMPTY_DEDUCT,
        ))
        return _result(path, file_type, risks)

    # 3) 逐行扫描硬编码路径与敏感信息
    lines = content.splitlines()
    markers = _comment_markers(suffix, name)
    doc_only = suffix in DOC_ONLY_SUFFIXES
    risks.extend(_scan_hardcoded(path, lines, markers, doc_only))
    risks.extend(_scan_secrets(path, lines, doc_only))

    return _result(path, file_type, risks)


# ---------------------------------------------------------------------------
# 扫描实现
# ---------------------------------------------------------------------------

def _scan_hardcoded(path: str, lines: List[str], markers: Tuple[str, ...],
                    doc_only: bool = False) -> List[Dict]:
    """逐行找硬编码绝对路径：注释内 / 说明文档内降为低风险不扣分，其余每条扣 5。"""
    rows: List[Dict] = []
    seen_patterns: set = set()

    for line_no, line in enumerate(lines, start=1):
        for pattern, label in HARDCODE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            # 同一行同一类问题只记一次，避免重复扣分
            dedup_key = (line_no, label)
            if dedup_key in seen_patterns:
                continue
            seen_patterns.add(dedup_key)

            in_comment = _in_comment(line[: match.start()], markers)
            snippet = _trim(match.group(0))
            if doc_only:
                level, deduct, note = "low", 0, NOTE_DOC
            elif in_comment:
                level, deduct, note = "low", 0, NOTE_COMMENT
            else:
                level, deduct, note = "high", HARDCODE_DEDUCT_PER_HIT, ""
            rows.append(_risk(
                TYPE_HARDCODE,
                level,
                "hardcode",
                path,
                "%s（第 %d 行）" % (path, line_no),
                snippet,
                DESC_HARDCODE + note,
                ADVICE_HARDCODE,
                deduct,
                line=line_no,
            ))
    return rows


def _scan_secrets(path: str, lines: List[str], doc_only: bool = False) -> List[Dict]:
    """逐行找密钥类样本；说明文档内或带 example/demo/test 字样时降为低风险不扣分。"""
    rows: List[Dict] = []
    seen = set()

    for line_no, line in enumerate(lines, start=1):
        for pattern, label in SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            matched_text = match.group(0)
            dedup_key = (line_no, label)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            is_placeholder = _is_placeholder(path) or _is_placeholder(line) or _is_placeholder(matched_text)
            if doc_only:
                level, deduct, note = "low", 0, NOTE_DOC
            elif is_placeholder:
                level, deduct, note = "low", 0, NOTE_PLACEHOLDER
            else:
                level, deduct, note = "high", SECRET_DEDUCT_PER_HIT, ""
            rows.append(_risk(
                TYPE_SECRET,
                level,
                "secret",
                path,
                "%s（第 %d 行）" % (path, line_no),
                _mask(matched_text),
                DESC_SECRET + note,
                ADVICE_SECRET,
                deduct,
                line=line_no,
            ))
    return rows


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def _result(path: str, file_type: Dict, risks: List[Dict]) -> Dict:
    return {
        "filename": path,
        "file_type": file_type,
        "risks": risks,
        "risk_level": _top_level(risks),
        "deduct": {
            "hardcode": sum(r["deduct"] for r in risks if r["category"] == "hardcode"),
            "sensitive": sum(r["deduct"] for r in risks if r["category"] == "secret"),
        },
    }


def _top_level(risks: List[Dict]) -> str:
    """取风险列表里最高的一档；没有条目返回 none。"""
    if not risks:
        return "none"
    return min((r["level"] for r in risks), key=lambda level: LEVEL_ORDER.get(level, 3))


def _risk(risk_type: str, level: str, category: str, path: str, location: str,
          hit: Optional[str], desc: str, advice: str, deduct: int, line: Optional[int] = None) -> Dict:
    """统一风险条目结构；category 与 line 供聚合和测试使用，页面只取原有字段。"""
    return {
        "risk_type": risk_type,
        "level": level,
        "category": category,
        "file": path,
        "location": location,
        "hit": hit,
        "desc": desc,
        "advice": advice,
        "deduct": deduct,
        "line": line,
    }


def _suffix(name: str) -> str:
    lower = (name or "").lower()
    dot = lower.rfind(".")
    return lower[dot:] if dot >= 0 else ""


def _comment_markers(suffix: str, name: str) -> Tuple[str, ...]:
    """返回该文件类型的行注释标记；无法识别时返回空元组（一律按代码处理）。"""
    lower_name = (name or "").lower()
    if suffix in WINDOWS_SCRIPT_SUFFIXES:
        return BAT_COMMENT_PREFIXES
    if suffix in HASH_COMMENT_SUFFIXES or lower_name in ("dockerfile", "makefile"):
        return ("#",)
    if suffix in SLASH_COMMENT_SUFFIXES:
        return ("//",)
    if suffix in (".sql", ".lua"):
        return SQL_COMMENT_PREFIXES
    if suffix in (".html", ".htm", ".xml", ".vue"):
        return ("<!--",)
    return ()


def _in_comment(prefix: str, markers: Tuple[str, ...]) -> bool:
    """判断命中位置之前的内容是否已进入行注释（整行注释或行尾注释）。"""
    trimmed = prefix.strip().lower()
    if not trimmed:
        return False
    for marker in markers:
        if marker == "<!--":
            if "<!--" in trimmed:
                return True
        elif trimmed.startswith(marker):
            return True
        elif (" " + marker) in trimmed or ("\t" + marker) in trimmed:
            return True  # 行尾注释：标记前必须是空白，避免误伤 http:// 这类字符串
    return False


def _is_placeholder(text: str) -> bool:
    lower = (text or "").lower()
    return any(word in lower for word in PLACEHOLDER_WORDS)


def _trim(snippet: str, limit: int = 40) -> str:
    snippet = (snippet or "").strip()
    return snippet if len(snippet) <= limit else snippet[:limit] + "..."


def _mask(token: str) -> str:
    """密钥只保留前后少量字符，避免页面二次泄露。"""
    token = (token or "").strip()
    if len(token) <= 10:
        return token[:4] + "***"
    return token[:6] + "***" + token[-2:]
