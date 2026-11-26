"""GitHub 仓库拉取模块。

约束：
1. 只使用 GitHub REST contents API（/repos/{owner}/{repo}/contents/{path}），不使用 git clone；
2. 匿名访问 api.github.com，不内置任何代理 / VPN；
3. 只扫描仓库的默认分支；
4. 中等规格扫描上限：文件总数、递归深度、单文件大小；任一触发即停止抓取并标记，
   由上层决定是否出分；
5. 依赖与构建目录（node_modules、.git、venv、dist 等）在进入递归前按名称跳过，
   里面的文件不拉取、不计数；
6. 结果按 repo_url + commit_hash 做内存缓存，同一 commit 直接命中。
"""

import base64
import os
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import requests
from dotenv import dotenv_values, load_dotenv

# 项目根目录的 .env（scanner 的上一级），启动时自动加载；GITHUB_PAT 以文件里的值为准
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"
load_dotenv(dotenv_path=str(ENV_FILE), override=False)

API_ROOT = "https://api.github.com"
REQUEST_TIMEOUT = 15            # 单次请求超时（秒）
MAX_DEPTH = 12                  # 目录递归最大层数
MAX_CONTENT_BYTES = 10240 * 1024  # 单文件正文上限（10MB），超过即视为触发扫描上限
MAX_FILES = 2500                # 文本文件总数上限（被跳过目录里的文件不计入）

# 依赖 / 构建 / IDE 目录黑名单：进入递归前按目录名判断，命中直接跳过，不拉取、不计数
EXCLUDED_DIRS = {
    "node_modules", ".git", "venv", ".venv",
    "dist", "build", "out", "target",
    ".idea", ".vscode",
}

# 二进制后缀白名单式过滤：这些文件一律不拉正文，避免 base64 解码出乱码/报错
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".tif", ".tiff",
    ".psd", ".ai", ".pdf", ".zip", ".rar", ".7z", ".gz", ".tar", ".bz2", ".xz",
    ".jar", ".war", ".class", ".pyc", ".pyd", ".so", ".dll", ".dylib", ".exe", ".msi",
    ".bin", ".dat", ".db", ".sqlite", ".sqlite3",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".flv", ".webm",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".onnx", ".pt", ".pth", ".ckpt", ".h5", ".pkl", ".npy", ".npz", ".parquet",
}


class RepoFetchError(Exception):
    """拉取阶段的统一异常，main.py 直接取 message 展示给用户。"""

    def __init__(self, message: str, kind: str = "error") -> None:
        super().__init__(message)
        self.message = message
        # kind 用于前端区分提示样式：bad_url / not_found / rate_limited / timeout / network / empty / auth_failed
        self.kind = kind


class ScanLimitReached(Exception):
    """扫描规模超过上限，立即停止抓取；由 fetch_snapshot 捕获后打标记。"""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason      # files / depth / file_size
        self.message = message


# ---------------------------------------------------------------------------
# URL 解析
# ---------------------------------------------------------------------------

def parse_github_url(url: str) -> Tuple[str, str]:
    """把仓库地址解析为 (owner, repo)。

    支持 https://github.com/owner/repo、带 .git 后缀、带 /tree/{branch} 的形式；
    分支不再参与扫描，地址里的 /tree/xxx 一律忽略，统一用仓库默认分支。
    """
    raw = (url or "").strip()
    if not raw:
        raise RepoFetchError("请输入合法的公开 GitHub 仓库链接", "bad_url")
    if raw.endswith(".git"):
        raw = raw[: -len(".git")]

    parts = urlsplit(raw if "://" in raw else "https://" + raw)
    if parts.netloc.lower() not in ("github.com", "www.github.com"):
        raise RepoFetchError("请输入合法的公开 GitHub 仓库链接", "bad_url")

    segments = [seg for seg in parts.path.split("/") if seg]
    if len(segments) < 2:
        raise RepoFetchError("请输入合法的公开 GitHub 仓库链接", "bad_url")

    return segments[0], segments[1]


def is_binary_file(name: str) -> bool:
    """按后缀判断是否二进制文件。"""
    lower = (name or "").lower()
    dot = lower.rfind(".")
    if dot < 0:
        return False
    return lower[dot:] in BINARY_SUFFIXES


def is_excluded_dir(name: str) -> bool:
    """目录名命中黑名单则整棵子树跳过，大小写不敏感。"""
    return (name or "").strip().lower() in EXCLUDED_DIRS


def resolve_github_pat(explicit: Optional[str] = None) -> Optional[str]:
    """解析 GITHUB_PAT。

    优先级：显式传入 > 项目根目录 .env 中的 GITHUB_PAT > 系统环境变量 GITHUB_PAT。
    取到空值或空白串一律视为未配置，返回 None，调用方自动走匿名模式。
    """
    file_pat = dotenv_values(str(ENV_FILE)).get("GITHUB_PAT") if ENV_FILE.is_file() else None
    for candidate in (explicit, file_pat, os.environ.get("GITHUB_PAT")):
        value = (candidate or "").strip()
        if value:
            return value
    return None


# ---------------------------------------------------------------------------
# 内存缓存：key = repo_url + commit_hash
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_CACHE: Dict[str, Dict] = {}
_CACHE_MAX_ENTRIES = 100


def cache_key(repo_url: str, commit: str) -> str:
    return "%s@%s" % (repo_url.strip().rstrip("/"), commit)


def _cache_get(key: str) -> Optional[Dict]:
    with _CACHE_LOCK:
        return _CACHE.get(key)


def _cache_put(key: str, snapshot: Dict) -> None:
    with _CACHE_LOCK:
        if len(_CACHE) >= _CACHE_MAX_ENTRIES:
            _CACHE.pop(next(iter(_CACHE)))  # 简单的 FIFO 淘汰
        _CACHE[key] = snapshot


# ---------------------------------------------------------------------------
# 拉取器
# ---------------------------------------------------------------------------

class RepoFetcher:
    """按 contents API 递归拉取仓库文件清单与文本内容。"""

    def __init__(self, token: Optional[str] = None, use_env: bool = True) -> None:
        # use_env=True：.env 里的 GITHUB_PAT 优先，其次系统环境变量，都没有则匿名访问（历史行为）
        # use_env=False：只认显式传入的 token，页面选了「匿名访问」时保证真的不带 Authorization
        if use_env:
            self.token = resolve_github_pat(token)
        else:
            self.token = (token or "").strip() or None
        self.session = requests.Session()

    # ---------------- HTTP 底座 ----------------

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "repo-inspector/1.0",
        }
        if self.token:
            # GitHub 兼容 token / Bearer 两种写法，这里按 PAT 的常见写法用 token
            headers["Authorization"] = "token " + self.token
        return headers

    def _get_json(self, path: str, params: Optional[Dict] = None):
        """发起一次 GET，并把常见的 401 / 404 / 403 限流 / 超时 / 网络错误转成友好异常。"""
        url = API_ROOT + path
        try:
            resp = self.session.get(url, params=params, headers=self._headers(), timeout=REQUEST_TIMEOUT)
        except requests.exceptions.Timeout:
            raise RepoFetchError("访问GitHub接口超时，请重试", "timeout")
        except requests.exceptions.RequestException as exc:
            raise RepoFetchError(
                "无法连接 api.github.com：%s。请确认本机可以直连 GitHub（工具不内置代理/VPN）。" % exc.__class__.__name__,
                "network",
            )

        status = resp.status_code
        if status == 200:
            try:
                return resp.json()
            except ValueError:
                raise RepoFetchError("GitHub 返回了无法解析的内容（非 JSON），请稍后重试。", "network")

        # 配额剩余次数：403 时用它区分「配额用完」和「IP 被拒」两种情况
        rate_limit_remaining = resp.headers.get("X-RateLimit-Remaining")

        # 401：PAT 无效 / 过期（GitHub 对错误 token 返回 Bad credentials）
        if status == 401:
            raise RepoFetchError("PAT无效、已过期或权限不足，请核对后重新填写", "auth_failed")
        if status == 429:
            raise RepoFetchError("GitHub API请求达到配额上限，可以配置GITHUB_PAT提升配额", "rate_limited")
        if status == 403:
            if rate_limit_remaining == "0":
                raise RepoFetchError("GitHub API请求达到配额上限，可以配置GITHUB_PAT提升配额", "rate_limited")
            raise RepoFetchError(
                "访问被拒绝(403)：GitHub拒绝连接，大概率是当前网络IP限制，不是请求次数超限。",
                "forbidden",
            )
        if status == 404:
            raise RepoFetchError("目标仓库不存在或者为私有仓库，无法扫描", "not_found")
        if status == 409:
            raise RepoFetchError("该仓库为空仓库，无文件可扫描", "empty")
        if status >= 500:
            raise RepoFetchError("GitHub服务端异常，请稍后重试。", "network")
        raise RepoFetchError("请求失败（HTTP %d）。" % status, "network")

    # ---------------- 对外入口 ----------------

    def fetch_default_branch(self, repo_url: str) -> Tuple[Dict, str]:
        """读取仓库元信息，返回 (repo_info, 默认分支名)。

        只用于拿到 default_branch 和仓库全名；私有 / 不存在统一按 404 文案提示。
        """
        owner, repo = parse_github_url(repo_url)
        data = self._get_json("/repos/%s/%s" % (owner, repo))
        if not isinstance(data, dict):
            raise RepoFetchError("GitHub 返回了异常的仓库信息，请稍后重试。", "network")
        branch = (data.get("default_branch") or "").strip()
        info = {
            "repo": "%s/%s" % (owner, repo),
            "owner": owner,
            "repo_name": repo,
            "full_name": data.get("full_name") or ("%s/%s" % (owner, repo)),
            "default_branch": branch,
            "size_kb": data.get("size"),
            "empty": bool(data.get("size") == 0),
        }
        return info, branch

    def fetch_snapshot(self, repo_url: str, branch: Optional[str] = None) -> Dict:
        """拉取默认分支的完整快照；触发扫描上限时停止抓取并打 limit_hit 标记。"""
        owner, repo = parse_github_url(repo_url)
        ref = (branch or "").strip() or None
        commit = self.fetch_latest_commit(owner, repo, ref)

        key = cache_key(repo_url, commit)
        cached = _cache_get(key)
        if cached is not None:
            result = dict(cached)
            result["from_cache"] = True
            return result

        files: List[Dict] = []
        limit_hit = False
        limit_reason = ""
        limit_message = ""
        try:
            self._walk_tree(owner, repo, ref, "", 0, files)
        except ScanLimitReached as exc:
            limit_hit = True
            limit_reason = exc.reason
            limit_message = exc.message

        snapshot = {
            "repo": "%s/%s" % (owner, repo),
            "owner": owner,
            "repo_name": repo,
            "ref": ref,
            "commit": commit,
            "commit_short": commit[:7] if commit else "",
            "file_count": len(files),
            "files": files,
            "limit_hit": limit_hit,
            "limit_reason": limit_reason,
            "limit_message": limit_message,
            "from_cache": False,
        }
        # 只有完整扫描才写缓存，避免把「被截断」的结果当成定论
        if not limit_hit:
            _cache_put(key, snapshot)
        return snapshot

    def fetch_latest_commit(self, owner: str, repo: str, ref: Optional[str] = None) -> str:
        """取默认分支最新一次提交的 sha，作为缓存 key 的一半。"""
        params = {"per_page": 1}
        if ref:
            params["sha"] = ref
        data = self._get_json("/repos/%s/%s/commits" % (owner, repo), params)
        if not data:
            raise RepoFetchError("该仓库为空仓库，无文件可扫描", "empty")
        return data[0].get("sha", "")

    # ---------------- 递归实现 ----------------

    def _walk_tree(self, owner: str, repo: str, ref: Optional[str], path: str, level: int,
                   files: List[Dict]) -> None:
        """递归读取目录列表；level 为当前目录的嵌套层级（仓库根目录为 0）。

        files 只记录真正送去扫描的文本文件：跳过目录里的文件不出现，二进制文件也不出现，
        所以 len(files) 就是「计入上限的文件数」。
        """
        if len(files) >= MAX_FILES:
            raise ScanLimitReached(
                "files",
                "文件数量达到上限 %d 个（node_modules、dist 等目录已跳过、不计入），已停止抓取。" % MAX_FILES,
            )
        listing = self._list_directory(owner, repo, ref, path)

        for entry in listing:
            if len(files) >= MAX_FILES:
                raise ScanLimitReached(
                    "files",
                    "文件数量达到上限 %d 个（node_modules、dist 等目录已跳过、不计入），已停止抓取。" % MAX_FILES,
                )

            entry_type = entry.get("type")
            entry_path = entry.get("path", "")

            if entry_type == "dir":
                # 黑名单目录先判：命中直接跳过整棵子树，不递归、不消耗深度、不计数
                dir_name = entry.get("name") or entry_path.rsplit("/", 1)[-1]
                if is_excluded_dir(dir_name):
                    continue
                # 超过 MAX_DEPTH 层的目录直接视为触发上限，立即停止
                if level + 1 > MAX_DEPTH:
                    raise ScanLimitReached(
                        "depth",
                        "目录嵌套超过 %d 层（%s），已停止抓取。" % (MAX_DEPTH, entry_path),
                    )
                self._walk_tree(owner, repo, ref, entry_path, level + 1, files)
            elif entry_type == "file":
                self._collect_file(owner, repo, ref, entry, files)

    def _list_directory(self, owner: str, repo: str, ref: Optional[str], path: str) -> List[Dict]:
        api_path = "/repos/%s/%s/contents" % (owner, repo)
        if path:
            api_path += "/" + quote(path, safe="/")
        params = {"ref": ref} if ref else None
        data = self._get_json(api_path, params)
        if isinstance(data, dict):
            # contents API 对单文件返回对象，这里兼容一下
            return [data]
        return data or []

    def _collect_file(self, owner: str, repo: str, ref: Optional[str], entry: Dict,
                      files: List[Dict]) -> None:
        """二进制文件按后缀直接跳过（不读正文、不送扫描、不计数）；超大文本文件视为触发上限。"""
        name = entry.get("name", "")
        path = entry.get("path", "")
        size = int(entry.get("size") or 0)

        # 二进制过滤只决定「读不读」，不参与计数，也不作为上限拦截
        if is_binary_file(name):
            return

        if size > MAX_CONTENT_BYTES:
            raise ScanLimitReached(
                "file_size",
                "单文件超过 %dKB（%s），已停止抓取。" % (MAX_CONTENT_BYTES // 1024, path),
            )

        detail = self._get_json(
            "/repos/%s/%s/contents/%s" % (owner, repo, quote(path, safe="/")),
            {"ref": ref} if ref else None,
        )
        if isinstance(detail, list):
            detail = detail[0] if detail else {}

        content = _decode_content(detail)
        files.append({
            "path": path,
            "size": size,
            "content": content,
            "binary": False,
            "note": None if content is not None else "GitHub 未返回文件正文（可能被 truncated）",
        })


def _decode_content(detail: Dict) -> Optional[str]:
    """解 base64 正文；解码失败返回 None，不抛异常。"""
    raw = detail.get("content")
    if not raw or detail.get("encoding") != "base64":
        return None
    try:
        data = base64.b64decode(raw)
        return data.decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return None
