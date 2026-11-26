"""文档完整度检查：README、依赖清单、启动脚本（计分），外加 Windows 脚本（只展示不计分）。

展示口径统一为【检测项】+【状态】+【对使用者的影响】，文案固定，方便前端直接渲染。
文件类型判定统一走 file_rules.classify_filename，跟风险识别共用一套规则。
"""

from typing import Dict, List, Optional

from .file_rules import (
    DEPENDENCY_NAMES,
    README_NAMES,
    STARTUP_NAMES,
    classify_filename,
)

README_POINTS, README_EMPTY_POINTS = 15, 5
DEPENDENCY_POINTS, DEPENDENCY_EMPTY_POINTS = 12, 4
STARTUP_POINTS, STARTUP_EMPTY_POINTS = 8, 2

README_SHORT_CHARS = 120       # 少于该字数视为「内容简略」，只影响展示，不影响得分

MAX_SCORE = README_POINTS + DEPENDENCY_POINTS + STARTUP_POINTS  # 35

# 固定文案：对使用者的影响
IMPACT_README_MISSING = "缺少项目介绍、部署步骤，使用者无法快速理解项目用途"
IMPACT_README_OK = "README具备基础项目说明"
IMPACT_DEPENDENCY_MISSING = "缺少依赖清单，别人拉取代码后，不知道需要安装哪些包，环境搭不起来，接入成本很高"
IMPACT_DEPENDENCY_OK = "已识别依赖清单，方便使用者安装环境"
IMPACT_DEPENDENCY_EMPTY = "识别到依赖清单但内容为空，使用者仍不知道要装哪些包，需要自行排查"
IMPACT_STARTUP_MISSING = "没有统一启动入口，新人不知道执行什么命令来跑项目，上手困难"
IMPACT_STARTUP_OK = "识别到启动脚本，项目有明确启动方式"
IMPACT_STARTUP_EMPTY = "启动脚本存在但内容为空，照文档执行也跑不起来"
IMPACT_WIN_PRESENT = "项目包含Windows专属脚本，在Linux/macOS环境无法直接运行，跨平台接入受限"
IMPACT_WIN_ABSENT = "无Windows专属脚本"


def check_docs(files: List[Dict]) -> Dict:
    """按四类检测项生成明细；前三项计分，Windows 脚本只做展示。"""
    items = [
        _readme_item(files),
        _file_group_item(files, "依赖清单", "is_dependency", DEPENDENCY_POINTS, DEPENDENCY_EMPTY_POINTS,
                        "未找到", "已识别依赖清单", IMPACT_DEPENDENCY_MISSING, IMPACT_DEPENDENCY_OK,
                        IMPACT_DEPENDENCY_EMPTY),
        _file_group_item(files, "启动脚本", "is_startup", STARTUP_POINTS, STARTUP_EMPTY_POINTS,
                        "未找到", "已识别启动脚本", IMPACT_STARTUP_MISSING, IMPACT_STARTUP_OK,
                        IMPACT_STARTUP_EMPTY),
        _windows_script_item(files),
    ]
    score = sum(item["points"] for item in items)
    return {"score": score, "max_score": MAX_SCORE, "items": items}


def _readme_item(files: List[Dict]) -> Dict:
    """README 分三种状态：内容缺失、内容简略、内容完整；计分规则保持不变。"""
    hit = _find_root_file(files, "is_readme")
    if hit is None:
        return _item("README", "内容缺失", 0, README_POINTS, None, IMPACT_README_MISSING, "missing")
    if _is_empty(hit):
        return _item("README", "内容缺失", README_EMPTY_POINTS, README_POINTS, hit["path"],
                     IMPACT_README_MISSING, "empty")
    if _content_length(hit) < README_SHORT_CHARS:
        return _item("README", "内容简略", README_POINTS, README_POINTS, hit["path"], IMPACT_README_MISSING, "short")
    return _item("README", "内容完整", README_POINTS, README_POINTS, hit["path"], IMPACT_README_OK, "ok")


def _file_group_item(files: List[Dict], label: str, flag: str, full_points: int, empty_points: int,
                     missing_status: str, ok_status: str, missing_impact: str, ok_impact: str,
                     empty_impact: str) -> Dict:
    """依赖清单 / 启动脚本共用：未找到 → 空文件 → 有内容 三档。"""
    hit = _find_root_file(files, flag)
    if hit is None:
        return _item(label, missing_status, 0, full_points, None, missing_impact, "missing")
    if _is_empty(hit):
        return _item(label, "存在但为空", empty_points, full_points, hit["path"], empty_impact, "empty")
    return _item(label, ok_status, full_points, full_points, hit["path"], ok_impact, "ok")


def _windows_script_item(files: List[Dict]) -> Dict:
    """Windows 专属脚本：只标记存在与否，不参与计分（风险清单里另有中风险条目）。"""
    hits = [f["path"] for f in files if classify_filename(f["path"])["is_windows_script"]]
    if hits:
        path = hits[0] if len(hits) == 1 else "%s 等 %d 个" % (hits[0], len(hits))
        return _item("Windows脚本", "存在", 0, 0, path, IMPACT_WIN_PRESENT, "found")
    return _item("Windows脚本", "不存在", 0, 0, None, IMPACT_WIN_ABSENT, "absent")


def _item(label: str, status_text: str, points: int, max_points: int, path: Optional[str],
          impact: str, status: str) -> Dict:
    """统一条目结构；message 与 impact 同值，兼容旧调用方。"""
    return {
        "label": label,
        "status": status,
        "status_text": status_text,
        "path": path,
        "points": points,
        "max_points": max_points,
        "impact": impact,
        "message": impact,
    }


def _find_root_file(files: List[Dict], flag: str) -> Optional[Dict]:
    """只认仓库根目录下的文件，避免深层同名文件误判；flag 为 classify_filename 的类型标记。"""
    for file in files:
        path = file.get("path", "")
        if "/" in path:
            continue
        if classify_filename(path)[flag]:
            return file
    return None


def _is_empty(file: Dict) -> bool:
    """空文件判定：正文为空或只有空白；正文缺失时退化为按体积判断。"""
    content = file.get("content")
    if content is None:
        return int(file.get("size") or 0) == 0
    return not content.strip()


def _content_length(file: Dict) -> int:
    """正文字数，用于判断 README 是否过于简略。"""
    return len((file.get("content") or "").strip())


__all__ = ["check_docs", "README_NAMES", "DEPENDENCY_NAMES", "STARTUP_NAMES", "MAX_SCORE"]
