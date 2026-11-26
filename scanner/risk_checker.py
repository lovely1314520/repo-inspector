"""风险评估汇总：把单文件识别结果聚合成整仓库风险清单与两类扣分。

识别规则本身在 file_rules.inspect_file 里，这里只做汇总、排序和封顶扣分，
不再内嵌任何正则或判定逻辑。
"""

from typing import Dict, List

from .file_rules import (
    HARDCODE_DEDUCT_CAP,
    SENSITIVE_DEDUCT_CAP,
    LEVEL_ORDER,
    ADVICE_ENV,
    ADVICE_HARDCODE,
    ADVICE_SECRET,
    ADVICE_WINDOWS,
    DESC_ENV,
    DESC_ENV_EMPTY,
    DESC_HARDCODE,
    DESC_SECRET,
    DESC_WINDOWS,
    TYPE_ENV,
    TYPE_HARDCODE,
    TYPE_SECRET,
    TYPE_WINDOWS,
    inspect_file,
)

# 页面 / AI 只认这些字段，其余内部字段（category、line）在汇总时丢掉
PUBLIC_FIELDS = ("risk_type", "level", "file", "location", "hit", "desc", "advice", "deduct")


def check_risks(files: List[Dict]) -> Dict:
    """扫描全部文件，返回风险清单与两类扣分（各自封顶）。"""
    windows_rows: List[Dict] = []
    hardcode_rows: List[Dict] = []
    secret_rows: List[Dict] = []

    for file in files:
        path = file.get("path", "")
        result = inspect_file(file.get("content"), path)
        for row in result["risks"]:
            public_row = {key: row[key] for key in PUBLIC_FIELDS}
            category = row["category"]
            if category == "windows":
                windows_rows.append(public_row)
            elif category == "hardcode":
                hardcode_rows.append(public_row)
            else:
                secret_rows.append(public_row)

    hardcode_deduct = min(sum(row["deduct"] for row in hardcode_rows), HARDCODE_DEDUCT_CAP)
    secret_deduct = min(sum(row["deduct"] for row in secret_rows), SENSITIVE_DEDUCT_CAP)
    items = _sort_by_level(hardcode_rows + secret_rows + windows_rows)

    return {
        "items": items,
        "high_count": sum(1 for item in items if item["level"] == "high"),
        "medium_count": sum(1 for item in items if item["level"] == "medium"),
        "low_count": sum(1 for item in items if item["level"] == "low"),
        "hardcode_deduct": hardcode_deduct,
        "sensitive_deduct": secret_deduct,
        "hardcode_cap": HARDCODE_DEDUCT_CAP,
        "sensitive_cap": SENSITIVE_DEDUCT_CAP,
    }


def _sort_by_level(items: List[Dict]) -> List[Dict]:
    """按 高 → 中 → 低 排序，页面上高危项优先呈现。"""
    return sorted(items, key=lambda item: LEVEL_ORDER.get(item["level"], 3))


__all__ = [
    "check_risks",
    "TYPE_HARDCODE",
    "TYPE_SECRET",
    "TYPE_ENV",
    "TYPE_WINDOWS",
    "DESC_HARDCODE",
    "DESC_SECRET",
    "DESC_ENV",
    "DESC_ENV_EMPTY",
    "DESC_WINDOWS",
    "ADVICE_HARDCODE",
    "ADVICE_SECRET",
    "ADVICE_ENV",
    "ADVICE_WINDOWS",
]
