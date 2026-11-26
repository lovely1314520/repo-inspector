"""单文件识别规则单元测试：直接调用 scanner 里真正在用的识别函数。

为什么这么测：
1. 公开 GitHub 仓库很难找到「刚好命中某条规则、又刚好只命中这条规则」的真实样本，
   靠真实仓库回归既不稳定也容易触发限流，所以这里全部使用构造的模拟文本，
   每一行内容、每一个文件名都是刻意设计的；
2. 被测函数是 scanner.inspect_file(content, filename)，网页后端 /scan 走的也是它，
   这里不重新实现任何一条正则，改规则只改一处，测试跟着生效；
3. 只校验「文本 + 文件名 → 风险条目 / 文件类型」这条纯规则链路。
   GitHub 拉取、鉴权、缓存、AI 调用属于集成逻辑，依赖网络和外部服务，
   不在这个脚本里测，避免把网络波动当成规则 bug。

用法：python debug_verify.py

结构：
- 第一段：20 条规则用例，分 4 类，逐条对比预期并输出 PASS/FAIL；
- 第二段：原有 3 组仓库级综合样例（保留，不计入统计），顺带验证聚合与打分没被改坏。

约束：不访问 GitHub、不发任何 HTTP 请求、不启动服务、不读写业务文件。
"""

import os
import sys
from typing import Dict, List, Tuple

# 保证在任意目录执行本脚本时都能导入 scanner 包
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from scanner import check_docs, check_risks, calculate, inspect_file
from scanner.file_rules import (
    KIND_DEPENDENCY,
    KIND_ENV,
    KIND_OTHER,
    KIND_README,
    KIND_STARTUP,
    KIND_WINDOWS,
    TYPE_HARDCODE,
    TYPE_SECRET,
    TYPE_WINDOWS,
)

LEVEL_LABEL = {"high": "高", "medium": "中", "low": "低", "none": "无"}
KIND_LABEL = {
    KIND_README: "README文档",
    KIND_DEPENDENCY: "依赖清单",
    KIND_STARTUP: "启动脚本",
    KIND_WINDOWS: "Windows脚本",
    KIND_ENV: ".env配置",
    KIND_OTHER: "普通文件",
}


# ---------------------------------------------------------------------------
# 一、规则用例（共 20 条，分 4 类）
#   expect 字段说明：
#     risks       → 预期存在的风险条目（类型 + 等级），每项至少命中 1 条
#     risk_level  → 预期最高风险等级（none 表示一条都不该有）
#     no_high     → 预期不出现高风险条目
#     no_deduct   → 预期不产生任何扣分
#     file_type   → 预期文件类型标记（键名取自 inspect_file 返回的 file_type）
# ---------------------------------------------------------------------------

CASES: List[Dict] = [
    # ---------------- 正向命中用例 ----------------
    {
        "id": 1,
        "group": "正向命中用例",
        "name": "基础硬编码 Windows 路径",
        "filename": "app.py",
        "content": "file = open(r'C:\\Users\\admin\\secret.json')",
        "expect": {"risks": [(TYPE_HARDCODE, "high")], "risk_level": "high"},
        "reason": "代码里出现 C:\\ 开头的本机路径",
    },
    {
        "id": 2,
        "group": "正向命中用例",
        "name": "基础 macOS 类路径",
        "filename": "app.py",
        "content": "log_file = '/Users/xxx/app/log.txt'",
        "expect": {"risks": [(TYPE_HARDCODE, "high")], "risk_level": "high"},
        "reason": "代码里出现 /Users/ 开头的绝对路径",
    },
    {
        "id": 3,
        "group": "正向命中用例",
        "name": "DeepSeek/OpenAI 风格 sk 密钥",
        "filename": "config.py",
        "content": "key = 'sk-1234567890abcdef'",
        "expect": {"risks": [(TYPE_SECRET, "high")], "risk_level": "high"},
        "reason": "sk- 后接 16 位字母数字",
    },
    {
        "id": 4,
        "group": "正向命中用例",
        "name": "AKID 密钥样式",
        "filename": "config.py",
        "content": "token = 'AKID9876543210'",
        "expect": {"risks": [(TYPE_SECRET, "high")], "risk_level": "high"},
        "reason": "AKID 后接 10 位以上字符",
    },
    {
        "id": 5,
        "group": "正向命中用例",
        "name": "脚本文件 bat",
        "filename": "run.bat",
        "content": "@echo off\npython app.py\n",
        "expect": {"risks": [(TYPE_WINDOWS, "medium")], "file_type": {"is_windows_script": True},
                   "risk_level": "medium"},
        "reason": "后缀 .bat 属 Windows 专属脚本，只标记不扣分",
    },
    {
        "id": 6,
        "group": "正向命中用例",
        "name": "脚本文件 ps1",
        "filename": "sync.ps1",
        "content": "Write-Host 'sync'\n",
        "expect": {"risks": [(TYPE_WINDOWS, "medium")], "file_type": {"is_windows_script": True},
                   "risk_level": "medium"},
        "reason": "后缀 .ps1 属 Windows 专属脚本",
    },
    {
        "id": 7,
        "group": "正向命中用例",
        "name": "脚本文件 vbs",
        "filename": "start.vbs",
        "content": "WScript.Echo \"ok\"\n",
        "expect": {"risks": [(TYPE_WINDOWS, "medium")], "file_type": {"is_windows_script": True},
                   "risk_level": "medium"},
        "reason": "后缀 .vbs 属 Windows 专属脚本",
    },

    # ---------------- 防误报用例 ----------------
    {
        "id": 8,
        "group": "防误报用例",
        "name": "注释里写示例 sk 密钥",
        "filename": "app.py",
        "content": "# 示例密钥 sk-demo-xxxx，仅演示\nprint('ok')\n",
        "expect": {"risk_level": "none", "no_high": True, "no_deduct": True},
        "reason": "sk- 后不足 16 位，且带示例字样",
    },
    {
        "id": 9,
        "group": "防误报用例",
        "name": "注释里写示例路径",
        "filename": "app.py",
        "content": "# 示例路径：C:\\test\\data\nprint('ok')\n",
        "expect": {"no_high": True, "no_deduct": True, "risk_level": "low"},
        "reason": "注释内路径降级为低风险提示，不扣分",
    },
    {
        "id": 10,
        "group": "防误报用例",
        "name": "注释里提到 bat 脚本名字",
        "filename": "app.py",
        "content": "# 脚本示例：deploy.bat\nprint('ok')\n",
        "expect": {"risk_level": "none", "no_high": True, "no_deduct": True,
                   "file_type": {"is_windows_script": False}},
        "reason": "脚本识别看文件后缀，不看注释文字",
    },
    {
        "id": 11,
        "group": "防误报用例",
        "name": "Markdown 文档文字里写密钥、路径",
        "filename": "docs.md",
        "content": "配置示例：api_key=sk-xxx，路径C:\\data\n",
        "expect": {"no_high": True, "no_deduct": True},
        "reason": "文档里的配置示例不应当成真实风险",
    },

    # ---------------- 变形边界写法用例 ----------------
    {
        "id": 12,
        "group": "变形边界写法用例",
        "name": "路径用单引号包裹",
        "filename": "app.py",
        "content": "path = '/Users/test/db'",
        "expect": {"risks": [(TYPE_HARDCODE, "high")], "risk_level": "high"},
        "reason": "引号形式不影响路径识别",
    },
    {
        "id": 13,
        "group": "变形边界写法用例",
        "name": "路径拼接片段，包含完整 C 盘路径",
        "filename": "app.py",
        "content": "p = 'C:\\data' + '/out.txt'",
        "expect": {"risks": [(TYPE_HARDCODE, "high")], "risk_level": "high"},
        "reason": "拼接前的完整盘符路径仍应命中",
    },
    {
        "id": 14,
        "group": "变形边界写法用例",
        "name": "sk 中间被空格拆开",
        "filename": "config.py",
        "content": "api_key = \"sk- abc123xyz\"",
        "expect": {"risks": [(TYPE_SECRET, "high")], "risk_level": "high"},
        "reason": "sk- 与内容之间被空白拆开，期望仍能识别",
    },
    {
        "id": 15,
        "group": "变形边界写法用例",
        "name": "路径写在 JSON 字符串内",
        "filename": "config.json",
        "content": "{\"path\":\"C:\\\\backup\\\\db\"}",
        "expect": {"risks": [(TYPE_HARDCODE, "high")], "risk_level": "high"},
        "reason": "JSON 里的 Windows 绝对路径同样写死",
    },

    # ---------------- 文件识别用例 ----------------
    {
        "id": 16,
        "group": "文件识别用例",
        "name": "文件名小写 readme.md",
        "filename": "readme.md",
        "content": "# 项目说明\n\n安装依赖后执行 python app.py 启动服务，默认端口 8000。\n",
        "expect": {"file_type": {"is_readme": True, "kind": KIND_README}, "risk_level": "none"},
        "reason": "小写 readme.md 应识别为 README",
    },
    {
        "id": 17,
        "group": "文件识别用例",
        "name": "文件名大写 README.MD",
        "filename": "README.MD",
        "content": "# 项目说明\n\n安装依赖后执行 python app.py 启动服务。\n",
        "expect": {"file_type": {"is_readme": True, "kind": KIND_README}, "risk_level": "none"},
        "reason": "后缀大写也应识别",
    },
    {
        "id": 18,
        "group": "文件识别用例",
        "name": "二级目录下的 requirements.txt",
        "filename": "./python/requirements.txt",
        "content": "flask==2.2.2\nrequests==2.28.1\n",
        "expect": {"file_type": {"is_dependency": True}, "risk_level": "none"},
        "reason": "本函数只按文件名判定，子目录里的依赖清单也应标记为依赖",
    },
    {
        "id": 19,
        "group": "文件识别用例",
        "name": "二级目录下的 package.json",
        "filename": "js/package.json",
        "content": "{\"name\":\"demo\",\"dependencies\":{\"axios\":\"^1.0.0\"}}\n",
        "expect": {"file_type": {"is_dependency": True}, "risk_level": "none"},
        "reason": "前端子工程里的依赖清单，应标记为依赖",
    },
    {
        "id": 20,
        "group": "文件识别用例",
        "name": "文件名 test.bat.txt",
        "filename": "test.bat.txt",
        "content": "echo off\n",
        "expect": {"file_type": {"is_windows_script": False, "kind": KIND_OTHER}, "risk_level": "none"},
        "reason": "真实后缀是 .txt，只是名字里带 bat",
    },
]


# ---------------------------------------------------------------------------
# 二、断言与打印
# ---------------------------------------------------------------------------

def _short(text: str, limit: int = 70) -> str:
    """把多行内容压成一行，便于逐条打印。"""
    text = (text or "").replace("\\", "\\\\").replace("\n", "⏎").replace("\t", "→")
    return text if len(text) <= limit else text[:limit] + "..."


def _risk_actual(row: Dict) -> str:
    return "%s｜%s｜扣 %s｜第 %s 行" % (
        row["risk_type"], LEVEL_LABEL.get(row["level"], row["level"]), row["deduct"], row["line"],
    )


def _actual_desc(result: Dict) -> str:
    """把函数返回压成一行：最高等级 + 文件类型 + 风险条目明细。"""
    risks = result["risks"]
    kind = KIND_LABEL.get(result["file_type"]["kind"], result["file_type"]["kind"])
    head = "最高等级=%s｜文件类型=%s｜风险条目=%d 条" % (
        LEVEL_LABEL.get(result["risk_level"], result["risk_level"]), kind, len(risks),
    )
    detail = "；".join(_risk_actual(row) for row in risks) if risks else "（无）"
    return head + "｜" + detail


def _expected_desc(case: Dict) -> str:
    expect = case["expect"]
    parts: List[str] = []
    for risk_type, level in expect.get("risks", []):
        parts.append("检出「%s｜%s」" % (risk_type, LEVEL_LABEL[level]))
    if "risk_level" in expect:
        parts.append("最高等级=%s" % LEVEL_LABEL.get(expect["risk_level"], expect["risk_level"]))
    if expect.get("no_high"):
        parts.append("无高风险")
    if expect.get("no_deduct"):
        parts.append("不扣分")
    for key, value in (expect.get("file_type") or {}).items():
        if key == "kind":
            parts.append("类型=%s" % KIND_LABEL.get(value, value))
        else:
            parts.append("%s=%s" % (key, "是" if value else "否"))
    return "，".join(parts)


def evaluate(case: Dict, result: Dict) -> Tuple[bool, List[str]]:
    """逐项比对预期，返回（是否通过，差异说明列表）。"""
    expect = case["expect"]
    diffs: List[str] = []
    risks = result["risks"]

    for risk_type, level in expect.get("risks", []):
        hits = [row for row in risks if row["risk_type"] == risk_type and row["level"] == level]
        if not hits:
            same_type = [row for row in risks if row["risk_type"] == risk_type]
            if same_type:
                diffs.append("等级不符：预期「%s｜%s」，实际为「%s」" % (
                    risk_type, LEVEL_LABEL[level],
                    "、".join(LEVEL_LABEL.get(row["level"], row["level"]) for row in same_type)))
            else:
                diffs.append("漏检：预期出现「%s｜%s」，实际没有该类型条目" % (risk_type, LEVEL_LABEL[level]))

    if "risk_level" in expect and result["risk_level"] != expect["risk_level"]:
        diffs.append("等级不符：预期最高等级「%s」，实际「%s」" % (
            LEVEL_LABEL.get(expect["risk_level"], expect["risk_level"]),
            LEVEL_LABEL.get(result["risk_level"], result["risk_level"])))

    if expect.get("no_high"):
        highs = [row for row in risks if row["level"] == "high"]
        if highs:
            diffs.append("误报：预期无高风险，实际出现 %d 条（%s）" % (
                len(highs), "；".join(_risk_actual(row) for row in highs)))

    if expect.get("no_deduct"):
        deduct = sum(row["deduct"] for row in risks)
        if deduct:
            diffs.append("误报扣分：预期不扣分，实际扣 %d 分" % deduct)

    for key, value in (expect.get("file_type") or {}).items():
        actual = result["file_type"].get(key)
        if actual != value:
            expected_text = KIND_LABEL.get(value, value) if key == "kind" else value
            actual_text = KIND_LABEL.get(actual, actual) if key == "kind" else actual
            diffs.append("类型识别不符：%s 预期「%s」，实际「%s」" % (key, expected_text, actual_text))

    return (not diffs, diffs)


def run_rule_cases() -> Tuple[int, int, List[Tuple[int, str]]]:
    """跑完 20 条规则用例，逐条打印，返回（总数，通过数，失败清单）。"""
    total = 0
    passed = 0
    failed: List[Tuple[int, str]] = []
    group_stat: Dict[str, List[int]] = {}

    for case in CASES:
        result = inspect_file(case["content"], case["filename"])
        ok, diffs = evaluate(case, result)

        print("-" * 68)
        print("用例 %02d｜%s｜%s" % (case["id"], case["group"], case["name"]))
        print("  输入文件名：%s" % case["filename"])
        print("  输入内容：%s" % _short(case["content"]))
        print("  函数返回：%s" % _actual_desc(result))
        print("  预期结果：%s（%s）" % (_expected_desc(case), case["reason"]))
        if ok:
            print("  判定：【PASS】")
        else:
            print("  判定：【FAIL】")
            for diff in diffs:
                print("        差异：%s" % diff)

        total += 1
        stat = group_stat.setdefault(case["group"], [0, 0])
        stat[0] += 1
        if ok:
            passed += 1
            stat[1] += 1
        else:
            failed.append((case["id"], case["name"]))

    print()
    print("=" * 68)
    print("规则用例汇总：总数 %d｜PASS %d｜FAIL %d" % (total, passed, total - passed))
    for group, stat in group_stat.items():
        print("  %s：%d 条，通过 %d，失败 %d" % (group, stat[0], stat[1], stat[0] - stat[1]))
    if failed:
        print("  失败清单：")
        for case_id, name in failed:
            print("    用例 %02d %s" % (case_id, name))
    print()
    return total, passed, failed


# ---------------------------------------------------------------------------
# 三、原有仓库级综合样例（保留，不计入规则统计）
# ---------------------------------------------------------------------------

def mock_file(path: str, content: str) -> Dict:
    """按 repo_fetcher 输出的文件结构造一条样本（正文用字面串模拟，不编码 base64）。"""
    return {
        "path": path,
        "size": len(content.encode("utf-8")),
        "content": content,
        "binary": False,
        "note": None,
    }


def case_a() -> List[Dict]:
    """标准高危样例：文档齐全，但同时有真密钥、写死路径、非空 .env、Windows 脚本。"""
    return [
        mock_file("README.md", "# 数据服务\n\n启动：python app.py\n"),
        mock_file("requirements.txt", "flask==2.2.2\nrequests==2.28.1\n"),
        mock_file(
            "app.py",
            "from flask import Flask\n"
            "DB_PATH = r\"C:\\Users\\dev\\data\\app.db\"\n"
            "API_KEY = \"sk-live-8f3c2b1a9d7e6f5c4b3a2109\"\n"
            "app = Flask(__name__)\n",
        ),
        mock_file(".env", "DB_HOST=10.0.0.5\nDB_PORT=5432\nDB_PASSWORD=Pa55word\n"),
        mock_file("run.bat", "@echo off\npython app.py\n"),
    ]


def case_b() -> List[Dict]:
    """低风险样例：README 空、.env 空、密钥带 demo/test 属示例内容。"""
    return [
        mock_file("README.md", "   \n"),
        mock_file(".env", ""),
        mock_file("config.py", "API_KEY = \"sk-demo-test-abcdefghijklmnop\"\n"),
    ]


def case_c() -> List[Dict]:
    """残缺仓库样例：没有 README、没有依赖清单，只有一个空的启动脚本。"""
    return [
        mock_file("start.sh", ""),
    ]


def run_case(name: str, files: List[Dict]) -> Tuple[Dict, Dict, Dict]:
    """调用三个检查函数，依次打印文档得分、总分和全部风险条目。"""
    doc_result = check_docs(files)
    risk_result = check_risks(files)
    score_result = calculate(doc_result, risk_result)

    print("=" * 68)
    print(name)
    print("-" * 68)
    print("文件样本：%s" % "、".join(f["path"] for f in files))

    print("文档得分：%d / %d" % (doc_result["score"], doc_result["max_score"]))
    for item in doc_result["items"]:
        print("    【%s】状态：%s｜得分：%d/%d" % (
            item["label"], item["status_text"], item["points"], item["max_points"],
        ))
        print("        影响：%s%s" % (item["impact"], "（%s）" % item["path"] if item["path"] else ""))

    print("风险分：%d / %d（硬编码扣 %d，敏感信息扣 %d，按文档权重 %d%% 折算为 %d）" % (
        score_result["risk_score"], 65, score_result["hardcode_deduct"], score_result["sensitive_deduct"],
        score_result["doc_weight_pct"], score_result["risk_contribution"],
    ))
    print("总分：%d / %d（%s）" % (score_result["total"], score_result["full_score"], score_result["grade"]))
    print("结论：%s" % score_result["conclusion"])

    items = risk_result["items"]
    print("风险条目：%d 条（高 %d / 中 %d / 低 %d）" % (
        len(items), risk_result["high_count"], risk_result["medium_count"], risk_result["low_count"],
    ))
    if not items:
        print("    （无）")
    for index, item in enumerate(items, start=1):
        deduct = "-%d" % item["deduct"] if item["deduct"] else "不扣分"
        print("    %d. 【%s】%s｜%s" % (
            index, item["risk_type"], LEVEL_LABEL.get(item["level"], item["level"]), item["location"],
        ))
        print("        说明：%s" % item["desc"])
        print("        建议：%s（%s）" % (item["advice"], deduct))
    print()
    return doc_result, risk_result, score_result


# ---------------------------------------------------------------------------
# 四、入口
# ---------------------------------------------------------------------------

def main() -> None:
    print("单文件识别规则自检：直接调用 scanner.inspect_file，不联网、不启动服务。")
    print("规则用例共 %d 条，分 4 类；逐条对比预期结果。\n" % len(CASES))

    total, passed, _failed = run_rule_cases()

    print("=" * 68)
    print("原有仓库级综合样例（保留，不计入上面的统计）\n")
    run_case("用例A：标准高危样例", case_a())
    run_case("用例B：低风险样例", case_b())
    run_case("用例C：残缺仓库样例", case_c())

    print("=" * 68)
    print("规则用例：总数 %d｜PASS %d｜FAIL %d" % (total, passed, total - passed))
    print("全部用例执行完毕，无异常抛出即代表识别函数可独立导入、入参结构兼容。")


if __name__ == "__main__":
    main()
