"""总分计算：文档分作为基础权重，风险分按文档完整度折算，满分 100，最低 0 分。

公式：
    风险分 = 65 - 硬编码扣分(≤25) - 敏感扣分(≤40)
    文档权重 = 文档分 / 35
    总分 = 文档分 + 风险分 × 文档权重   （四舍五入后封顶 0~100）

这样文档越不完整，风险部分被折算得越低，空仓库（文档 0 分）总分直接掉到 0，
不会再出现「没文档的仓库反而比有文档、少量风险的仓库分数高」。
文档齐全时权重为 1，公式退化为原来的「文档分 + 风险分」，历史表现不变。
"""

from typing import Dict

FULL_SCORE = 100
RISK_BASE_SCORE = 65  # 100 - 文档满分 35，即风险项无扣分时的得分


def calculate(doc_result: Dict, risk_result: Dict) -> Dict:
    """合并文档分与风险分，返回总分、等级与扣分明细。"""
    doc_score = int(doc_result.get("score", 0))
    doc_full = int(doc_result.get("max_score", 35)) or 35

    hardcode_deduct = min(
        int(risk_result.get("hardcode_deduct", 0)),
        int(risk_result.get("hardcode_cap", 25)),
    )
    sensitive_deduct = min(
        int(risk_result.get("sensitive_deduct", 0)),
        int(risk_result.get("sensitive_cap", 40)),
    )

    risk_score = max(0, RISK_BASE_SCORE - hardcode_deduct - sensitive_deduct)
    # 文档分作为基础权重，文档分过低时同步压低风险部分的得分
    doc_ratio = max(0.0, min(1.0, doc_score / float(doc_full)))
    risk_contribution = int(round(risk_score * doc_ratio))
    total = max(0, min(FULL_SCORE, doc_score + risk_contribution))

    return {
        "total": total,
        "full_score": FULL_SCORE,
        "doc_score": doc_score,
        "doc_full": doc_full,
        "doc_ratio": doc_ratio,
        "doc_weight_pct": int(round(doc_ratio * 100)),
        "risk_score": risk_score,
        "risk_contribution": risk_contribution,
        "hardcode_deduct": hardcode_deduct,
        "sensitive_deduct": sensitive_deduct,
        "total_deduct": hardcode_deduct + sensitive_deduct + (doc_full - doc_score),
        "grade": _grade(total),
        "conclusion": _conclusion(total, doc_score, doc_full),
    }


def _grade(total: int) -> str:
    if total >= 85:
        return "优秀"
    if total >= 70:
        return "良好"
    if total >= 55:
        return "一般"
    if total >= 35:
        return "较差"
    return "高风险"


def _conclusion(total: int, doc_score: int, doc_full: int) -> str:
    """给一句可直接展示的接入结论，文档残缺时优先提示文档问题。"""
    if doc_score == 0:
        return "文档完全缺失，别人拿到代码无从下手，总分按文档权重折算后接近 0，不建议直接接入。"
    if total >= 85:
        return "仓库文档齐全、未发现明显风险，可直接进入接入流程。"
    if total >= 70:
        return "具备基本接入条件，建议先修复清单中的中高风险项。"
    if total >= 55:
        return "接入前需要补齐文档并清理硬编码路径与敏感信息。"
    if total >= 35:
        return "风险较多或文档不全，建议要求仓库负责人整改后再接入。"
    return "文档严重不足，接入成本很高，不建议直接接入。"
