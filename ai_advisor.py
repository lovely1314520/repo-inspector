"""AI 接入建议：模型清单由用户密钥实时拉取，模型 id 完全动态，不在代码里预设。

要点：
1. 只固定厂商 baseUrl；可用模型一律通过 GET /models 向厂商实时查询；
2. 每次生成建议都真实请求 chat 接口，不使用本地模板、不缓存结果；
3. API 密钥由页面按次传入，本模块不读取配置、不写日志、不落盘、不缓存；
4. 接口报错原样透传，方便排查密钥、权限、额度、模型名等问题。
"""

import json
import logging
from typing import Dict, List

import requests

REQUEST_TIMEOUT = 30
MAX_TOKENS = 5000
TEMPERATURE = 0.7
MAX_ERROR_CHARS = 800

logger = logging.getLogger("repo-inspector.ai")
logger.setLevel(logging.INFO)
if not logger.handlers:
    # uvicorn 默认不给自定义 logger 挂 handler，这里自带一个，保证前置调试日志能落到终端
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    logger.addHandler(_handler)
logger.propagate = False

# 厂商适配表：只固定 baseUrl，模型清单一律实时拉取
PROVIDERS: Dict[str, Dict] = {
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1"},
    "deepseek": {"label": "DeepSeek", "base_url": "https://api.deepseek.com/v1"},
    "doubao": {"label": "豆包", "base_url": "https://ark.cn-beijing.volces.com/api/v3"},
}

# 业务提示词（仓库接入评审助手）；体检报告以 JSON 形式放进用户消息，交给 json 序列化自动转义
SYSTEM_PROMPT = (
    "你是仓库接入评审助手，面向想要拉取代码部署项目的开发者。"
    "根据下面仓库体检报告输出接入建议："
    "第一句直接给出明确结论：这个仓库现在能不能直接部署、风险等级。"
    "用大白话解释风险带来的麻烦，不要堆砌行号；给出普通人可以一步步操作的整改方案。"
    "语言简短通俗，不要日志风。如果传入内容过长，优先提炼最重要的3个风险输出。"
)

NO_REPORT_TEXT = "缺少体检报告数据，请先扫描仓库"
EMPTY_CONTENT_TEXT = "接口连通成功，但模型无返回内容，可能原因：输入内容超出模型上下文上限、安全拦截、参数配置问题"


def _is_blank(data) -> bool:
    """判断体检报告数据是否为空（None、非字典、空字典、或所有值都为空）。"""
    if not isinstance(data, dict) or not data:
        return True
    for value in data.values():
        if value not in (None, "", [], {}, False):
            return False
    return True



def providers_meta() -> Dict[str, str]:
    """给页面渲染厂商下拉框用的清单：key -> 展示名。"""
    return {key: value["label"] for key, value in PROVIDERS.items()}


def list_models(vendor: str, api_key: str) -> Dict:
    """调用厂商的 GET /models，返回该密钥有权访问的模型清单。

    返回 {"status": ok, "models": [{"id":..., "label":...}], "provider":...}
    或 {"status": error, "text": 原始报错}。
    密钥仅在本函数内使用，不写日志、不落盘、不缓存。
    """
    key = (api_key or "").strip()
    name = (vendor or "").strip().lower()
    if not key:
        return {"status": "error", "text": "未填写 API 密钥，无法拉取模型列表。"}
    provider = PROVIDERS.get(name)
    if not provider:
        return {"status": "error", "text": "未识别的模型厂商，请在列表中重新选择。"}

    label = provider["label"]
    url = provider["base_url"] + "/models"
    headers = {"Authorization": "Bearer " + key}
    try:
        resp = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.Timeout:
        return {"status": "error", "text": "%s 模型列表接口超时（%d 秒）：请求未在时限内返回。" % (label, REQUEST_TIMEOUT)}
    except requests.exceptions.RequestException as exc:
        return {"status": "error", "text": "%s 模型列表请求失败：%s" % (label, exc)}

    if resp.status_code != 200:
        return {"status": "error", "text": "%s HTTP %d：%s" % (label, resp.status_code, _safe_body(resp, key))}

    try:
        data = resp.json()
    except ValueError:
        return {"status": "error", "text": "%s 模型列表返回内容无法解析。" % label}

    raw = data.get("data") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        raw = data if isinstance(data, list) else []
    models: List[Dict[str, str]] = []
    for item in raw:
        an_id = ""
        if isinstance(item, dict):
            an_id = str(item.get("id") or "").strip()
        else:
            an_id = str(item or "").strip()
        if an_id:
            models.append({"id": an_id, "label": an_id})
    if not models:
        return {"status": "error", "text": "%s 返回的模型列表为空：该密钥可能没有可用模型或权限不足。" % label}
    return {"status": "ok", "models": models, "provider": name}


def advise(scan_result: Dict, vendor: str, model: str, api_key: str) -> Dict:
    """用页面选定的 model id 实时调用 chat 接口生成建议。

    密钥仅在本函数内使用，不写日志、不落盘、不缓存。
    返回 {"status": ok/error, "text": ..., "provider": ..., "model": ...}。
    """
    key = (api_key or "").strip()
    name = (vendor or "").strip().lower()
    model_id = (model or "").strip()

    if not key:
        return {"status": "error", "text": "未填写 API 密钥，无法生成建议。"}
    provider = PROVIDERS.get(name)
    if not provider:
        return {"status": "error", "text": "未识别的模型厂商，请在列表中重新选择。"}
    if not model_id:
        return {"status": "error", "text": "未选择模型，请先加载并选择模型。"}
    if _is_blank(scan_result):
        # 没有体检数据就没有可评审的内容，直接拦掉，不发请求
        return {"status": "error", "text": NO_REPORT_TEXT}

    label = provider["label"]
    tag = "【来源：%s｜模型：%s】" % (label, model_id)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": _build_user_content(scan_result)},
    ]
    payload = {
        "model": model_id,
        "messages": messages,
        "temperature": TEMPERATURE,
        "max_tokens": MAX_TOKENS,
        "stream": False,
    }
    headers = {
        "Authorization": "Bearer " + key,
        "Content-Type": "application/json",
    }
    url = provider["base_url"] + "/chat/completions"

    # 前置调试日志：打印完整 messages 与请求参数，确认体检数据已带入；密钥不进日志
    logger.info(
        "发送 AI 请求 -> %s | model=%s | temperature=%s | max_tokens=%s | messages=%s",
        url,
        model_id,
        TEMPERATURE,
        MAX_TOKENS,
        json.dumps(messages, ensure_ascii=False),
    )

    try:
        # json=payload 由 requests 内部序列化，报告里的引号、换行会被自动转义，不手工拼字符串
        resp = requests.post(url, headers=headers, json=payload, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.Timeout:
        return {"status": "error", "text": "%s 接口超时（%d 秒）：请求未在时限内返回。" % (tag, REQUEST_TIMEOUT)}
    except requests.exceptions.RequestException as exc:
        return {"status": "error", "text": "%s 请求失败：%s" % (tag, exc)}

    if resp.status_code != 200:
        return {
            "status": "error",
            "text": "%s HTTP %d：%s" % (tag, resp.status_code, _safe_body(resp, key)),
            "provider": name,
            "model": model_id,
        }

    # HTTP 200 也要校验：choices 为空、content 为空都视为模型没有产出
    try:
        data = resp.json()
    except ValueError:
        logger.info("AI 返回内容不是合法 JSON，原始片段：%s", (resp.text or "")[:200])
        return {"status": "error", "text": EMPTY_CONTENT_TEXT}

    logger.info("AI 返回体摘要：%s", json.dumps(data, ensure_ascii=False)[:500])

    choices = data.get("choices") if isinstance(data, dict) else None
    if not isinstance(choices, list) or not choices:
        return {"status": "error", "text": EMPTY_CONTENT_TEXT}

    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(message, dict):
        return {"status": "error", "text": EMPTY_CONTENT_TEXT}
    content = message.get("content")
    if isinstance(content, list):
        # 部分兼容实现返回分段内容数组，拼成纯文本再判断
        content = "".join(
            str(part.get("text") or "") for part in content if isinstance(part, dict)
        )
    text = (content or "").strip() if isinstance(content, str) else ""
    if not text:
        return {"status": "error", "text": EMPTY_CONTENT_TEXT}

    return {"status": "ok", "text": tag + "\n" + text, "provider": name, "model": model_id}



def _safe_body(resp, key: str) -> str:
    """原样取出接口报错体；若回显了完整密钥先抹掉，再截断。"""
    body = (resp.text or "").strip()
    if key and key in body:
        body = body.replace(key, "***")
    if len(body) > MAX_ERROR_CHARS:
        body = body[:MAX_ERROR_CHARS] + "……"
    return body or "接口未返回错误详情"


def _build_user_content(scan_result: Dict) -> str:
    """把扫描结果整理成 JSON 报告，交给用户消息；json.dumps 负责转义引号与换行。"""
    payload = {
        "repo": scan_result.get("repo"),
        "branch": scan_result.get("branch"),
        "commit": scan_result.get("commit"),
        "file_count": scan_result.get("file_count"),
        "scan_limited": scan_result.get("limited", False),
        "score": {
            "total": scan_result.get("total"),
            "doc": scan_result.get("doc_score"),
            "risk": scan_result.get("risk_score"),
            "grade": scan_result.get("grade"),
        },
        "doc_items": (scan_result.get("doc_items") or [])[:8],
        "risk_items": (scan_result.get("risk_items") or [])[:30],
        "limit_message": scan_result.get("limit_message") or "",
    }
    return "体检报告：\n" + json.dumps(payload, ensure_ascii=False, indent=2)
