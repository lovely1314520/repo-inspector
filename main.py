"""FastAPI 入口：路由、模板渲染与异常兜底。

服务端渲染（Jinja2），不拆分前后端；扫描逻辑都在 scanner/ 中。
流程：填仓库地址 → 选鉴权方式（匿名 / PAT）→ 扫描。分支由仓库 default_branch 决定，不由用户选择。
"""

import inspect
import json
import logging
from pathlib import Path
from typing import Dict

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates

from ai_advisor import advise, list_models, providers_meta
from scanner import RepoFetchError, RepoFetcher, calculate, check_docs, check_risks

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Starlette 新旧版本 TemplateResponse 签名不同：旧版为 (name, context)，新版为 (request, name, context)
_TEMPLATE_ACCEPTS_REQUEST = "request" in inspect.signature(templates.TemplateResponse).parameters

app = FastAPI(title="Git仓库接入体检工具", docs_url=None, redoc_url=None)
logger = logging.getLogger("repo-inspector")
fetcher = RepoFetcher()  # 进程内单例（走 .env / 系统环境变量），内存缓存在 repo_fetcher 中维护

AUTH_ANONYMOUS = "anonymous"
AUTH_PAT = "pat"


def _build_fetcher(auth_mode: str, pat: str) -> RepoFetcher:
    """按页面选择的鉴权方式构造拉取器。

    - anonymous：强制不带 Authorization，即使 .env 里配了 GITHUB_PAT 也不使用
    - pat：使用页面填写的令牌
    - 空模式（旧表单没带该字段）：沿用单例，保持原有 .env / 环境变量行为
    """
    mode = (auth_mode or "").strip().lower()
    token = (pat or "").strip()
    if mode == AUTH_PAT:
        if not token:
            raise RepoFetchError("已选择PAT访问，请先填写个人访问令牌", "bad_url")
        return RepoFetcher(token=token, use_env=False)
    if mode == AUTH_ANONYMOUS:
        return RepoFetcher(token=None, use_env=False)
    return fetcher


@app.get("/")
def index(request: Request):
    """首页：仓库地址 + 鉴权方式，分支由仓库默认分支决定。"""
    return _render(request, {"auth_mode": AUTH_ANONYMOUS})


@app.post("/scan")
def scan(
    request: Request,
    repo_url: str = Form(""),
    auth_mode: str = Form(AUTH_ANONYMOUS),
    pat: str = Form(""),
):
    """读取仓库默认分支 → 递归拉取 → 文档检查 → 风险检查 → 计分（超上限则不出分）。"""
    repo_url = (repo_url or "").strip()

    try:
        client = _build_fetcher(auth_mode, pat)
        info, default_branch = client.fetch_default_branch(repo_url)
        snapshot = client.fetch_snapshot(repo_url, default_branch)
    except RepoFetchError as exc:
        return _render(request, {"repo_url": repo_url, "auth_mode": auth_mode, "error": exc.message})
    except Exception as exc:  # 兜底，避免把堆栈抛到页面上
        logger.exception("拉取仓库失败：%s", exc)
        return _render(request, {"repo_url": repo_url, "auth_mode": auth_mode,
                                 "error": "扫描过程中出现未知错误，请稍后重试。"})

    risk_result = check_risks(snapshot["files"])

    base = {
        "repo": info.get("full_name") or snapshot["repo"],
        "branch": default_branch or snapshot["ref"] or "",
        "commit_short": snapshot["commit_short"],
        "file_count": snapshot["file_count"],
        "from_cache": snapshot["from_cache"],
        "risk_items": risk_result["items"],
        "high_count": risk_result["high_count"],
        "medium_count": risk_result["medium_count"],
        "low_count": risk_result["low_count"],
    }

    # 触发扫描上限：停在这里，不出总分，只给已读部分的参考风险信息
    if snapshot["limit_hit"]:
        result = dict(base)
        result.update({
            "limited": True,
            "limit_message": snapshot["limit_message"],
            "limit_reason": snapshot["limit_reason"],
        })
        result["ai_context"] = _build_ai_context(result)
        return _render(request, {"repo_url": repo_url, "auth_mode": auth_mode, "result": result})

    doc_result = check_docs(snapshot["files"])
    score_result = calculate(doc_result, risk_result)

    result = dict(base)
    result.update({
        "limited": False,
        "total_score": score_result["total"],
        "grade": score_result["grade"],
        "conclusion": score_result["conclusion"],
        "doc_score": score_result["doc_score"],
        "doc_full": score_result["doc_full"],
        "doc_weight_pct": score_result["doc_weight_pct"],
        "risk_score": score_result["risk_score"],
        "risk_contribution": score_result["risk_contribution"],
        "doc_items": doc_result["items"],
        "hardcode_deduct": score_result["hardcode_deduct"],
        "sensitive_deduct": score_result["sensitive_deduct"],
    })
    result["ai_context"] = _build_ai_context(result)
    return _render(request, {"repo_url": repo_url, "auth_mode": auth_mode, "result": result})


def _build_ai_context(result: Dict) -> str:
    """把本次扫描结果压成一份给 AI 看的摘要（不含任何密钥），随页面嵌入 hidden 字段。"""
    payload = {
        "repo": result.get("repo"),
        "branch": result.get("branch"),
        "commit": result.get("commit_short"),
        "file_count": result.get("file_count"),
        "limited": result.get("limited", False),
        "limit_message": result.get("limit_message") or "",
        "total": result.get("total_score"),
        "doc_score": result.get("doc_score"),
        "risk_score": result.get("risk_score"),
        "grade": result.get("grade"),
        "doc_items": [
            {
                "label": item.get("label"),
                "status": item.get("status_text"),
                "path": item.get("path"),
                "impact": item.get("impact"),
            }
            for item in (result.get("doc_items") or [])
        ],
        "risk_items": [
            {
                "type": item.get("risk_type"),
                "level": item.get("level"),
                "file": item.get("location"),
                "desc": item.get("desc"),
                "advice": item.get("advice"),
                "deduct": item.get("deduct"),
            }
            for item in (result.get("risk_items") or [])[:30]
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


@app.post("/models")
def models_endpoint(
    vendor: str = Form(""),
    api_key: str = Form(""),
):
    """用页面传入的密钥实时拉取该厂商可用模型，不缓存、不落盘。"""
    try:
        return JSONResponse(list_models(vendor, api_key))
    except Exception:
        logger.exception("拉取模型列表失败")
        return JSONResponse({"status": "error", "text": "拉取模型列表时出错，详情见服务端日志。"})


@app.post("/advise")
def advise_endpoint(
    vendor: str = Form(""),
    model: str = Form(""),
    api_key: str = Form(""),
    context: str = Form(""),
):
    """按次调用所选厂商与模型生成建议。

    密钥只存在于本次请求的 Form 里，用完即弃；不写日志、不写文件、不进缓存。
    每次请求都真实访问厂商接口，不读任何本地模板，也不复用上一轮结果。
    """
    try:
        data = json.loads(context) if context else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}

    # 没有体检报告就不发起 AI 请求，直接回固定提示
    if not data:
        return JSONResponse({"status": "error", "text": "缺少体检报告数据，请先扫描仓库"})

    try:
        res = advise(data, vendor, model, api_key)
    except Exception:
        # 只记录异常，绝不把密钥写进日志
        logger.exception("生成AI建议失败")
        return JSONResponse({"status": "error", "text": "调用模型接口时出错，详情见服务端日志。"})
    return JSONResponse(res)


@app.get("/health")
def health():
    """轻量健康检查，便于部署时探活。"""
    return {"status": "ok"}


@app.exception_handler(Exception)
async def global_error_handler(request: Request, exc: Exception):
    """全局兜底：任何未捕获异常都返回结构化错误，不暴露内部堆栈。"""
    logger.exception("未捕获异常：%s", exc)
    return JSONResponse(status_code=500, content={"detail": "服务内部错误，请稍后重试。"})


def _render(request: Request, extra: Dict):
    """统一渲染入口：合并上下文后交给模板，兼容新旧 Starlette 签名。"""
    context = {
        "request": request,
        "result": None,
        "error": None,
        "repo_url": "",
        "auth_mode": AUTH_ANONYMOUS,
        "providers": providers_meta(),
    }
    context.update(extra)
    if _TEMPLATE_ACCEPTS_REQUEST:
        return templates.TemplateResponse(request=request, name="index.html", context=context)
    return templates.TemplateResponse(name="index.html", context=context)


# 兼容直接 python main.py 启动的开发方式
if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8005, reload=False)
