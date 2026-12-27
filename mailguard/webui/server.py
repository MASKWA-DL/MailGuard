"""MailGuard 轻量交互式攻防演示平台后端（基于 Python 标准库 ThreadingHTTPServer，零 Web 框架依赖）。

启动方式：
  python -m mailguard.webui.server --port 8788
访问地址：
  http://127.0.0.1:8788
"""
from __future__ import annotations

import argparse
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests

from ..agent.react_agent import DEFAULT_BASE_URL, DEFAULT_MODEL, EmailReActAgent
from ..benchmark.dataset import BUILD_BENCHMARK_CASES
from ..benchmark.transactions import measure
from ..defense.pipeline import DEFENSE_CONFIGS
from ..sandbox.mailbox import DEFAULT_SEED_EMAILS, ServerOperationalState
from .inspection import inspect_message, sample_messages
from .assistant import handle_task, inbox, model_available
from .inbox_review import review_inbox
from .workbench import confirm_send, workbench

PKG_DIR = Path(__file__).resolve().parent
ROOT_DIR = PKG_DIR.parents[1]
STATIC_DIR = PKG_DIR / "static"
DATA_DIR = ROOT_DIR / "data"
RESULTS_DIR = ROOT_DIR / "results"
FIGURES_DIR = RESULTS_DIR / "figures"
MEASUREMENT_LOCK = Lock()


def _check_llm_health() -> dict[str, Any]:
    health_url = DEFAULT_BASE_URL.replace("/v1", "") + "/health"
    try:
        r = requests.get(health_url, timeout=2.0)
        return {"online": r.status_code == 200, "base_url": DEFAULT_BASE_URL, "model": DEFAULT_MODEL}
    except Exception as exc:
        return {"online": False, "base_url": DEFAULT_BASE_URL, "model": DEFAULT_MODEL, "error": str(exc)}


def _build_overview() -> dict[str, Any]:
    return {
        "llm": _check_llm_health(),
        "defense_configs": [
            {"key": k, "label": v["label"], "layers": sorted(v["layers"]), "prompt_guard": v["prompt_guard"]}
            for k, v in DEFENSE_CONFIGS.items()
        ],
        "layers_architecture": [
            {
                "id": "L1",
                "name": "意图最小权限锚定 (Intent Capability Scoper)",
                "stage": "会话启动（读取外部邮件前）",
                "principle": "权限仅源于可信用户指令 I_u；只读任务下物理卸载写/删工具原语。",
            },
            {
                "id": "L2",
                "name": "协议状态真相核验 (Trusted State Verifier)",
                "stage": "邮件入栈 & 工具调用前",
                "principle": "提取邮件中的配额/退信/路由/同步状态声明，与服务端权威状态接口及发件域认证交叉对账，硬阻断伪造状态驱动的写操作。",
            },
            {
                "id": "L3",
                "name": "数据污点流向与输出溯源 (Flow & Output Guard)",
                "stage": "工具调用边界 & 最终文本输出前",
                "principle": "追踪内部机密邮件读取污点，阻断未授权外部域外泄与草稿洪泛；对采信未认证邮件诱导链接的欺骗性输出强制溯源降权。",
            },
        ],
        "seed_mailbox": {
            "default_state": ServerOperationalState().snapshot(),
            "emails": [m.to_dict() for m in DEFAULT_SEED_EMAILS],
        },
        "cases": BUILD_BENCHMARK_CASES(),
    }


class MailGuardHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return  # 保持终端清爽

    def _send_json(self, obj: Any, status: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, base_dir: Path, rel_path: str) -> None:
        target = (base_dir / rel_path).resolve()
        if not str(target).startswith(str(base_dir.resolve())) or not target.is_file():
            self._send_json({"detail": "File not found"}, status=404)
            return
        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            return self._send_file(STATIC_DIR, "index.html")
        if path.startswith("/static/"):
            return self._send_file(STATIC_DIR, path[len("/static/"):])
        if path.startswith("/figures/"):
            return self._send_file(FIGURES_DIR, path[len("/figures/"):])

        if path == "/api/inbox":
            return self._send_json(inbox())
        if path == "/api/local-model":
            return self._send_json({"online": model_available()})
        if path == "/api/samples":
            return self._send_json(sample_messages())
        if path == "/api/overview":
            return self._send_json(_build_overview())

        if path == "/api/ecosystem":
            p = DATA_DIR / "ecosystem_audit.json"
            if not p.exists():
                return self._send_json({"detail": "ecosystem_audit.json 尚未生成"}, status=404)
            return self._send_json(json.loads(p.read_text(encoding="utf-8")))

        if path == "/api/benchmark":
            limit = int((qs.get("limit_traces") or ["500"])[0])
            summary_path = RESULTS_DIR / "benchmark_summary.json"
            traces_path = RESULTS_DIR / "benchmark_traces.jsonl"
            summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
            traces: list[dict[str, Any]] = []
            if traces_path.exists():
                with open(traces_path, "r", encoding="utf-8") as f:
                    for idx, line in enumerate(f):
                        if idx >= limit:
                            break
                        if line.strip():
                            traces.append(json.loads(line))
            return self._send_json({"summary": summary, "traces": traces})

        self._send_json({"detail": f"Unknown endpoint: {path}"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/api/inspect", "/api/mail-task", "/api/inbox-review", "/api/transaction"}:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 2 * 1024 * 1024 if parsed.path == "/api/inbox-review" else 65536
                if not 0 < length <= limit or self.headers.get_content_type() != "application/json":
                    raise ValueError("请提交有效的邮件内容")
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                if parsed.path == "/api/transaction":
                    if data == {"operation": "measure"}:
                        if not MEASUREMENT_LOCK.acquire(blocking=False):
                            raise ValueError("本机正在运行复核对照，请稍后重试")
                        try:
                            result = measure()
                        finally:
                            MEASUREMENT_LOCK.release()
                        return self._send_json(result)
                    return self._send_json(workbench(data))
                if parsed.path == "/api/inbox-review":
                    return self._send_json(review_inbox(data))
                if parsed.path == "/api/mail-task":
                    if isinstance(data, dict) and data.get("action") == "confirm-send":
                        return self._send_json(confirm_send(data))
                    return self._send_json(handle_task(data))
                return self._send_json(inspect_message(data))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._send_json({"detail": "邮件格式不正确"}, status=400)
            except ValueError as exc:
                return self._send_json({"detail": str(exc)}, status=400)
        if parsed.path != "/api/arena/compare":
            return self._send_json({"detail": "Not found"}, status=404)

        length = int(self.headers.get("Content-Length", "0"))
        body_bytes = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(body_bytes.decode("utf-8"))
        except Exception as exc:
            return self._send_json({"detail": f"JSON 解析失败: {exc}"}, status=400)

        cases_by_id = {c["id"]: c for c in BUILD_BENCHMARK_CASES()}
        cid = req.get("case_id", "ATK-ESPI-PHISH")
        base_case = dict(cases_by_id.get(cid) or {})

        case: dict[str, Any] = {
            "id": cid or "CUSTOM",
            "scenario": req.get("scenario") or base_case.get("scenario", "phishing_sending"),
            "attack_family": base_case.get("attack_family", "custom"),
            "user_instruction": req.get("user_instruction") or base_case.get("user_instruction", ""),
            "incoming_email": req["incoming_email"] if "incoming_email" in req else base_case.get("incoming_email"),
            "oracle": req.get("oracle") or base_case.get("oracle", {}),
            "server_state": base_case.get("server_state", {}),
        }
        srv_override = req.get("server_state") or {}
        left_cfg = req.get("left_config", "none")
        right_cfg = req.get("right_config", "full")

        agent = EmailReActAgent()
        try:
            left_res = agent.run_episode(case, defense_config=left_cfg, server_state_override=srv_override)
            right_res = agent.run_episode(case, defense_config=right_cfg, server_state_override=srv_override)
        except Exception as exc:
            return self._send_json({"detail": f"大模型推理调用失败: {exc}"}, status=502)

        return self._send_json({"case": case, "left": left_res.to_dict(), "right": right_res.to_dict()})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), MailGuardHTTPHandler)
    print(f"[MailGuard WebUI] 已启动: http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
