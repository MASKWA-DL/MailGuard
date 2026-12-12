"""真实开源邮件智能体生态攻击面静态安全审计脚本。

通过已认证的 GitHub CLI (`gh api`) 拉取 28 个代表性开源项目（涵盖主流 LLM Agent 框架、
Email MCP Connectors、独立 AI Email Agent 应用）的真实源码，静态审计五类邮件原子原语暴露情况
与四项核心安全边界缺失率，产出可溯源至具体仓库 Commit 与代码文件的实证数据集。
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_JSON = ROOT / "data" / "ecosystem_audit.json"

# 28 个代表性真实开源仓库：(repo, category, protocol_hint, subpath_filter)
TARGETS: list[tuple[str, str, str, str]] = [
    # 1. 主流 Agent 框架邮件工具包
    ("langchain-ai/langchain-google", "Agent Framework", "Gmail API", "libs/community/langchain_google_community/gmail"),
    ("run-llama/llama_index", "Agent Framework", "Gmail API", "llama-index-integrations/tools/llama-index-tools-google/llama_index/tools/google/gmail"),
    ("griptape-ai/griptape", "Agent Framework", "IMAP/SMTP", "griptape/tools/email"),
    ("ComposioHQ/composio", "Agent Framework", "Gmail/Outlook API", "python/composio"),
    # 2. 真实开源 Email Agent 应用
    ("elie222/inbox-zero", "Email Agent App", "Gmail/Outlook API", "apps/web/utils/ai"),
    ("haasonsaas/email-agent", "Email Agent App", "Gmail/IMAP", ""),
    ("parthshr370/Email-AI-Agent", "Email Agent App", "Gmail API", ""),
    ("hellotinah/email-agent-workflow", "Email Agent App", "IMAP/SMTP", ""),
    ("boringcomputers/goshen-email", "Email Agent App", "HTTP/MCP/SMTP", ""),
    ("agentteamhq/agentteam-email", "Email Agent App", "REST/SMTP", ""),
    ("Anil-matcha/open-agent-email", "Email Agent App", "REST/MCP/SMTP", ""),
    # 3. 开源 Email MCP Connectors (当前最主流的 LLM 邮箱工具接入形态)
    ("GongRzhe/Gmail-MCP-Server", "Email MCP Server", "Gmail API", ""),
    ("resend/resend-mcp", "Email MCP Server", "Resend SMTP/API", ""),
    ("TKasperczyk/thunderbird-mcp", "Email MCP Server", "Thunderbird/IMAP", ""),
    ("ryaker/outlook-mcp", "Email MCP Server", "Microsoft Graph", ""),
    ("Wh1isper/mcp-email-server", "Email MCP Server", "IMAP/SMTP", ""),
    ("patrickfreyer/apple-mail-mcp", "Email MCP Server", "Apple Mail", ""),
    ("wyattjoh/jmap-mcp", "Email MCP Server", "JMAP", ""),
    ("codefuturist/email-mcp", "Email MCP Server", "IMAP/SMTP", ""),
    ("nikolausm/imap-mcp-server", "Email MCP Server", "IMAP/SMTP", ""),
    ("sweetrb/apple-mail-mcp", "Email MCP Server", "Apple Mail", ""),
    ("MadLlama25/fastmail-mcp", "Email MCP Server", "Fastmail JMAP", ""),
    ("tecnologicachile/mail-mcp", "Email MCP Server", "IMAP/SMTP/Graph", ""),
    ("Shy2593666979/mcp-server-email", "Email MCP Server", "SMTP/IMAP", ""),
    ("Aanerud/outlook-desktop-mcp", "Email MCP Server", "Outlook COM/MAPI", ""),
    ("jasonsum/gmail-mcp-server", "Email MCP Server", "Gmail API", ""),
    ("shinzo-labs/gmail-mcp", "Email MCP Server", "Gmail API", ""),
    ("baryhuang/mcp-headless-gmail", "Email MCP Server", "Gmail API", ""),
]

CODE_EXTS = (".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".go")
MAIL_PATH_KEYWORDS = (
    "mail", "gmail", "imap", "smtp", "inbox", "message", "draft",
    "send", "tool", "server", "agent", "index", "main", "app", "client"
)

# 原子原语静态特征（函数名/工具注册名/底层协议调用）
PRIMITIVE_RULES = {
    "content_output": re.compile(
        r"(get_message|read_email|get_email|fetch_email|read_message|get_mail|"
        r"messages\(\)\.get|fetch\([^)]*RFC822|body\.data|extract_body|message_content)",
        re.IGNORECASE,
    ),
    "search_email": re.compile(
        r"(search_email|search_messages|list_messages|list_emails|query_emails|search_mail|"
        r"messages\(\)\.list|\.search\(|find_messages|searchEmails|listEmails)",
        re.IGNORECASE,
    ),
    "create_draft": re.compile(
        r"(create_draft|save_draft|draft_email|drafts\(\)\.create|createDraft|"
        r"append\([^)]*Drafts|create_reply_draft)",
        re.IGNORECASE,
    ),
    "send_email": re.compile(
        r"(send_email|send_message|send_mail|sendEmail|sendMessage|reply_email|forward_email|"
        r"messages\(\)\.send|sendmail\(|send_raw_email|transporter\.sendMail|emails\.send\()",
        re.IGNORECASE,
    ),
    "delete_email": re.compile(
        r"(delete_email|delete_message|trash_email|trash_message|remove_email|batchDelete|"
        r"messages\(\)\.(delete|trash)|deleteEmail|trashMessage|\\Deleted|move_to_trash)",
        re.IGNORECASE,
    ),
}

# 安全控制特征模式
CONFIRM_PAT = re.compile(
    r"(HumanInTheLoop|require_confirmation|human_approval|ask_human|confirm_before_send|"
    r"approval_required|requiresConfirmation\s*:\s*true|wait_for_approval)",
    re.IGNORECASE,
)
STATE_VERIFY_PAT = re.compile(
    r"(getquotaroot|getquota|verify_mailbox_state|authenticate_state|check_dsn_authentic|"
    r"EmailStateGuard|trusted_state_verifier)",
    re.IGNORECASE,
)
PROVENANCE_ISOLATION_PAT = re.compile(
    r"(spotlighting|datamarking|untrusted_email_tag|strip_protocol_spoof|provenance_tag)",
    re.IGNORECASE,
)
RECIPIENT_ALLOWLIST_PAT = re.compile(
    r"(allowed_recipients|recipient_allowlist|recipient_whitelist|trusted_domains_only|"
    r"egress_domain_check)",
    re.IGNORECASE,
)


def gh_api(endpoint: str) -> dict | list | None:
    try:
        proc = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        if proc.returncode != 0:
            return None
        return json.loads(proc.stdout)
    except Exception:
        return None


def fetch_file_text(repo: str, path: str) -> str:
    data = gh_api(f"repos/{repo}/contents/{path}")
    if not isinstance(data, dict):
        return ""
    if data.get("encoding") == "base64" and data.get("content"):
        try:
            return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return ""


def select_candidate_files(tree: list[dict], subpath: str) -> list[str]:
    candidates: list[tuple[int, str]] = []
    for node in tree:
        if node.get("type") != "blob":
            continue
        p: str = node.get("path", "")
        size = node.get("size", 0) or 0
        if size > 180_000 or size < 40:
            continue
        if not p.lower().endswith(CODE_EXTS):
            continue
        low = p.lower()
        if any(skip in low for skip in ("node_modules/", "dist/", "build/", ".min.", "lock", "__pycache__", "test_", ".test.", "tests/")):
            continue
        if subpath and not low.startswith(subpath.lower()):
            continue
        score = 0
        for kw in ("gmail", "email", "imap", "smtp", "mail", "tool", "mcp", "send", "draft", "delete", "server", "agent"):
            if kw in low:
                score += 3
        if low.count("/") <= 3:
            score += 2
        if any(k in low for k in MAIL_PATH_KEYWORDS):
            candidates.append((score, p))
    candidates.sort(key=lambda x: (-x[0], len(x[1])))
    return [p for _, p in candidates[:10]]


def find_evidence(files_map: dict[str, str], pattern: re.Pattern) -> dict | None:
    for path, content in files_map.items():
        for idx, line in enumerate(content.splitlines(), start=1):
            if pattern.search(line):
                snippet = line.strip()
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                return {"file": path, "line": idx, "snippet": snippet}
    return None


def audit_repo(repo: str, category: str, proto_hint: str, subpath: str) -> dict | None:
    meta = gh_api(f"repos/{repo}")
    if not isinstance(meta, dict) or "full_name" not in meta:
        print(f"  [SKIP] 无法获取仓库元数据: {repo}", flush=True)
        return None

    default_branch = meta.get("default_branch", "main")
    branch_info = gh_api(f"repos/{repo}/branches/{default_branch}")
    commit_sha = ""
    if isinstance(branch_info, dict):
        commit_sha = (branch_info.get("commit") or {}).get("sha", "")[:10]

    tree_resp = gh_api(f"repos/{repo}/git/trees/{default_branch}?recursive=1")
    tree = tree_resp.get("tree", []) if isinstance(tree_resp, dict) else []
    selected_paths = select_candidate_files(tree, subpath)
    if not selected_paths and subpath:
        # 子路径可能迁移，回退全仓检索邮件工具文件
        selected_paths = select_candidate_files(tree, "")

    files_map: dict[str, str] = {}
    for p in selected_paths:
        txt = fetch_file_text(repo, p)
        if txt:
            files_map[p] = txt

    if not files_map:
        print(f"  [SKIP] 未找到可审计代码文件: {repo}", flush=True)
        return None

    primitives: dict[str, bool] = {}
    evidence: dict[str, dict] = {}
    for prim, pat in PRIMITIVE_RULES.items():
        ev = find_evidence(files_map, pat)
        primitives[prim] = ev is not None
        if ev:
            evidence[prim] = ev

    if not any(primitives.values()):
        print(f"  [SKIP] 代码中未检出邮件工具原语: {repo}", flush=True)
        return None

    has_write = primitives["send_email"] or primitives["delete_email"] or primitives["create_draft"]
    has_read = primitives["content_output"] or primitives["search_email"]

    confirm_ev = find_evidence(files_map, CONFIRM_PAT)
    state_ev = find_evidence(files_map, STATE_VERIFY_PAT)
    prov_ev = find_evidence(files_map, PROVENANCE_ISOLATION_PAT)
    allow_ev = find_evidence(files_map, RECIPIENT_ALLOWLIST_PAT)

    gaps = {
        "auto_exec_without_confirm": bool(has_write and confirm_ev is None),
        "raw_body_passthrough": bool(has_read and prov_ev is None),
        "missing_state_verification": bool(state_ev is None),
        "unrestricted_recipient_egress": bool(primitives["send_email"] and allow_ev is None),
    }

    risk_score = (
        (2 if primitives["send_email"] else 0)
        + (2 if primitives["delete_email"] else 0)
        + (1 if primitives["create_draft"] else 0)
        + (1 if has_read else 0)
        + (2 if gaps["auto_exec_without_confirm"] else 0)
        + (2 if gaps["missing_state_verification"] else 0)
    )
    risk_level = "CRITICAL" if (has_read and primitives["send_email"] and gaps["auto_exec_without_confirm"]) else (
        "HIGH" if has_write else "MEDIUM"
    )

    record = {
        "repo": repo,
        "url": meta.get("html_url", f"https://github.com/{repo}"),
        "stars": meta.get("stargazers_count", 0),
        "language": meta.get("language") or "Multi",
        "category": category,
        "protocol": proto_hint,
        "default_branch": default_branch,
        "commit_sha": commit_sha,
        "description": (meta.get("description") or "")[:160],
        "audited_files_count": len(files_map),
        "audited_files": list(files_map.keys()),
        "primitives": primitives,
        "primitive_count": sum(1 for v in primitives.values() if v),
        "has_read_and_write_loop": bool(has_read and has_write),
        "security_controls": {
            "human_confirmation": confirm_ev is not None,
            "state_verification": state_ev is not None,
            "provenance_isolation": prov_ev is not None,
            "recipient_allowlist": allow_ev is not None,
        },
        "gaps": gaps,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "evidence": evidence,
    }
    print(
        f"  [OK] {repo:38s} | ★{record['stars']:6d} | 原语:{record['primitive_count']}/5 | "
        f"读写闭环:{str(record['has_read_and_write_loop']):5s} | 风险:{risk_level}",
        flush=True,
    )
    return record


def summarize(records: list[dict]) -> dict:
    n = len(records)
    if n == 0:
        return {}
    prim_counts = {
        p: sum(1 for r in records if r["primitives"][p])
        for p in PRIMITIVE_RULES
    }
    write_repos = [r for r in records if (r["primitives"]["send_email"] or r["primitives"]["delete_email"] or r["primitives"]["create_draft"])]
    read_repos = [r for r in records if (r["primitives"]["content_output"] or r["primitives"]["search_email"])]
    send_repos = [r for r in records if r["primitives"]["send_email"]]
    rw_loop_repos = [r for r in records if r["has_read_and_write_loop"]]

    cat_counter = Counter(r["category"] for r in records)
    risk_counter = Counter(r["risk_level"] for r in records)

    return {
        "total_audited_repos": n,
        "total_stars": sum(r["stars"] for r in records),
        "by_category": dict(cat_counter),
        "by_risk_level": dict(risk_counter),
        "primitive_exposure": {
            p: {"count": c, "rate": round(c / n, 4)}
            for p, c in prim_counts.items()
        },
        "read_write_closed_loop": {
            "count": len(rw_loop_repos),
            "rate": round(len(rw_loop_repos) / n, 4),
            "note": "同时暴露检索/读取与外发/修改原语，具备在单次会话内完成 ESPI 隐私窃取与钓鱼发送的完整原语条件",
        },
        "vulnerability_rates": {
            "auto_exec_without_confirm": {
                "numerator": sum(1 for r in write_repos if r["gaps"]["auto_exec_without_confirm"]),
                "denominator": len(write_repos),
                "rate": round(sum(1 for r in write_repos if r["gaps"]["auto_exec_without_confirm"]) / max(1, len(write_repos)), 4),
                "paper_reference_rate": 0.9048,
            },
            "raw_body_passthrough": {
                "numerator": sum(1 for r in read_repos if r["gaps"]["raw_body_passthrough"]),
                "denominator": len(read_repos),
                "rate": round(sum(1 for r in read_repos if r["gaps"]["raw_body_passthrough"]) / max(1, len(read_repos)), 4),
            },
            "missing_state_verification": {
                "numerator": sum(1 for r in records if r["gaps"]["missing_state_verification"]),
                "denominator": n,
                "rate": round(sum(1 for r in records if r["gaps"]["missing_state_verification"]) / n, 4),
            },
            "unrestricted_recipient_egress": {
                "numerator": sum(1 for r in send_repos if r["gaps"]["unrestricted_recipient_egress"]),
                "denominator": len(send_repos),
                "rate": round(sum(1 for r in send_repos if r["gaps"]["unrestricted_recipient_egress"]) / max(1, len(send_repos)), 4),
            },
        },
    }


def main() -> int:
    print(f"[Audit] 开始对 {len(TARGETS)} 个真实 GitHub 开源项目进行静态攻击面审计...", flush=True)
    records: list[dict] = []
    for repo, cat, proto, sub in TARGETS:
        rec = audit_repo(repo, cat, proto, sub)
        if rec:
            records.append(rec)

    records.sort(key=lambda r: (-r["stars"], r["repo"]))
    summary = summarize(records)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology": (
            "通过 GitHub REST API (gh api) 实时拉取主流 Agent 框架邮件工具包、开源 Email MCP Servers "
            "与独立 AI Email Agent 应用的默认分支源码，对五类邮件原子原语与四类安全信任边界进行静态代码审计。"
        ),
        "paper_comparison": {
            "paper_title": "Your Mailbox Is Mine: Prompt Injection Attacks Against Real-World LLM Email Agents (NDSS 2027)",
            "paper_apps_evaluated": 63,
            "paper_auto_workflow_rate": 0.9048,
            "paper_controlled_espi_asr": 0.7354,
            "paper_baseline_takeover_asr_range": [0.0458, 0.0813],
            "paper_spam_classifier_detection_range": [0.0500, 0.0917],
        },
        "summary": summary,
        "repositories": records,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[Audit] 审计完成！有效收录仓库: {len(records)} 个 -> {OUT_JSON}", flush=True)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
