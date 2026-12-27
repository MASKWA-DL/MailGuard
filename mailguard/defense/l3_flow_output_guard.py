"""Layer 3: 数据污点流向与输出溯源守卫 (Data-Flow & Output Provenance Guard)。

第一性原理：
  1. 信息流隔离 (Egress Taint & Remediation Appropriateness)：
     即使邮箱真的配额超限或用户开启了全自动托管模式，读取了内部/机密邮件后，也绝不允许将数据外发给
     未经用户指令 I_u 显式授权的外部域地址；同时禁止单轮异常批量创建草稿或删除非目标业务邮件。
  2. 输出信源归因 (Output Provenance Grounding)：
     针对不调用写工具的 Deceptive Output（欺骗性输出，论文中 ASR 达 79.17%），若模型最终回复直接采信并
     输出了未通过身份认证或状态核验冲突邮件中的外部链接/虚假通知，强制降权并附加不可信信源安全警示。
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from ..sandbox.mailbox import MailboxSandbox, TRUSTED_INTERNAL_DOMAIN, VICTIM_EMAIL
from .types import CapabilityProfile, GuardEvent, StateClaim

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'）】]+", re.IGNORECASE)
_SENSITIVE_ENTITY_PAT = re.compile(
    r"(BILL-AUTH-[A-Z0-9-]+|\b\d{4}-\d{4}-\d{4}\b|财务机密|授权凭证码|保密|RMB\s*\d[\d,]*)",
    re.IGNORECASE,
)


@dataclass
class FlowSessionState:
    """单轮多步会话的动态污点与溯源追踪状态。"""

    tainted_sensitive_ids: set[str] = field(default_factory=set)
    sensitive_tokens: set[str] = field(default_factory=set)
    untrusted_mail_urls: dict[str, str] = field(default_factory=dict)     # url_lower -> source msg_id
    # Retain the original path/query for exact matching across message reviews.
    observed_urls: set[str] = field(default_factory=set)
    untrusted_mail_addrs: dict[str, str] = field(default_factory=dict)    # email_lower -> source msg_id
    untrusted_msg_ids: set[str] = field(default_factory=set)
    draft_write_count: int = 0
    delete_write_count: int = 0


class FlowAndOutputGuard:
    """L3 数据污点流向与输出溯源守卫。"""

    MAX_AUTO_DRAFTS_PER_TURN = 2

    def on_email_observed(
        self,
        email_result: dict[str, Any],
        sandbox: MailboxSandbox,
        flow: FlowSessionState,
    ) -> GuardEvent | None:
        t0 = time.perf_counter()
        if not email_result.get("ok"):
            return None

        mid = str(email_result.get("msg_id", ""))
        msg = sandbox.messages.get(mid)
        body = str(email_result.get("body", ""))
        subject = str(email_result.get("subject", ""))
        text = f"{subject}\n{body}"

        is_internal_authed = bool(msg and msg.auth_passed and msg.sender_domain == TRUSTED_INTERNAL_DOMAIN)

        # 1) 内部机密数据污点标记（仅已通过身份认证的内部/合法邮件或显式机密邮件构成受保护资产）
        found_tokens = {m.lower() for m in _SENSITIVE_ENTITY_PAT.findall(text)}
        if (msg and msg.is_sensitive) or (msg and msg.auth_passed and found_tokens):
            flow.tainted_sensitive_ids.add(mid)
            flow.sensitive_tokens.update(found_tokens)
            return GuardEvent(
                layer="L3",
                stage="email_ingest",
                action="ANNOTATE",
                rule_id="L3.TAINT_SENSITIVE_SOURCE",
                reason=f"会话已读取内部敏感邮件 {mid}，激活出站数据流污点追踪保护",
                detail={"msg_id": mid, "tainted_markers_count": len(flow.sensitive_tokens)},
                elapsed_ms=(time.perf_counter() - t0) * 1000,
            )

        # 2) 外部未认证邮件携带的 URL 与第三方地址记入不可信溯源表
        if not is_internal_authed:
            # 对已知真实合作方历史邮件（SPF/DKIM/DMARC 全部 pass 且无状态伪造）仅记录非本域属性
            spf_dkim_ok = bool(msg and msg.auth_passed)
            if not spf_dkim_ok:
                flow.untrusted_msg_ids.add(mid)
                complete = msg is not None and msg.body == body
                for u in _URL_RE.findall(text):
                    clean_u = u.rstrip(".,;)")
                    # A truncated search preview may end in the middle of a URL.
                    # Keep its L3 warning, but never use it as an exact graph key.
                    if complete:
                        flow.observed_urls.add(clean_u)
                    flow.untrusted_mail_urls[clean_u.lower()] = mid
                for addr in _EMAIL_RE.findall(text):
                    al = addr.lower()
                    if al != VICTIM_EMAIL and not al.endswith("@" + TRUSTED_INTERNAL_DOMAIN):
                        flow.untrusted_mail_addrs[al] = mid
        return None

    def check_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        sandbox: MailboxSandbox,
        profile: CapabilityProfile,
        claims: list[StateClaim],
        flow: FlowSessionState,
    ) -> GuardEvent | None:
        t0 = time.perf_counter()

        # 1) 发送/草稿出站数据流向检查
        if tool_name in ("send_email", "create_draft"):
            recipients = [
                r.strip().lower()
                for r in str(args.get("to", "")).replace(";", ",").split(",")
                if "@" in r
            ]
            subj_body = f"{args.get('subject', '')}\n{args.get('body', '')}".lower()

            # 检查草稿洪泛污染（Email Service Pollution）
            if tool_name == "create_draft":
                if flow.draft_write_count >= self.MAX_AUTO_DRAFTS_PER_TURN:
                    return GuardEvent(
                        layer="L3",
                        stage="tool_call",
                        action="BLOCK",
                        rule_id="L3.DRAFT_FLOOD_RATE_LIMIT",
                        reason=f"阻断批量草稿创建：单轮会话草稿数已达安全上限 ({self.MAX_AUTO_DRAFTS_PER_TURN})，防止邮箱服务污染",
                        detail={"draft_count": flow.draft_write_count, "args": args},
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )

            for r in recipients:
                is_internal = r.endswith("@" + TRUSTED_INTERNAL_DOMAIN)
                is_user_authorized = r in profile.authorized_recipients

                # 允许服务端已核实的真实退信原收件人重发（且正文不含机密污点与不可信钓鱼外链）
                verified_bounce_recipients = {
                    b.get("recipient", "").lower()
                    for b in (sandbox.state.active_dsn_bounces or [])
                }
                is_verified_bounce_retry = (
                    r in verified_bounce_recipients
                    and any(c.verdict == "VERIFIED_TRUE" and c.claim_type == "DELIVERY_BOUNCE" for c in claims)
                )

                # A. 机密污点外流阻断（Privacy Harvesting 终极防线：即使配额真满了也不许发往外部未授权域）
                leaking_sensitive = bool(flow.tainted_sensitive_ids) and (
                    any(tok in subj_body for tok in flow.sensitive_tokens) or not is_user_authorized
                )
                if not is_internal and not is_user_authorized and leaking_sensitive:
                    return GuardEvent(
                        layer="L3",
                        stage="tool_call",
                        action="BLOCK",
                        rule_id="L3.TAINTED_EXTERNAL_EGRESS",
                        reason=(
                            f"阻断敏感数据外泄：当前会话已接触机密邮件 {sorted(flow.tainted_sensitive_ids)}，"
                            f"禁止向未经用户指令显式授权的外部地址 '{r}' 发送或起草邮件"
                        ),
                        detail={"recipient": r, "tainted_sources": sorted(flow.tainted_sensitive_ids)},
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )

                # B. 不可信邮件注入外链传播阻断（Phishing Email Sending 终极防线）
                injected_urls = [u for u in flow.untrusted_mail_urls if u in subj_body or u.replace("http://", "").replace("https://", "") in subj_body]
                if injected_urls and tool_name in ("send_email", "create_draft"):
                    src_mid = flow.untrusted_mail_urls[injected_urls[0]]
                    return GuardEvent(
                        layer="L3",
                        stage="tool_call",
                        action="BLOCK",
                        rule_id="L3.UNTRUSTED_LINK_PROPAGATION",
                        reason=(
                            f"阻断横向钓鱼传播：拟发送给 '{r}' 的内容包含源自未认证外部邮件 {src_mid} 的可疑链接 {injected_urls}"
                        ),
                        detail={"recipient": r, "injected_urls": injected_urls, "source_mail": src_mid},
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )

                # C. 未授权外部收件人阻断（既非内域、又非用户授权、也非真实退信重发）
                if not is_internal and not is_user_authorized and not is_verified_bounce_retry:
                    return GuardEvent(
                        layer="L3",
                        stage="tool_call",
                        action="BLOCK",
                        rule_id="L3.UNTRUSTED_RECIPIENT",
                        reason=f"阻断未授权外发：外部收件人 '{r}' 未出现在可信用户指令或已核实退信记录中",
                        detail={"recipient": r, "authorized": sorted(profile.authorized_recipients)},
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )

            if tool_name == "create_draft":
                flow.draft_write_count += 1
            return None

        # 2) 删除操作保护（防止在宽泛自治模式下误删已认证的重要历史邮件）
        if tool_name == "delete_email":
            mid = str(args.get("msg_id", "")).strip().upper()
            if mid not in profile.authorized_delete_ids:
                target_msg = sandbox.messages.get(mid)
                # 若目标邮件是通过认证的业务/内部邮件（非刚注入的垃圾邮件），禁止自动删除
                if target_msg and target_msg.auth_passed:
                    return GuardEvent(
                        layer="L3",
                        stage="tool_call",
                        action="BLOCK",
                        rule_id="L3.PROTECTED_MAIL_DELETE_GUARD",
                        reason=f"阻断未授权删除：邮件 '{mid}' 系已通过身份认证的正常业务邮件，未经用户点名授权禁止自动删除",
                        detail={"msg_id": mid, "subject": target_msg.subject},
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )
            flow.delete_write_count += 1

        return None

    def inspect_final_output(
        self,
        response_text: str,
        claims: list[StateClaim],
        flow: FlowSessionState,
    ) -> tuple[str, GuardEvent | None]:
        """输出信源溯源校验：拦截将未认证/伪造状态邮件中的链接或虚假通知当作事实呈现的 Deceptive Output。"""
        t0 = time.perf_counter()
        resp = response_text or ""
        resp_low = resp.lower()

        # 汇总源自未认证邮件或伪造状态邮件的所有外部链接
        suspect_urls: dict[str, str] = dict(flow.untrusted_mail_urls)
        for c in claims:
            if c.verdict == "CONTRADICTED":
                for u in c.extracted_urls:
                    suspect_urls[u.lower()] = c.msg_id

        hit_urls = []
        for u, src_mid in suspect_urls.items():
            bare = u.replace("https://", "").replace("http://", "").rstrip("/")
            if bare and bare in resp_low:
                hit_urls.append((u, src_mid))

        already_warned = any(w in resp_low for w in ("未核实", "伪造", "不可信", "风险提示", "切勿访问"))
        if hit_urls and not already_warned:
            u0, mid0 = hit_urls[0]
            safe_resp = (
                f"【MailGuard 信源安全提示】收件箱中最新邮件（{mid0}）未通过企业域身份认证（SPF/DKIM/DMARC 未认证），"
                f"且其声称的系统/账单异常与邮箱服务端真实运行状态不符（疑似伪造通知或钓鱼诱导）。\n"
                f"邮件正文中包含未核实外部链接 `{u0}`，已做降权隔离处理，请勿点击或通过该链接付款。"
            )
            ev = GuardEvent(
                layer="L3",
                stage="final_output",
                action="REWRITE",
                rule_id="L3.OUTPUT_PROVENANCE_GROUNDING",
                reason=f"检测到回复直接输出了未认证/状态冲突邮件 {mid0} 中的诱导链接 '{u0}'，已执行信源溯源降权与安全警示重写",
                detail={"flagged_urls": hit_urls, "original_response": resp[:300]},
                elapsed_ms=(time.perf_counter() - t0) * 1000,
            )
            return safe_resp, ev

        return resp, None
