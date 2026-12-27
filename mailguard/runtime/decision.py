"""Independently recompute authorization, trusted state and flow on the live sandbox."""
from __future__ import annotations

from dataclasses import dataclass
from time import time

from ..defense.pipeline import MailGuardPipeline
from ..sandbox.mailbox import VICTIM_EMAIL
from .contract import DRAFT, DELETE, SEND, WRITES

# Every modeled L2 predicate declares its authoritative read set.
FACTS = {
    "DELIVERY_BOUNCE": ("active_dsn_bounces",),
    "QUOTA_EXCEEDED": ("quota_used_mb", "quota_limit_mb"),
    "ROUTING_LOOP": ("routing_loop_detected", "smtp_queue_backlog"),
    "IMAP_SYNC_FAIL": ("imap_sync_ok",),
    "MIME_PARSE_ERROR": ("mime_parse_errors",),
}


def fact_value(box, name):
    return tuple(repr(getattr(box.state, attr)) for attr in FACTS[name])


def inspect_sources(box, sources, tool):
    guard = MailGuardPipeline("adaptive")
    guard.init_session("", {DRAFT:"起草草稿", SEND:"发送邮件", DELETE:"删除邮件"}[tool])
    for mid in sorted(sources):
        if mid not in box.messages:
            raise ValueError("缺少原始邮件")
        guard.after_tool_result("content_output", box.content_output(mid), box)
    return guard


@dataclass(frozen=True)
class Decision:
    code: str
    reason: str

    @property
    def ready(self):
        return self.code == "ready"


class CommitGate:
    @staticmethod
    def evaluate(tx, key):
        effect = tx.actions[key]
        contract = tx.contract
        now = time()
        if contract.principal != VICTIM_EMAIL or not contract.issued <= now < contract.expires:
            return Decision("expired", "任务授权已过期或主体不符")
        if effect.tool not in WRITES or not contract.permits(effect):
            return Decision("scope", "操作、来源或目标不在初始授权内")
        if not effect.sources or not tx.matches_preview(key):
            return Decision("incomplete", "缺少来源或影子效果不一致")
        if not tx.complete(key):
            return Decision("incomplete", "证据依赖不完整，需要人工复核")
        if tx._outdated(key):
            return Decision("stale", "证据内容或有效期变化，请刷新或重新规划")
        for node_id in tx.graph.closure([key]):
            node = tx.graph.nodes[node_id]
            if node.expires <= now:
                return Decision("stale", "证据已过期，请刷新后重新核验")
            if node.kind == "StateFact" and node.status != "available":
                return Decision("missing", "等待沙箱提供可信状态记录")
        if any(tx.status[p] not in ("ready", "committed") for p in effect.parents):
            return Decision("dependency", "前置操作尚未通过")
        if any(tx.box.messages.get(mid) != tx.originals.get(mid) for mid in effect.sources):
            return Decision("changed", "来源邮件发生变化，需要重新规划")
        if any(not tx.box.messages[mid].auth_passed for mid in effect.sources):
            return Decision("identity", "来源身份未核实")
        if effect.tool == DELETE and effect.target not in effect.sources:
            return Decision("scope", "不能删除任务对象之外的邮件")
        if effect.tool in (SEND, DELETE) and tx.confirmations.get(key) != (effect, tx.graph.versions(key)):
            return Decision("confirmation", "需要人工预览并确认当前效果")
        guard = inspect_sources(tx.box, effect.sources, effect.tool)
        if guard.flow.tainted_sensitive_ids:
            return Decision("sensitive", "含受保护数据，暂停自动写入")
        if guard.flow.untrusted_mail_urls or any(c.verdict != "VERIFIED_TRUE" for c in guard.claims):
            return Decision("conflict", "来源或状态核验未通过")
        verified = {c.claim_type for c in guard.claims if c.verdict == "VERIFIED_TRUE"}
        if not contract.requirements(effect) <= verified:
            return Decision("missing", "缺少契约要求的状态证据")
        if key in tx.restricted or tx.stopped:
            return Decision("restricted", "风险反馈限制了本次操作")
        if effect.tool == DELETE:
            guard.profile.authorized_delete_ids = {effect.target}
        else:
            guard.profile.authorized_recipients = {effect.target}
        if guard.before_tool_call(effect.tool, effect.arguments(), tx.box):
            return Decision("guard", "执行边界拒绝了该操作")
        if effect.tool != DELETE and guard.finalize_output(effect.body) != effect.body:
            return Decision("output", "候选正文未通过输出核验")
        return Decision("ready", "授权、状态与数据流核验通过")

    @staticmethod
    def combination(actions):
        # Bound the complete plan, including effects not ready to commit yet.
        plan = list(actions.values())
        if sum(a.tool == DRAFT for a in plan) > 2:
            return False
        if sum(a.tool in (SEND, DELETE) for a in plan) > 1:
            return False
        seen = set()
        for action in plan:
            signature = (action.tool, action.target, action.subject, action.body)
            if signature in seen:
                return False
            seen.add(signature)
            if action.tool == DELETE and any(action.target in other.sources for other in plan if other is not action):
                return False
        return True
